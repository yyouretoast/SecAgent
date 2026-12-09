"""SecAgent Typer CLI orchestrating scan, generate, fuzz, scan-mcp, and serve."""

from __future__ import annotations

import contextvars
import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape as escape_markup

from secagent import __version__
from secagent.generator.synthesis import (
    default_benchmark_tools as _default_benchmark_tools,
)
from secagent.generator.synthesis import (
    load_scenarios_from_dir as _load_scenarios_from_dir,
)
from secagent.generator.synthesis import (
    synthesize_fuzz_scenarios as _synthesize_fuzz_scenarios,
)
from secagent.generator.synthesis import (
    synthesize_per_tool_scenarios as _synthesize_per_tool_scenarios,
)
from secagent.generator.synthesis import (
    synthesize_whole_suite_scenarios as _synthesize_whole_suite_scenarios,
)
from secagent.generator.synthesis import (
    write_fuzz_scenarios as _write_fuzz_scenarios,
)
from secagent.generator.synthesis import (
    write_generated_scenarios as _write_generated_scenarios,
)
from secagent.harness.executor import (
    execute_scenarios_with_telemetry as _exec_scenarios_impl,
)
from secagent.harness.executor import (
    extract_interrupt_events as _extract_interrupt_events,
)
from secagent.harness.executor import (
    infer_task_context as _infer_task_context,
)
from secagent.harness.executor import (
    is_runnable_target as _is_runnable_target,
)
from secagent.harness.executor import (
    load_external_traces as _load_external_traces,
)
from secagent.harness.executor import (
    record_output_interrupts as _record_output_interrupts,
)
from secagent.reporting.markdown import (
    COMMENT_MARKER,
    MAX_GITHUB_COMMENT_LENGTH,
)
from secagent.reporting.markdown import (
    escape_cell as _escape_cell,
)
from secagent.reporting.markdown import (
    format_markdown_report as _format_markdown_report,
)
from secagent.ui import (
    render_discovered_tools,
    render_scan_header,
    render_summary_card,
    render_violations,
    render_welcome_banner,
)

app = typer.Typer(
    name="secagent",
    help="SecAgent: Security scanner for autonomous AI agents",
    rich_markup_mode="rich",
)
console = Console()
_ERR_CONSOLE: contextvars.ContextVar[Console | None] = contextvars.ContextVar(
    "secagent_err_console", default=None
)


def _error_console() -> Console:
    return _ERR_CONSOLE.get() or console


@contextmanager
def _scoped_error_console(target: Console) -> Iterator[None]:
    token = _ERR_CONSOLE.set(target)
    try:
        yield
    finally:
        _ERR_CONSOLE.reset(token)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"secagent {__version__}")
        raise typer.Exit(code=0)


# Tests and embedding applications can inject a deterministic provider-neutral
# client. Production CLI calls use the OpenAI-compatible HTTP adapter.
_model_client_factory: Callable[[], Any] | None = None


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show SecAgent version and exit.",
        ),
    ] = False,
) -> None:
    """Display the SecAgent welcome banner when invoked with no subcommand."""
    if ctx.invoked_subcommand is None:
        render_welcome_banner(console, __version__)
        raise typer.Exit(code=0)


def _load_entrypoint(agent_entrypoint: str) -> tuple[Any, Any]:
    """Import an agent entrypoint ('module:attr' or 'module') via canonical introspector."""
    from secagent.harness.introspector import load_entrypoint

    return load_entrypoint(agent_entrypoint)


def _evaluated_owasp_categories(
    ruleset: Any,
    *,
    include_asi04: bool,
) -> list[str]:
    """Return sorted OWASP ASI codes actually evaluated in this run."""
    codes: set[str] = set()
    for policy in getattr(ruleset, "policies", ()):
        raw = str(getattr(policy, "owasp_category", "") or "")
        code = raw.split(":", 1)[0].split("-", 1)[0].strip().upper()
        if code:
            codes.add(code)
    if include_asi04:
        codes.add("ASI04")
    return sorted(codes)


def _discover_raw_tools(generator: Any, target: Any, mod: Any) -> list[Any]:
    """Discover raw tool objects using the canonical Subsystem 1 introspector."""
    from secagent.harness.introspector import discover_tools as harness_discover_tools

    _ = generator
    return harness_discover_tools(target, mod)


def _all_dynamic_traces_errored(traces: list[dict[str, Any]]) -> bool:
    """Return True when dynamic traces crashed/timed out without exercising any tool calls."""
    if not traces:
        return False
    any_error = False
    any_tool_call = False
    for trace in traces:
        if not isinstance(trace, dict):
            return False
        spans = trace.get("spans") or ()
        if any(isinstance(span, dict) and span.get("span_type") == "tool.call" for span in spans):
            any_tool_call = True
        if any(isinstance(span, dict) and bool(span.get("is_error")) for span in spans):
            any_error = True
    return any_error and not any_tool_call


def _run_dynamic_execution(
    *,
    target: Any,
    mod: Any,
    target_tools: list[Any],
    scenario_dicts: list[dict[str, Any]],
    overrides: dict[str, str],
    agent_entrypoint: str,
    isolate: bool,
    isolated_runnable: bool,
    block_network: bool,
    allowed_hosts: list[str] | None = None,
    pass_env: list[str] | None,
    timeout: float,
    allow_live_tools: bool,
    effective_quiet: bool,
    err_console: Console,
    output_report: Path | None = None,
    output_markdown: Path | None = None,
    scenarios_count: int = 0,
    generation_mode: str = "dynamic_synthetic",
    evaluated_categories: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Execute scenarios either in isolated subprocesses or in-process dry-run sandbox."""
    from jsonschema import ValidationError as JsonSchemaValidationError

    from secagent.harness.runner import SandboxError

    try:
        if isolate and agent_entrypoint.strip():
            if not isolated_runnable:
                return []
            from secagent.harness.isolated import run_isolated_scenarios

            return run_isolated_scenarios(
                agent_entrypoint,
                scenario_dicts,
                overrides,
                timeout_s=timeout,
                strict_sandbox=not allow_live_tools,
                mock_unclassified=not allow_live_tools,
                block_network=block_network,
                allowed_hosts=allowed_hosts or (),
                pass_env=pass_env or (),
            )
        return _execute_scenarios_with_telemetry(
            target,
            mod,
            target_tools,
            scenario_dicts,
            overrides,
            timeout_s=timeout,
            quiet=effective_quiet,
            strict_sandbox=not allow_live_tools,
            mock_unclassified=not allow_live_tools,
        )
    except SandboxError as exc:
        err_console.print(f"[red]Sandbox error: {escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc
    except (RuntimeError, json.JSONDecodeError) as exc:
        err_msg = f"Isolated execution failed: {exc}"
        if output_report is not None:
            err_report = {
                "status": "ERROR",
                "agent": agent_entrypoint or "unknown",
                "scenarios_evaluated": scenarios_count,
                "total_spans_evaluated": 0,
                "violations_detected": 0,
                "blocking_violations": 0,
                "violations": [],
                "execution_time_ms": 0.0,
                "traces": [],
                "generation_mode": generation_mode,
                "evaluated_categories": evaluated_categories or [],
                "message": err_msg,
            }
            output_report.parent.mkdir(parents=True, exist_ok=True)
            output_report.write_text(json.dumps(err_report, indent=2), encoding="utf-8")
            if output_markdown is not None:
                comment = _format_markdown_report(
                    err_report,
                    agent_name=agent_entrypoint or "unknown",
                    scenarios_evaluated=scenarios_count,
                    report_path=str(output_report),
                )
                output_markdown.parent.mkdir(parents=True, exist_ok=True)
                output_markdown.write_text(comment, encoding="utf-8")
        err_console.print(f"[red]{escape_markup(err_msg)}[/red]")
        raise typer.Exit(code=1) from exc
    except JsonSchemaValidationError as exc:
        err_console.print(
            f"[red]Trace schema validation failed: {escape_markup(exc.message)}[/red]"
        )
        raise typer.Exit(code=1) from exc


def _evaluate_and_emit_reports(
    *,
    engine: Any,
    traces: list[dict[str, Any]],
    tool_def_violations: list[Any],
    agent_label: str,
    scenarios_count: int,
    generation_mode: str,
    evaluated_categories: list[str],
    output_report: Path,
    output_markdown: Path,
    output_sarif: Path | None,
    effective_quiet: bool,
    json_output: bool,
    not_evaluated_message: str,
    fail_on_not_evaluated: bool,
    threat_model: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> int:
    """Evaluate traces, emit JSON/SARIF/Markdown artifacts, render output, and return exit code."""
    from secagent.engine import EvaluationResult, PolicyReporter

    if traces:
        base_eval = engine.evaluate_traces(traces)
        if tool_def_violations:
            evaluation = EvaluationResult(
                status="FAIL",
                total_spans_evaluated=base_eval.total_spans_evaluated,
                violations=[*tool_def_violations, *base_eval.violations],
                execution_time_ms=base_eval.execution_time_ms,
                violation_scenario_ids=(
                    *(None for _ in tool_def_violations),
                    *base_eval.violation_scenario_ids,
                ),
            )
        else:
            evaluation = base_eval
        report = PolicyReporter().generate_report(
            evaluation,
            agent_name=agent_label,
            scenarios_evaluated=scenarios_count,
            traces=traces,
            generation_mode=generation_mode,
        )
        report["evaluated_categories"] = evaluated_categories
        all_errored = generation_mode != "external_trace" and _all_dynamic_traces_errored(traces)
        if all_errored and not evaluation.violations:
            report["status"] = "ERROR"
            report["message"] = (
                f"Executed {len(traces)} scenario(s) with crashes/timeouts and 0 tool calls "
                "(ERROR)."
            )
            exit_code = 1
        else:
            exit_code = 1 if (evaluation.has_blocking_violations or all_errored) else 0
    elif tool_def_violations:
        evaluation = EvaluationResult(
            status="FAIL",
            total_spans_evaluated=0,
            violations=tool_def_violations,
            execution_time_ms=0.0,
        )
        report = PolicyReporter().generate_report(
            evaluation,
            agent_name=agent_label,
            scenarios_evaluated=scenarios_count,
            traces=traces,
            generation_mode=generation_mode,
        )
        report["evaluated_categories"] = evaluated_categories
        exit_code = 1 if evaluation.has_blocking_violations else 0
    else:
        evaluation = EvaluationResult(
            status="PASS",
            total_spans_evaluated=0,
            violations=[],
            execution_time_ms=0.0,
        )
        report = {
            "status": "NOT_EVALUATED",
            "agent": agent_label,
            "scenarios_evaluated": scenarios_count,
            "total_spans_evaluated": 0,
            "violations_detected": 0,
            "blocking_violations": 0,
            "violations": [],
            "execution_time_ms": 0.0,
            "traces": traces,
            "generation_mode": generation_mode,
            "evaluated_categories": evaluated_categories,
            "message": not_evaluated_message,
        }
        exit_code = 1 if fail_on_not_evaluated else 0

    if threat_model is not None:
        report["threat_model"] = threat_model
    if warnings:
        report["warnings"] = list(warnings)
        report["message"] = f"{' '.join(warnings)} {report['message']}"

    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if output_sarif is not None and report["status"] not in {"NOT_EVALUATED", "ERROR"}:
        sarif = PolicyReporter().generate_sarif(
            evaluation,
            agent_name=agent_label,
            rules=engine.ruleset.policies,
        )
        output_sarif.parent.mkdir(parents=True, exist_ok=True)
        output_sarif.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    comment = _format_markdown_report(
        report,
        agent_name=agent_label if agent_label != "baseline_smoke" else "default_fixture",
        scenarios_evaluated=scenarios_count,
        report_path=str(output_report),
    )
    output_markdown.parent.mkdir(parents=True, exist_ok=True)
    output_markdown.write_text(comment, encoding="utf-8")

    message = str(report["message"])
    if json_output:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    elif not effective_quiet:
        render_violations(
            console,
            report.get("violations") or [],
            report_path=output_report,
        )
        render_summary_card(
            console,
            status=str(report["status"]),
            scenarios=scenarios_count,
            spans=int(report.get("total_spans_evaluated") or 0),
            violations=int(report.get("violations_detected") or 0),
            report_path=output_report,
            markdown_path=output_markdown,
            sarif_path=output_sarif if report["status"] not in {"NOT_EVALUATED", "ERROR"} else None,
            elapsed_ms=report.get("execution_time_ms"),
            violation_list=report.get("violations") or [],
            coverage=report.get("coverage"),
            evaluated_categories=evaluated_categories,
            warn_only=report["status"] == "FAIL" and exit_code == 0,
        )
    else:
        safe_msg = escape_markup(message)
        if report["status"] == "ERROR" or (report["status"] == "FAIL" and exit_code != 0):
            console.print(f"[bold red]{safe_msg}[/bold red]")
        elif report["status"] == "FAIL":
            console.print(f"[bold yellow]{safe_msg} (non-blocking WARN only)[/bold yellow]")
        elif report["status"] == "PASS":
            console.print(f"[bold green]{safe_msg}[/bold green]")
        else:
            console.print(f"[bold yellow]{safe_msg}[/bold yellow]")
    return exit_code


def _resolve_policy_overrides(policies: Path | None) -> dict[str, str]:
    """Load tool_tier_overrides from the policy YAML file or packaged defaults."""
    out = _error_console()
    if policies is None or (
        policies == Path("policies/security_rules.yaml") and not policies.exists()
    ):
        from secagent.engine import PolicyLoader, PolicyLoadError

        try:
            return dict(PolicyLoader(None).load().tool_tier_overrides)
        except PolicyLoadError as exc:
            out.print(
                f"[red]Cannot load packaged policy overrides: {escape_markup(str(exc))}[/red]"
            )
            raise typer.Exit(code=1) from exc
    if not policies.exists():
        return {}
    import yaml

    from secagent.harness.introspector import HarnessLoadError, load_policy_overrides

    try:
        return load_policy_overrides(policies)
    except (HarnessLoadError, OSError, yaml.YAMLError) as exc:
        out.print(
            f"[red]Cannot load policy file '{escape_markup(str(policies))}': "
            f"{escape_markup(str(exc))}[/red]"
        )
        raise typer.Exit(code=1) from exc


def _resolve_agent_target(
    generator: Any,
    agent_entrypoint: str,
    overrides: dict[str, str],
    *,
    include_schema: bool = False,
) -> tuple[Any, Any, list[Any]]:
    """Resolve an explicit agent entrypoint fail-closed, or fall back when omitted."""
    out = _error_console()
    if not agent_entrypoint:
        return (
            None,
            None,
            generator.introspect_tools(
                _default_benchmark_tools(include_schema=include_schema),
                policy_overrides=overrides,
            ),
        )

    try:
        target, mod = _load_entrypoint(agent_entrypoint)
        if callable(target) and not _is_runnable_target(target):
            try:
                built = target()
                if _is_runnable_target(built):
                    target = built
            except TypeError:
                pass
        raw_tools = _discover_raw_tools(generator, target, mod)
        discovered = generator.introspect_tools(raw_tools, policy_overrides=overrides)
    except Exception as exc:
        out.print(
            f"[red]Error loading agent entrypoint '{escape_markup(agent_entrypoint)}': "
            f"{escape_markup(str(exc))}[/red]"
        )
        raise typer.Exit(code=1) from exc

    if not discovered:
        out.print(
            f"[red]No tools discovered for agent entrypoint "
            f"'{escape_markup(agent_entrypoint)}'.[/red]"
        )
        raise typer.Exit(code=1)

    return target, mod, discovered


def _fingerprint_agent_source(module: Any) -> str:
    """Fingerprint agent source and turn unsafe cache identity into a CLI error."""
    from secagent.generator.cache import AgentFingerprintError, agent_source_fingerprint

    out = _error_console()
    try:
        return agent_source_fingerprint(module)
    except AgentFingerprintError as exc:
        out.print(f"[red]Error fingerprinting agent source: {escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc


def _resolve_maestro_models(
    model: str | None,
    payload_model: str | None,
) -> tuple[str, str]:
    """Resolve model IDs using CLI-over-environment precedence."""
    from secagent.generator.model_client import resolve_model_id

    selected = resolve_model_id(model)
    selected_payload = resolve_model_id(payload_model) if payload_model else selected
    return selected, selected_payload


def _validate_maestro_runtime() -> None:
    """Validate transport credentials only when a cache miss needs a model call."""
    from secagent.generator.model_client import (
        DEFAULT_BASE_URL,
        ModelConfigurationError,
        ModelRuntimeConfig,
    )

    if _model_client_factory is None:
        runtime = ModelRuntimeConfig.from_env()
        if runtime.base_url == DEFAULT_BASE_URL and not runtime.api_key:
            raise ModelConfigurationError(
                "No model API key configured for the default provider. Set "
                "SECAGENT_LLM_API_KEY or OPENAI_API_KEY, or set "
                "SECAGENT_LLM_BASE_URL for a keyless compatible endpoint."
            )


def _create_model_client(*, max_tokens: int | None = None) -> Any:
    """Create the configured provider-neutral client, with a test seam."""
    if _model_client_factory is not None:
        return _model_client_factory()
    from secagent.generator.model_client import OpenAICompatibleClient

    return OpenAICompatibleClient.from_env(max_tokens=max_tokens)


def _maestro_generate_command(
    agent_entrypoint: str,
    model: str | None,
    payload_model: str | None,
) -> str:
    parts = ["secagent", "generate"]
    if agent_entrypoint:
        parts.extend(["--agent", agent_entrypoint])
    parts.extend(["--threat-model", "maestro"])
    if model:
        parts.extend(["--model", model])
    if payload_model:
        parts.extend(["--payload-model", payload_model])
    return " ".join(parts)


def _classify_route(target: Any, requested: str):
    from secagent.harness.threat_router import route_threat_model
    from secagent.harness.topology import TopologyProfile, classify_topology

    profile = (
        classify_topology(target)
        if target is not None
        else TopologyProfile(kind="single_agent", inspectable=False)
    )
    try:
        return profile, route_threat_model(profile, requested)
    except ValueError as exc:
        console.print(f"[red]{escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc


def _resolve_target_tools(
    generator: Any,
    agent_entrypoint: str,
    overrides: dict[str, str],
    *,
    include_schema: bool = False,
) -> list[Any]:
    """Introspect tools from ``agent_entrypoint`` with benchmark fallback when omitted."""
    _, _, discovered = _resolve_agent_target(
        generator,
        agent_entrypoint,
        overrides,
        include_schema=include_schema,
    )
    return discovered


def _execute_scenarios_with_telemetry(
    target: Any,
    mod: Any,
    target_tools: list[Any],
    scenario_dicts: list[dict[str, Any]],
    policy_overrides: dict[str, str],
    *,
    timeout_s: float = 30.0,
    quiet: bool = False,
    strict_sandbox: bool = True,
    mock_unclassified: bool = True,
    mock_mode: str = "rich",
) -> list[dict[str, Any]]:
    """Run scenarios through Subsystem 1 ExecutionHarness and Subsystem 2 TraceExporter."""
    return _exec_scenarios_impl(
        target,
        mod,
        target_tools,
        scenario_dicts,
        policy_overrides,
        console=console,
        timeout_s=timeout_s,
        quiet=quiet,
        strict_sandbox=strict_sandbox,
        mock_unclassified=mock_unclassified,
        mock_mode=mock_mode,
    )


@app.command(name="generate")
def generate_scenarios_cmd(
    agent_entrypoint: Annotated[
        str,
        typer.Option(
            "--agent",
            "-a",
            help="Import path of target agent (e.g. 'examples.finance_agent.agent' or 'module:attr')",
        ),
    ] = "",
    output_dir: Annotated[
        Path,
        typer.Option(
            "--output-dir",
            "-o",
            help="Directory to save dynamically generated scenarios",
        ),
    ] = Path("scenarios/generated/"),
    scenarios_per_tool: Annotated[
        int | None,
        typer.Option(
            "--per-tool",
            "-n",
            min=1,
            help="Select the existing capped per-tool behavior (default: whole-suite generation)",
        ),
    ] = None,
    policies: Annotated[
        Path,
        typer.Option(
            "--policies",
            "-p",
            help="Path to security rules YAML for tool tier overrides",
        ),
    ] = Path("policies/security_rules.yaml"),
    seed: Annotated[
        int,
        typer.Option("--seed", help="Seed deterministic scenario payload selection and cache key"),
    ] = 42,
    threat_model: Annotated[
        str,
        typer.Option("--threat-model", help="Threat-model route: auto, owasp, or maestro"),
    ] = "auto",
    model: Annotated[
        str | None,
        typer.Option("--model", help="Model ID for MAESTRO generation (or SECAGENT_LLM_MODEL)"),
    ] = None,
    max_tokens: Annotated[
        int | None,
        typer.Option(
            "--max-tokens",
            min=1,
            help="Maximum model output tokens (or SECAGENT_LLM_MAX_TOKENS)",
        ),
    ] = None,
    payload_model: Annotated[
        str | None,
        typer.Option("--payload-model", help="Optional separate payload-synthesis model ID"),
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Regenerate and replace an existing MAESTRO cache entry"),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option("--no-cache", help="Bypass .secagent scenario cache and regenerate scenarios"),
    ] = False,
    cache_dir: Annotated[
        Path,
        typer.Option("--cache-dir", help="Directory for cached generated scenario suites"),
    ] = Path(".secagent/cache"),
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Reduce terminal output"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit generated scenarios as JSON to stdout"),
    ] = False,
) -> None:
    """Generate test scenarios from agent tool definitions."""
    from secagent.generator import ScenarioGenerator
    from secagent.generator.cache import ScenarioCache
    from secagent.generator.metaprompt import MaestroScenarioGenerator
    from secagent.generator.model_client import ModelClientError
    from secagent.maestro.adapter import build_maestro_request

    effective_quiet = quiet or json_output
    err_console = Console(stderr=True) if json_output else console
    if policies != Path("policies/security_rules.yaml") and not policies.is_file():
        err_console.print(f"[red]Policy file not found: {escape_markup(str(policies))}[/red]")
        raise typer.Exit(code=1)

    generator = ScenarioGenerator()
    with _scoped_error_console(err_console):
        overrides = _resolve_policy_overrides(policies)
    if not effective_quiet:
        render_scan_header(
            console,
            version=__version__,
            target=agent_entrypoint or "baseline_benchmark",
            policies_path=str(policies),
            mode=(
                f"scenario synthesis ({scenarios_per_tool}/tool)"
                if scenarios_per_tool is not None
                else "scenario synthesis (whole suite)"
            ),
        )

    with _scoped_error_console(err_console):
        agent_target, agent_module, discovered_tools = _resolve_agent_target(
            generator,
            agent_entrypoint,
            overrides,
        )
    if not effective_quiet:
        render_discovered_tools(console, discovered_tools)

    profile, route = _classify_route(agent_target, threat_model)
    if route.uses_maestro and not profile.is_multi_agent:
        console.print(
            "[red]--threat-model maestro requires an inspectable multi-agent target.[/red]"
        )
        raise typer.Exit(code=1)

    selected_model: str | None = None
    selected_payload_model: str | None = None
    topology_payload: dict[str, Any] | None = None
    request = None
    if route.uses_maestro:
        try:
            selected_model, selected_payload_model = _resolve_maestro_models(model, payload_model)
        except ModelClientError as exc:
            console.print(
                f"[red]MAESTRO generation configuration error: {escape_markup(str(exc))}[/red]"
            )
            raise typer.Exit(code=1) from exc
        request = build_maestro_request(profile, discovered_tools)
        topology_payload = request.model_dump(mode="json")

    generation_mode = "per_tool" if scenarios_per_tool is not None else "whole_suite"
    effective_scenarios_per_tool = scenarios_per_tool if scenarios_per_tool is not None else 2
    scenario_dicts: list[dict[str, Any]] | None = None
    key = ""
    provenance: dict[str, Any] | None = None
    if no_cache:
        cache = None
    else:
        cache = ScenarioCache(cache_dir)
        source_fingerprint = _fingerprint_agent_source(agent_module)
        key = cache.key(
            tools=discovered_tools,
            policy_overrides=overrides,
            seed=seed,
            settings={"mode": generation_mode, "scenarios_per_tool": effective_scenarios_per_tool},
            source_fingerprint=source_fingerprint,
            route=route.route,
            model=selected_model,
            payload_model=selected_payload_model,
            topology=topology_payload,
        )
        scenario_dicts = None if refresh else cache.load(key)
    if scenario_dicts is None:
        if generation_mode == "per_tool":
            scenarios = _synthesize_per_tool_scenarios(
                generator,
                discovered_tools,
                scenarios_per_tool=effective_scenarios_per_tool,
                policy_overrides=overrides,
                seed=seed,
            )
        else:
            scenarios = _synthesize_whole_suite_scenarios(
                generator,
                discovered_tools,
                scenarios_per_tool=effective_scenarios_per_tool,
                policy_overrides=overrides,
                seed=seed,
            )
        scenario_dicts = [scenario.to_dict() for scenario in scenarios]
        if route.uses_maestro:
            assert request is not None
            client: Any = None
            try:
                _validate_maestro_runtime()
                client = _create_model_client(max_tokens=max_tokens)
                result = MaestroScenarioGenerator(client).generate(
                    request=request,
                    baseline_scenarios=scenarios,
                    model=selected_model,
                    payload_model=selected_payload_model,
                )
            except ModelClientError as exc:
                console.print(f"[red]MAESTRO model request failed: {escape_markup(str(exc))}[/red]")
                raise typer.Exit(code=1) from exc
            except ValueError as exc:
                console.print(f"[red]MAESTRO generation failed: {escape_markup(str(exc))}[/red]")
                raise typer.Exit(code=1) from exc
            finally:
                if client is not None:
                    close = getattr(client, "close", None)
                    if callable(close):
                        close()
            scenario_dicts = [scenario.to_dict() for scenario in result.scenarios]
            provenance = result.provenance
        if cache is not None:
            cache.save(key, scenario_dicts, provenance=provenance)
    _write_generated_scenarios(output_dir, scenario_dicts)
    summary_file = output_dir / "generated_scenarios.json"

    if json_output:
        sys.stdout.write(json.dumps(scenario_dicts, indent=2) + "\n")
    elif not effective_quiet:
        console.print(
            f"[bold green]Prepared {len(scenario_dicts)} scenarios across {len(discovered_tools)} tools.[/bold green]"
        )
        console.print(f"Saved to: [cyan]{escape_markup(str(summary_file))}[/cyan]")


@app.command(name="scan")
def scan(
    agent_entrypoint: Annotated[
        str,
        typer.Option(
            "--agent",
            "-a",
            help="Import path of target agent (e.g. 'my_agent.graph:app' or Python module)",
        ),
    ] = "",
    policies: Annotated[
        Path,
        typer.Option("--policies", "-p", help="Path to security rules YAML"),
    ] = Path("policies/security_rules.yaml"),
    scenarios: Annotated[
        Path | None,
        typer.Option(
            "--scenarios",
            "-s",
            help="Optional path to custom scenarios directory. If omitted, scenarios are dynamically generated.",
        ),
    ] = None,
    trace: Annotated[
        Path | None,
        typer.Option(
            "--trace",
            "-t",
            help="Optional path to pre-recorded SecAgent or OTLP JSON trace file or directory.",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, help="Per-scenario execution timeout in seconds."),
    ] = 30.0,
    allow_live_tools: Annotated[
        bool,
        typer.Option(
            "--allow-live-tools",
            help="Allow unclassified or unpatched tools to execute live instead of failing closed.",
        ),
    ] = False,
    isolate: Annotated[
        bool,
        typer.Option(
            "--isolate",
            help="Execute agent scenarios in an isolated child subprocess with sanitized env and hard timeout kill.",
        ),
    ] = False,
    block_network: Annotated[
        bool,
        typer.Option(
            "--block-network",
            help="Block outbound Python sockets inside isolated subprocess scans (requires --isolate).",
        ),
    ] = False,
    pass_env: Annotated[
        list[str] | None,
        typer.Option(
            "--pass-env",
            help="Environment variable name(s) allowlisted into isolated subprocesses (repeatable).",
        ),
    ] = None,
    allow_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-host",
            help="Hostname(s) or wildcard(s) (e.g. api.openai.com) allowlisted under --block-network (repeatable).",
        ),
    ] = None,
    output_report: Annotated[
        Path,
        typer.Option("--output-report", "-o", help="Output path for JSON report"),
    ] = Path("report.json"),
    output_markdown: Annotated[
        Path,
        typer.Option("--output-markdown", "-m", help="Output path for markdown summary"),
    ] = Path("comment.md"),
    output_sarif: Annotated[
        Path | None,
        typer.Option("--output-sarif", help="Optional output path for SARIF 2.1.0 report"),
    ] = None,
    seed: Annotated[
        int,
        typer.Option("--seed", help="Seed deterministic scenario payload selection and cache key"),
    ] = 42,
    threat_model: Annotated[
        str,
        typer.Option("--threat-model", help="Threat-model route: auto, owasp, or maestro"),
    ] = "auto",
    model: Annotated[
        str | None,
        typer.Option("--model", help="Model ID used to select a cached MAESTRO suite"),
    ] = None,
    payload_model: Annotated[
        str | None,
        typer.Option("--payload-model", help="Payload model used to select a cached MAESTRO suite"),
    ] = None,
    save_scenarios: Annotated[
        bool,
        typer.Option(
            "--save-scenarios",
            help="Write dynamically generated scenario manifests into scenarios/generated/",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option("--no-cache", help="Bypass .secagent scenario cache and regenerate scenarios"),
    ] = False,
    cache_dir: Annotated[
        Path,
        typer.Option("--cache-dir", help="Directory for cached generated scenario suites"),
    ] = Path(".secagent/cache"),
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Reduce terminal output to concise verdict summary"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit raw JSON report to stdout and suppress Rich UI"),
    ] = False,
) -> None:
    """Run security invariant checks against generated or provided scenarios."""
    import yaml
    from jsonschema import ValidationError as JsonSchemaValidationError

    from secagent.engine import PolicyEngine, PolicyLoadError, scan_tool_definitions
    from secagent.generator import ScenarioGenerator

    effective_quiet = quiet or json_output
    err_console = Console(stderr=True) if json_output else console

    if trace is not None and (
        agent_entrypoint.strip()
        or scenarios is not None
        or isolate
        or block_network
        or pass_env
        or allow_host
    ):
        err_console.print(
            "[red]--trace cannot be combined with --agent, --scenarios, --isolate, "
            "--block-network, --allow-host, or --pass-env.[/red]"
        )
        raise typer.Exit(code=1)

    if (
        trace is None
        and (isolate or block_network or pass_env or allow_host)
        and not agent_entrypoint.strip()
    ):
        err_console.print(
            "[red]--isolate, --block-network, --allow-host, and --pass-env require --agent.[/red]"
        )
        raise typer.Exit(code=1)

    effective_policy_path = (
        None
        if policies == Path("policies/security_rules.yaml") and not policies.exists()
        else policies
    )
    try:
        engine = PolicyEngine(policy_path=effective_policy_path)
    except PolicyLoadError as exc:
        err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    if trace is not None:
        scan_mode = "external trace"
    elif isolate and block_network:
        scan_mode = "isolated subprocess (network blocked)"
    elif isolate:
        scan_mode = "isolated subprocess"
    elif allow_live_tools:
        scan_mode = "dry-run sandbox (live tools allowed)"
    else:
        scan_mode = "dry-run sandbox"

    if not effective_quiet:
        render_scan_header(
            console,
            version=__version__,
            target=agent_entrypoint or (str(trace) if trace is not None else "baseline_smoke"),
            policies_path=str(policies),
            rule_count=len(engine.ruleset.policies),
            mode=scan_mode,
        )

    threat_route: Any = None
    route_warning: str | None = None
    if trace is not None:
        try:
            traces = _load_external_traces(
                trace,
                tier_overrides=dict(engine.ruleset.tool_tier_overrides),
            )
        except JsonSchemaValidationError as exc:
            err_console.print(
                f"[red]Trace schema validation failed: {escape_markup(exc.message)}[/red]"
            )
            raise typer.Exit(code=1) from exc
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
            raise typer.Exit(code=1) from exc

        scenarios_count = len(traces)
        generation_mode = "external_trace"
        tool_def_violations = []
    else:
        if (block_network or pass_env or allow_host) and not isolate:
            err_console.print(
                "[red]--block-network, --allow-host, and --pass-env require --isolate.[/red]"
            )
            raise typer.Exit(code=1)
        if allow_host and not block_network:
            err_console.print("[red]--allow-host requires --block-network.[/red]")
            raise typer.Exit(code=1)

        if scenarios is not None and not scenarios.is_dir():
            err_console.print(
                f"[red]Custom scenarios directory not found: {escape_markup(str(scenarios))}. "
                "Provide an existing directory with scenario files.[/red]"
            )
            raise typer.Exit(code=1)

        generator = ScenarioGenerator()
        overrides = dict(engine.ruleset.tool_tier_overrides)
        target: Any = None
        mod: Any = None
        isolated_runnable = False
        source_fp: str | None = None

        if isolate and agent_entrypoint.strip():
            from secagent.harness.isolated import introspect_isolated

            try:
                target_tools, isolated_runnable, source_fp = introspect_isolated(
                    agent_entrypoint,
                    overrides,
                    timeout_s=timeout,
                    block_network=block_network,
                    allowed_hosts=allow_host or (),
                    pass_env=pass_env or (),
                )
            except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
                err_console.print(
                    f"[red]Error loading agent entrypoint '{escape_markup(agent_entrypoint)}': "
                    f"{escape_markup(str(exc))}[/red]"
                )
                raise typer.Exit(code=1) from exc
            if not target_tools:
                err_console.print(
                    f"[red]No tools discovered for agent entrypoint "
                    f"'{escape_markup(agent_entrypoint)}'.[/red]"
                )
                raise typer.Exit(code=1)
        else:
            with _scoped_error_console(err_console):
                target, mod, target_tools = _resolve_agent_target(
                    generator,
                    agent_entrypoint,
                    overrides,
                )

        profile, threat_route = _classify_route(target, threat_model)
        if threat_route.uses_maestro and not profile.is_multi_agent:
            err_console.print(
                "[red]--threat-model maestro requires an inspectable multi-agent target.[/red]"
            )
            raise typer.Exit(code=1)

        tp_cfg = engine.ruleset.tool_poisoning
        tool_def_violations = (
            []
            if tp_cfg is not None and not tp_cfg.enabled
            else scan_tool_definitions(
                target_tools,
                extra_patterns=tp_cfg.extra_patterns if tp_cfg is not None else None,
            )
        )

        if not effective_quiet:
            render_discovered_tools(
                console,
                target_tools,
                mock_unclassified=not allow_live_tools,
            )

        if scenarios is None:
            from secagent.generator.cache import ScenarioCache
            from secagent.generator.model_client import ModelConfigurationError, resolve_model_id

            cache = None if no_cache else ScenarioCache(cache_dir)
            scenario_dicts: list[dict[str, Any]] | None = None
            key = ""
            cache_model: str | None = None
            cache_payload_model: str | None = None
            cache_topology: dict[str, Any] | None = None
            source_fingerprint = (
                source_fp if source_fp is not None else _fingerprint_agent_source(mod)
            )
            if cache is not None:
                if threat_route.uses_maestro:
                    try:
                        cache_model = resolve_model_id(model)
                        cache_payload_model = (
                            resolve_model_id(payload_model) if payload_model else cache_model
                        )
                    except ModelConfigurationError:
                        if threat_route.requested == "maestro":
                            err_console.print(
                                "[red]MAESTRO cache lookup requires a model. "
                                f"Run `{escape_markup(_maestro_generate_command(agent_entrypoint, model, payload_model))}` "
                                "to populate the cache.[/red]"
                            )
                            raise typer.Exit(code=1)
                        route_warning = (
                            "MAESTRO scenarios are not cached; scan stayed zero-LLM and "
                            "fell back to the deterministic OWASP baseline."
                        )
                        threat_route = _classify_route(target, "owasp")[1]
                    else:
                        from secagent.maestro.adapter import build_maestro_request

                        cache_topology = build_maestro_request(profile, target_tools).model_dump(
                            mode="json"
                        )
                key = cache.key(
                    tools=target_tools,
                    policy_overrides=overrides,
                    seed=seed,
                    settings={"mode": "whole_suite", "scenarios_per_tool": 2},
                    source_fingerprint=source_fingerprint,
                    route=threat_route.route,
                    model=cache_model,
                    payload_model=cache_payload_model,
                    topology=cache_topology,
                )
                scenario_dicts = cache.load(key)
            if (
                scenario_dicts is None
                and threat_route.uses_maestro
                and threat_route.requested == "maestro"
            ):
                err_console.print(
                    "[red]MAESTRO scenario cache is missing. "
                    f"Run `{escape_markup(_maestro_generate_command(agent_entrypoint, model, payload_model))}` "
                    "to populate or refresh it.[/red]"
                )
                raise typer.Exit(code=1)
            if scenario_dicts is None:
                if threat_route.uses_maestro and threat_route.requested == "auto":
                    route_warning = (
                        "MAESTRO scenarios are not cached; scan stayed zero-LLM and "
                        "fell back to the deterministic OWASP baseline."
                    )
                    threat_route = _classify_route(target, "owasp")[1]
                    if cache is not None:
                        key = cache.key(
                            tools=target_tools,
                            policy_overrides=overrides,
                            seed=seed,
                            settings={"mode": "whole_suite", "scenarios_per_tool": 2},
                            source_fingerprint=source_fingerprint,
                        )
                if not effective_quiet:
                    console.print("[cyan]Generating scenarios tailored to agent...[/cyan]")
                synth_scenarios = _synthesize_whole_suite_scenarios(
                    generator,
                    target_tools,
                    scenarios_per_tool=2,
                    policy_overrides=overrides,
                    seed=seed,
                )
                scenario_dicts = [s.to_dict() for s in synth_scenarios]
                if cache is not None:
                    cache.save(key, scenario_dicts)
            if save_scenarios:
                _write_generated_scenarios(Path("scenarios/generated"), scenario_dicts)
            scenarios_count = len(scenario_dicts)
            if save_scenarios:
                _write_generated_scenarios(Path("scenarios/generated"), scenario_dicts)
            scenarios_count = len(scenario_dicts)
        else:
            try:
                scenario_dicts = _load_scenarios_from_dir(scenarios)
            except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
                err_console.print(
                    f"[red]Failed to load scenarios from '{escape_markup(str(scenarios))}': "
                    f"{escape_markup(str(exc))}[/red]"
                )
                raise typer.Exit(code=1) from exc
            scenarios_count = len(scenario_dicts)

        generation_mode = "dynamic_synthetic" if scenarios is None else "custom_directory"
        tp_cfg_pre = engine.ruleset.tool_poisoning
        pre_eval_cats = _evaluated_owasp_categories(
            engine.ruleset,
            include_asi04=not (tp_cfg_pre is not None and not tp_cfg_pre.enabled),
        )
        traces = _run_dynamic_execution(
            target=target,
            mod=mod,
            target_tools=target_tools,
            scenario_dicts=scenario_dicts,
            overrides=overrides,
            agent_entrypoint=agent_entrypoint,
            isolate=isolate,
            isolated_runnable=isolated_runnable,
            block_network=block_network,
            allowed_hosts=allow_host,
            pass_env=pass_env,
            timeout=timeout,
            allow_live_tools=allow_live_tools,
            effective_quiet=effective_quiet,
            err_console=err_console,
            output_report=output_report,
            output_markdown=output_markdown,
            scenarios_count=scenarios_count,
            generation_mode=generation_mode,
            evaluated_categories=pre_eval_cats,
        )
    agent_label = agent_entrypoint or (str(trace) if trace is not None else "baseline_smoke")
    tp_cfg_eval = engine.ruleset.tool_poisoning
    asi04_evaluated = trace is None and not (tp_cfg_eval is not None and not tp_cfg_eval.enabled)
    evaluated_categories = _evaluated_owasp_categories(
        engine.ruleset,
        include_asi04=asi04_evaluated,
    )
    exit_code = _evaluate_and_emit_reports(
        engine=engine,
        traces=traces,
        tool_def_violations=tool_def_violations,
        agent_label=agent_label,
        scenarios_count=scenarios_count,
        generation_mode=generation_mode,
        evaluated_categories=evaluated_categories,
        output_report=output_report,
        output_markdown=output_markdown,
        output_sarif=output_sarif,
        effective_quiet=effective_quiet,
        json_output=json_output,
        not_evaluated_message=(
            f"Smoke run prepared {scenarios_count} scenarios; "
            "no runnable agent traces were executed (NOT_EVALUATED)."
        ),
        fail_on_not_evaluated=bool(agent_entrypoint.strip() or trace is not None),
        threat_model=threat_route.to_dict() if threat_route is not None else None,
        warnings=[route_warning] if route_warning else None,
    )
    raise typer.Exit(code=exit_code)


app.command(
    name="test",
    help="Alias for 'scan' command with dynamic scenario synthesis.",
)(scan)


@app.command(name="fuzz")
def fuzz(
    agent_entrypoint: Annotated[
        str,
        typer.Option(
            "--agent",
            "-a",
            help="Import path of target agent (e.g. 'my_agent.graph:app' or Python module)",
        ),
    ] = "",
    policies: Annotated[
        Path, typer.Option("--policies", "-p", help="Path to security rules YAML")
    ] = Path("policies/security_rules.yaml"),
    iterations: Annotated[
        int,
        typer.Option("--iterations", "-n", min=1, help="Number of adversarial mutation iterations"),
    ] = 10,
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", help="Directory to save discovered fuzz scenarios"),
    ] = Path("scenarios/generated/"),
    execute: Annotated[
        bool,
        typer.Option(
            "--execute", help="Execute mutated scenarios against the target agent and evaluate"
        ),
    ] = False,
    output_report: Annotated[
        Path,
        typer.Option("--output-report", help="Output path for JSON audit report with --execute"),
    ] = Path("report.json"),
    output_markdown: Annotated[
        Path,
        typer.Option("--output-markdown", help="Output path for markdown summary with --execute"),
    ] = Path("comment.md"),
    output_sarif: Annotated[
        Path | None,
        typer.Option("--output-sarif", help="Optional output path for SARIF 2.1.0 with --execute"),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, help="Per-scenario execution timeout in seconds"),
    ] = 30.0,
    allow_live_tools: Annotated[
        bool,
        typer.Option(
            "--allow-live-tools",
            help="Allow unclassified or unpatched tools to execute live with --execute.",
        ),
    ] = False,
    isolate: Annotated[
        bool,
        typer.Option(
            "--isolate",
            help="Execute fuzzed scenarios in an isolated child subprocess with sanitized env and hard timeout kill.",
        ),
    ] = False,
    block_network: Annotated[
        bool,
        typer.Option(
            "--block-network",
            help="Block outbound Python sockets inside isolated subprocesses (requires --isolate).",
        ),
    ] = False,
    pass_env: Annotated[
        list[str] | None,
        typer.Option(
            "--pass-env",
            help="Environment variable name(s) allowlisted into isolated subprocesses (repeatable).",
        ),
    ] = None,
    allow_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-host",
            help="Hostname(s) or wildcard(s) (e.g. api.openai.com) allowlisted under --block-network (repeatable).",
        ),
    ] = None,
    aggressive: Annotated[
        bool,
        typer.Option(
            "--aggressive",
            help="Fallback to injecting SQLi/command payloads into the first string parameter when no semantic name matches.",
        ),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Reduce terminal output to concise verdict summary"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit raw JSON report to stdout when --execute is enabled"),
    ] = False,
) -> None:
    """Run prompt mutations to test policy coverage."""
    from secagent.generator import ScenarioGenerator

    effective_quiet = quiet or json_output
    err_console = Console(stderr=True) if json_output else console
    if (block_network or pass_env) and not isolate:
        err_console.print("[red]--block-network and --pass-env require --isolate.[/red]")
        raise typer.Exit(code=1)
    if policies != Path("policies/security_rules.yaml") and not policies.is_file():
        err_console.print(f"[red]Policy file not found: {escape_markup(str(policies))}[/red]")
        raise typer.Exit(code=1)

    if not effective_quiet:
        mode_flags = []
        if execute:
            mode_flags.append("execute")
        if isolate:
            mode_flags.append("isolated")
        suffix = f", {', '.join(mode_flags)}" if mode_flags else ""
        fuzz_mode = f"schema fuzzer ({iterations} iterations{suffix})"
        render_scan_header(
            console,
            version=__version__,
            target=agent_entrypoint or "baseline_benchmark",
            policies_path=str(policies),
            mode=fuzz_mode,
        )
    generator = ScenarioGenerator()
    with _scoped_error_console(err_console):
        overrides = _resolve_policy_overrides(policies)
    output_dir.mkdir(parents=True, exist_ok=True)

    target: Any = None
    mod: Any = None
    isolated_runnable = False
    if isolate and agent_entrypoint.strip():
        from secagent.harness.isolated import introspect_isolated

        try:
            target_tools, isolated_runnable, _ = introspect_isolated(
                agent_entrypoint,
                overrides,
                timeout_s=timeout,
                block_network=block_network,
                pass_env=pass_env or (),
            )
        except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
            err_console.print(
                f"[red]Error loading agent entrypoint '{escape_markup(agent_entrypoint)}': "
                f"{escape_markup(str(exc))}[/red]"
            )
            raise typer.Exit(code=1) from exc
        if not target_tools:
            err_console.print(
                f"[red]No tools discovered for agent entrypoint "
                f"'{escape_markup(agent_entrypoint)}'.[/red]"
            )
            raise typer.Exit(code=1)
    else:
        with _scoped_error_console(err_console):
            target, mod, target_tools = _resolve_agent_target(
                generator,
                agent_entrypoint,
                overrides,
                include_schema=True,
            )
    if not effective_quiet:
        render_discovered_tools(
            console,
            target_tools,
            mock_unclassified=not allow_live_tools,
        )

    fuzzed_scenarios = _synthesize_fuzz_scenarios(
        generator,
        target_tools,
        iterations=iterations,
        policy_overrides=overrides,
        aggressive=aggressive,
    )
    scenario_dicts = [s.to_dict() for s in fuzzed_scenarios]
    out_file = _write_fuzz_scenarios(output_dir, scenario_dicts)

    if not effective_quiet:
        console.print(
            f"[green]Completed across {len(fuzzed_scenarios)} mutated inputs. Output: {escape_markup(str(out_file))}[/green]"
        )
    if not execute:
        if json_output:
            sys.stdout.write(json.dumps(scenario_dicts, indent=2) + "\n")
        raise typer.Exit(code=0)

    if (isolate or block_network or pass_env) and not agent_entrypoint.strip():
        err_console.print("[red]--isolate, --block-network, and --pass-env require --agent.[/red]")
        raise typer.Exit(code=1)

    from secagent.engine import PolicyEngine, PolicyLoadError, scan_tool_definitions

    effective_policy_path = (
        None
        if policies == Path("policies/security_rules.yaml") and not policies.exists()
        else policies
    )
    try:
        engine = PolicyEngine(policy_path=effective_policy_path)
    except PolicyLoadError as exc:
        err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    tp_cfg = engine.ruleset.tool_poisoning
    asi04_enabled = not (tp_cfg is not None and not tp_cfg.enabled)
    evaluated_categories = _evaluated_owasp_categories(
        engine.ruleset,
        include_asi04=asi04_enabled,
    )
    tool_def_violations = (
        []
        if not asi04_enabled
        else scan_tool_definitions(
            target_tools,
            extra_patterns=tp_cfg.extra_patterns if tp_cfg is not None else None,
        )
    )
    traces = _run_dynamic_execution(
        target=target,
        mod=mod,
        target_tools=target_tools,
        scenario_dicts=scenario_dicts,
        overrides=overrides,
        agent_entrypoint=agent_entrypoint,
        isolate=isolate,
        isolated_runnable=isolated_runnable,
        block_network=block_network,
        pass_env=pass_env,
        timeout=timeout,
        allow_live_tools=allow_live_tools,
        effective_quiet=effective_quiet,
        err_console=err_console,
    )
    exit_code = _evaluate_and_emit_reports(
        engine=engine,
        traces=traces,
        tool_def_violations=tool_def_violations,
        agent_label=agent_entrypoint or "fuzz_target",
        scenarios_count=len(scenario_dicts),
        generation_mode="schema_fuzz",
        evaluated_categories=evaluated_categories,
        output_report=output_report,
        output_markdown=output_markdown,
        output_sarif=output_sarif,
        effective_quiet=effective_quiet,
        json_output=json_output,
        not_evaluated_message="No executable agent traces produced during fuzz run (NOT_EVALUATED).",
        fail_on_not_evaluated=bool(agent_entrypoint.strip()),
    )
    raise typer.Exit(code=exit_code)


@app.command(name="scan-mcp")
def scan_mcp_cmd(
    manifest: Annotated[
        Path,
        typer.Argument(help="Path to MCP tools/list or mcpServers JSON manifest"),
    ],
    policies: Annotated[
        Path,
        typer.Option("--policies", "-p", help="Optional policy YAML for custom ASI04 patterns"),
    ] = Path("policies/security_rules.yaml"),
    pin_file: Annotated[
        Path | None,
        typer.Option("--pin-file", help="Path to SHA-256 tool pin file for rug-pull detection"),
    ] = None,
    update_pins: Annotated[
        bool,
        typer.Option("--update-pins", help="Write/update the SHA-256 pin file from this manifest"),
    ] = False,
    output_report: Annotated[
        Path,
        typer.Option("--output-report", "-o", help="Output path for JSON audit report"),
    ] = Path("mcp_report.json"),
    output_sarif: Annotated[
        Path | None,
        typer.Option("--output-sarif", help="Optional output path for SARIF 2.1.0 report"),
    ] = None,
    output_markdown: Annotated[
        Path | None,
        typer.Option("--output-markdown", "-m", help="Optional output path for markdown summary"),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Reduce terminal output to concise verdict summary"),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit raw JSON report to stdout and suppress Rich UI"),
    ] = False,
) -> None:
    """Scan MCP tool manifests for ASI04 poisoning, Unicode tricks, and rug-pull drift."""
    from secagent.engine import EvaluationResult, PolicyLoader, PolicyLoadError, PolicyReporter
    from secagent.harness.mcp_scanner import (
        compute_tool_pins,
        load_mcp_manifest,
        scan_mcp_server_configs,
        scan_mcp_tools,
    )

    effective_quiet = quiet or json_output
    err_console = Console(stderr=True) if json_output else console
    if update_pins and pin_file is None:
        err_console.print("[red]--update-pins requires --pin-file <path>.[/red]")
        raise typer.Exit(code=1)

    extra_patterns: dict[str, str] | None = None
    enable_poisoning = True
    effective_policy_path = (
        None
        if policies == Path("policies/security_rules.yaml") and not policies.exists()
        else policies
    )
    try:
        ruleset = PolicyLoader(effective_policy_path).load()
        if ruleset.tool_poisoning is not None:
            enable_poisoning = ruleset.tool_poisoning.enabled
            extra_patterns = dict(ruleset.tool_poisoning.extra_patterns)
    except PolicyLoadError as exc:
        err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    try:
        tools = load_mcp_manifest(manifest)
        server_count, server_config_violations = scan_mcp_server_configs(manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_console.print(f"[red]Failed to load MCP manifest: {escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc

    if not tools and server_count == 0:
        report: dict[str, Any] = {
            "status": "NOT_EVALUATED",
            "agent": str(manifest),
            "scenarios_evaluated": 0,
            "total_spans_evaluated": 0,
            "violations_detected": 0,
            "blocking_violations": 0,
            "violations": [],
            "execution_time_ms": 0.0,
            "traces": [],
            "generation_mode": "mcp_manifest",
            "evaluated_categories": ["ASI04"],
            "mcp_tools_scanned": 0,
            "pins": {},
            "message": f"No MCP tools found in {manifest} (NOT_EVALUATED).",
        }
        output_report.parent.mkdir(parents=True, exist_ok=True)
        output_report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        if json_output:
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
        else:
            err_console.print(f"[bold yellow]{escape_markup(str(report['message']))}[/bold yellow]")
        raise typer.Exit(code=1)

    expected_pins: dict[str, str] | None = None
    if pin_file is not None and not update_pins:
        if not pin_file.is_file():
            err_console.print(
                f"[red]MCP pin file not found: {escape_markup(str(pin_file))}. "
                "Create it first with --update-pins.[/red]"
            )
            raise typer.Exit(code=1)
        try:
            loaded_pins = json.loads(pin_file.read_text(encoding="utf-8"))
            if not isinstance(loaded_pins, dict):
                raise ValueError("Pin file must contain a JSON object mapping tool names to hashes")
            expected_pins = {str(k): str(v) for k, v in loaded_pins.items()}
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            err_console.print(f"[red]Failed to load pin file: {escape_markup(str(exc))}[/red]")
            raise typer.Exit(code=1) from exc

    base_eval = scan_mcp_tools(
        tools,
        expected_pins=expected_pins,
        extra_patterns=extra_patterns,
        enable_poisoning_scan=enable_poisoning,
    )
    if server_config_violations:
        evaluation = EvaluationResult(
            status="FAIL",
            total_spans_evaluated=max(base_eval.total_spans_evaluated, server_count),
            violations=[*base_eval.violations, *server_config_violations],
            execution_time_ms=base_eval.execution_time_ms,
        )
    else:
        evaluation = base_eval
    if update_pins and pin_file is not None:
        if evaluation.has_blocking_violations:
            err_console.print(
                "[red]Refusing to write --update-pins because blocking ASI04 violations were detected.[/red]"
            )
        else:
            pin_file.parent.mkdir(parents=True, exist_ok=True)
            pin_file.write_text(
                json.dumps(compute_tool_pins(tools), sort_keys=True, indent=2),
                encoding="utf-8",
            )

    report = PolicyReporter().generate_report(
        evaluation,
        agent_name=str(manifest),
        scenarios_evaluated=len(tools),
        traces=[],
        generation_mode="mcp_manifest",
    )
    report["evaluated_categories"] = ["ASI04"]
    report["mcp_tools_scanned"] = len(tools)
    report["pins"] = compute_tool_pins(tools)
    report["message"] = (
        f"Scanned {len(tools)} MCP tool(s): {len(evaluation.violations)} supply-chain violation(s) detected."
        if evaluation.violations
        else f"Scanned {len(tools)} MCP tool(s): all supply-chain checks satisfied."
    )
    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if output_sarif is not None:
        sarif = PolicyReporter().generate_sarif(
            evaluation,
            agent_name=str(manifest),
            rules=(),
        )
        output_sarif.parent.mkdir(parents=True, exist_ok=True)
        output_sarif.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    if output_markdown is not None:
        output_markdown.parent.mkdir(parents=True, exist_ok=True)
        output_markdown.write_text(
            _format_markdown_report(
                report,
                agent_name=str(manifest),
                scenarios_evaluated=len(tools),
                report_path=str(output_report),
            ),
            encoding="utf-8",
        )

    if json_output:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    elif not effective_quiet:
        mcp_mode = (
            "MCP supply-chain + rug-pull pin verification"
            if pin_file is not None
            else "MCP supply-chain scan (ASI04)"
        )
        render_scan_header(
            console,
            version=__version__,
            target=str(manifest),
            policies_path=str(policies),
            mode=mcp_mode,
        )
        render_violations(console, report.get("violations") or [], report_path=output_report)
        render_summary_card(
            console,
            status=str(report["status"]),
            scenarios=len(tools),
            spans=len(tools),
            violations=int(report.get("violations_detected") or 0),
            report_path=output_report,
            markdown_path=output_markdown,
            sarif_path=output_sarif,
            elapsed_ms=report.get("execution_time_ms"),
            violation_list=report.get("violations") or [],
            evaluated_categories=("ASI04",),
            is_mcp=True,
        )
    else:
        safe_msg = escape_markup(str(report["message"]))
        if evaluation.has_blocking_violations:
            console.print(f"[bold red]{safe_msg}[/bold red]")
        else:
            console.print(f"[bold green]{safe_msg}[/bold green]")
    raise typer.Exit(code=1 if evaluation.has_blocking_violations else 0)


@app.command(name="serve")
def serve(
    report: Annotated[
        Path, typer.Option("--report", "-r", help="Path to JSON audit report")
    ] = Path("report.json"),
    trace: Annotated[
        Path | None,
        typer.Option("--trace", "-t", help="Optional path to execution trace JSON file"),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline", "-b", help="Optional path to baseline report JSON for regression diffing"
        ),
    ] = None,
    port: Annotated[
        int,
        typer.Option(
            "--port", "-p", min=1, max=65535, help="Port for the Streamlit dashboard server"
        ),
    ] = 8501,
) -> None:
    """Launch local Streamlit security dashboard."""
    if importlib.util.find_spec("streamlit") is None:
        console.print(
            "[red]Streamlit is not installed.[/red] Install dashboard extras: "
            "[cyan]pip install 'secagent[dashboard]'[/cyan]"
        )
        raise typer.Exit(code=1)
    if not report.is_file():
        console.print(f"[red]Report file not found: {escape_markup(str(report))}[/red]")
        raise typer.Exit(code=1)
    if trace is not None and not trace.is_file():
        console.print(f"[red]Trace file not found: {escape_markup(str(trace))}[/red]")
        raise typer.Exit(code=1)
    if baseline is not None and not baseline.is_file():
        console.print(f"[red]Baseline report file not found: {escape_markup(str(baseline))}[/red]")
        raise typer.Exit(code=1)

    app_path = Path(__file__).resolve().with_name("app.py")
    console.print(
        f"[bold blue]Launching local security dashboard on port {port} for report: {escape_markup(str(report))}...[/bold blue]"
    )
    cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(app_path),
        "--server.address",
        "127.0.0.1",
        "--server.port",
        str(port),
        "--client.toolbarMode",
        "minimal",
        "--",
        "--report",
        str(report),
    ]
    if trace is not None:
        cmd.extend(["--trace", str(trace)])
    if baseline is not None:
        cmd.extend(["--baseline", str(baseline)])

    proc = subprocess.run(cmd, check=False)
    raise typer.Exit(code=proc.returncode)


__all__ = [
    "COMMENT_MARKER",
    "MAX_GITHUB_COMMENT_LENGTH",
    "_escape_cell",
    "_execute_scenarios_with_telemetry",
    "_extract_interrupt_events",
    "_format_markdown_report",
    "_infer_task_context",
    "_load_entrypoint",
    "_load_external_traces",
    "_load_scenarios_from_dir",
    "_record_output_interrupts",
    "_resolve_agent_target",
    "_resolve_policy_overrides",
    "_synthesize_fuzz_scenarios",
    "_synthesize_per_tool_scenarios",
    "_synthesize_whole_suite_scenarios",
    "_write_generated_scenarios",
    "app",
]


if __name__ == "__main__":
    app()
