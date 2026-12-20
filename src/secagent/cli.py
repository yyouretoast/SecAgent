"""SecAgent Typer CLI orchestrating scan, generate, fuzz, and scan-mcp."""

from __future__ import annotations

import contextvars
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape as escape_markup

from secagent import __version__
from secagent.cli_helpers import (
    evaluate_and_emit_reports,
    evaluated_owasp_categories,
    introspect_isolated_or_exit,
    load_or_synthesize_scenarios,
    load_policy_engine_or_exit,
    run_dynamic_execution,
    run_scan_mcp,
    validate_isolation_options,
    write_error_report,
)
from secagent.engine.markdown import (
    COMMENT_MARKER,
    MAX_GITHUB_COMMENT_LENGTH,
)
from secagent.engine.markdown import (
    escape_cell as _escape_cell,
)
from secagent.engine.markdown import (
    format_markdown_report as _format_markdown_report,
)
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
from secagent.ui import (
    render_discovered_tools,
    render_scan_header,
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


def _load_entrypoint(entrypoint: str) -> tuple[Any, Any]:
    from secagent.harness.introspector import load_entrypoint

    return load_entrypoint(entrypoint)


def _discover_tools(target: Any, mod: Any = None) -> list[Any]:
    from secagent.harness.introspector import discover_tools

    return discover_tools(target, mod)


def _is_runnable_target(target: Any) -> bool:
    from secagent.harness.executor import is_runnable_target

    return is_runnable_target(target)


def _infer_task_context(scenario: Any) -> str:
    from secagent.harness.executor import infer_task_context

    return infer_task_context(scenario)


def _extract_interrupt_events(output: Any) -> list[Any]:
    from secagent.harness.executor import extract_interrupt_events

    return extract_interrupt_events(output)


def _load_external_traces(
    trace_path: Path,
    tier_overrides: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    from secagent.harness.executor import load_external_traces

    return load_external_traces(trace_path, tier_overrides=tier_overrides)


def _record_output_interrupts(callback: Any, output: Any, target_tool: str) -> None:
    from secagent.harness.executor import record_output_interrupts

    record_output_interrupts(callback, output, target_tool)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"secagent {__version__}")
        raise typer.Exit(code=0)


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
        raw_tools = _discover_tools(target, mod)
        discovered = generator.introspect_tools(raw_tools, policy_overrides=overrides)
    except Exception as exc:  # noqa: BLE001 - user entrypoint import/init boundary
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
        _, agent_module, discovered_tools = _resolve_agent_target(
            generator,
            agent_entrypoint,
            overrides,
        )
    if not effective_quiet:
        render_discovered_tools(console, discovered_tools)

    generation_mode = "per_tool" if scenarios_per_tool is not None else "whole_suite"
    effective_scenarios_per_tool = scenarios_per_tool if scenarios_per_tool is not None else 2
    with _scoped_error_console(err_console):
        scenario_dicts = load_or_synthesize_scenarios(
            generator=generator,
            tools=discovered_tools,
            overrides=overrides,
            seed=seed,
            generation_mode=generation_mode,
            scenarios_per_tool=effective_scenarios_per_tool,
            no_cache=no_cache,
            cache_dir=cache_dir,
            source_fingerprint=None,
            agent_module=agent_module,
            console=console,
            err_console=err_console,
            fingerprint_fn=_fingerprint_agent_source,
            synthesize_per_tool=_synthesize_per_tool_scenarios,
            synthesize_whole_suite=_synthesize_whole_suite_scenarios,
        )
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

    from secagent.engine import scan_tool_definitions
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

    engine = load_policy_engine_or_exit(policies, err_console)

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

    if trace is not None:
        try:
            traces = _load_external_traces(
                trace,
                tier_overrides=dict(engine.ruleset.tool_tier_overrides),
            )
        except JsonSchemaValidationError as exc:
            err_msg = f"Trace schema validation failed: {exc.message}"
            write_error_report(
                output_report=output_report,
                output_markdown=output_markdown,
                agent_label=str(trace),
                scenarios_count=0,
                generation_mode="external_trace",
                evaluated_categories=evaluated_owasp_categories(
                    engine.ruleset, include_asi04=False
                ),
                message=err_msg,
            )
            err_console.print(f"[red]{escape_markup(err_msg)}[/red]")
            raise typer.Exit(code=1) from exc
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
            raise typer.Exit(code=1) from exc

        scenarios_count = len(traces)
        generation_mode = "external_trace"
        tool_def_violations = []
    else:
        validate_isolation_options(
            isolate=isolate,
            block_network=block_network,
            pass_env=pass_env,
            allow_host=allow_host,
            err_console=err_console,
        )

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
            target_tools, isolated_runnable, source_fp = introspect_isolated_or_exit(
                agent_entrypoint,
                overrides,
                timeout=timeout,
                block_network=block_network,
                allow_host=allow_host,
                pass_env=pass_env,
                err_console=err_console,
            )
        else:
            with _scoped_error_console(err_console):
                target, mod, target_tools = _resolve_agent_target(
                    generator,
                    agent_entrypoint,
                    overrides,
                )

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
            with _scoped_error_console(err_console):
                scenario_dicts = load_or_synthesize_scenarios(
                    generator=generator,
                    tools=target_tools,
                    overrides=overrides,
                    seed=seed,
                    generation_mode="whole_suite",
                    scenarios_per_tool=2,
                    no_cache=no_cache,
                    cache_dir=cache_dir,
                    source_fingerprint=source_fp,
                    agent_module=mod,
                    console=console,
                    err_console=err_console,
                    fingerprint_fn=_fingerprint_agent_source,
                    synthesize_per_tool=_synthesize_per_tool_scenarios,
                    synthesize_whole_suite=_synthesize_whole_suite_scenarios,
                    announce_generation=not effective_quiet,
                )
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
        pre_eval_cats = evaluated_owasp_categories(
            engine.ruleset,
            include_asi04=not (tp_cfg_pre is not None and not tp_cfg_pre.enabled),
        )
        traces = run_dynamic_execution(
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
            console=console,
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
    evaluated_categories = evaluated_owasp_categories(
        engine.ruleset,
        include_asi04=asi04_evaluated,
    )
    exit_code = evaluate_and_emit_reports(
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
        console=console,
        not_evaluated_message=(
            f"Smoke run prepared {scenarios_count} scenarios; "
            "no runnable agent traces were executed (NOT_EVALUATED)."
        ),
        fail_on_not_evaluated=bool(
            agent_entrypoint.strip()
            or trace is not None
            or (scenarios is not None and scenarios_count == 0)
        ),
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
    validate_isolation_options(
        isolate=isolate,
        block_network=block_network,
        pass_env=pass_env,
        allow_host=allow_host,
        err_console=err_console,
    )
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
        target_tools, isolated_runnable, _ = introspect_isolated_or_exit(
            agent_entrypoint,
            overrides,
            timeout=timeout,
            block_network=block_network,
            allow_host=allow_host,
            pass_env=pass_env,
            err_console=err_console,
        )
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

    if (isolate or block_network or pass_env or allow_host) and not agent_entrypoint.strip():
        err_console.print(
            "[red]--isolate, --block-network, --allow-host, and --pass-env require --agent.[/red]"
        )
        raise typer.Exit(code=1)

    from secagent.engine import scan_tool_definitions

    engine = load_policy_engine_or_exit(policies, err_console)

    tp_cfg = engine.ruleset.tool_poisoning
    asi04_enabled = not (tp_cfg is not None and not tp_cfg.enabled)
    evaluated_categories = evaluated_owasp_categories(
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
    traces = run_dynamic_execution(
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
        console=console,
        err_console=err_console,
        output_report=output_report,
        output_markdown=output_markdown,
        scenarios_count=len(scenario_dicts),
        generation_mode="schema_fuzz",
        evaluated_categories=evaluated_categories,
    )
    exit_code = evaluate_and_emit_reports(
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
        console=console,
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
    exit_code = run_scan_mcp(
        manifest=manifest,
        policies=policies,
        pin_file=pin_file,
        update_pins=update_pins,
        output_report=output_report,
        output_sarif=output_sarif,
        output_markdown=output_markdown,
        quiet=quiet,
        json_output=json_output,
        console=console,
    )
    raise typer.Exit(code=exit_code)


__all__ = [
    "COMMENT_MARKER",
    "MAX_GITHUB_COMMENT_LENGTH",
    "_escape_cell",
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
