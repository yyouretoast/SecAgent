"""Execution, reporting, and scenario helpers backing the SecAgent Typer CLI."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape as escape_markup

from secagent import __version__
from secagent.engine.markdown import format_markdown_report
from secagent.ui import (
    render_scan_header,
    render_summary_card,
    render_violations,
)


def evaluated_owasp_categories(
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


def all_dynamic_traces_errored(traces: list[dict[str, Any]]) -> bool:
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


def write_error_report(
    *,
    output_report: Path | None,
    output_markdown: Path | None,
    agent_label: str,
    scenarios_count: int,
    generation_mode: str,
    evaluated_categories: list[str] | None,
    message: str,
) -> dict[str, Any]:
    """Write a structured ERROR report.json and matching Markdown triage summary."""
    err_report: dict[str, Any] = {
        "status": "ERROR",
        "agent": agent_label or "unknown",
        "scenarios_evaluated": scenarios_count,
        "total_spans_evaluated": 0,
        "violations_detected": 0,
        "blocking_violations": 0,
        "violations": [],
        "execution_time_ms": 0.0,
        "traces": [],
        "generation_mode": generation_mode,
        "evaluated_categories": evaluated_categories or [],
        "message": message,
    }
    if output_report is not None:
        output_report.parent.mkdir(parents=True, exist_ok=True)
        output_report.write_text(json.dumps(err_report, indent=2), encoding="utf-8")
        if output_markdown is not None:
            comment = format_markdown_report(
                err_report,
                agent_name=agent_label or "unknown",
                scenarios_evaluated=scenarios_count,
                report_path=str(output_report),
            )
            output_markdown.parent.mkdir(parents=True, exist_ok=True)
            output_markdown.write_text(comment, encoding="utf-8")
    return err_report


def effective_policy_path(policies: Path) -> Path | None:
    return (
        None
        if policies == Path("policies/security_rules.yaml") and not policies.exists()
        else policies
    )


def load_policy_engine_or_exit(policies: Path, err_console: Console) -> Any:
    from secagent.engine import PolicyEngine, PolicyLoadError

    try:
        return PolicyEngine(policy_path=effective_policy_path(policies))
    except PolicyLoadError as exc:
        err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
        raise typer.Exit(code=1) from exc


def validate_isolation_options(
    *,
    isolate: bool,
    block_network: bool,
    pass_env: list[str] | None,
    allow_host: list[str] | None,
    err_console: Console,
) -> None:
    if (block_network or pass_env or allow_host) and not isolate:
        err_console.print(
            "[red]--block-network, --allow-host, and --pass-env require --isolate.[/red]"
        )
        raise typer.Exit(code=1)
    if allow_host and not block_network:
        err_console.print("[red]--allow-host requires --block-network.[/red]")
        raise typer.Exit(code=1)


def introspect_isolated_or_exit(
    agent_entrypoint: str,
    overrides: dict[str, str],
    *,
    timeout: float,
    block_network: bool,
    allow_host: list[str] | None,
    pass_env: list[str] | None,
    err_console: Console,
) -> tuple[list[Any], bool, str]:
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
    return target_tools, isolated_runnable, source_fp


def run_dynamic_execution(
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
    console: Console,
    err_console: Console,
    output_report: Path | None = None,
    output_markdown: Path | None = None,
    scenarios_count: int = 0,
    generation_mode: str = "dynamic_synthetic",
    evaluated_categories: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Execute scenarios either in isolated subprocesses or in-process dry-run sandbox."""
    from jsonschema import ValidationError as JsonSchemaValidationError

    from secagent.harness.executor import execute_scenarios_with_telemetry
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
        return execute_scenarios_with_telemetry(
            target,
            mod,
            target_tools,
            scenario_dicts,
            overrides,
            console=console,
            timeout_s=timeout,
            quiet=effective_quiet,
            strict_sandbox=not allow_live_tools,
            mock_unclassified=not allow_live_tools,
            mock_mode="rich",
        )
    except SandboxError as exc:
        err_msg = f"Sandbox error: {exc}"
        write_error_report(
            output_report=output_report,
            output_markdown=output_markdown,
            agent_label=agent_entrypoint or "unknown",
            scenarios_count=scenarios_count,
            generation_mode=generation_mode,
            evaluated_categories=evaluated_categories,
            message=err_msg,
        )
        err_console.print(f"[red]{escape_markup(err_msg)}[/red]")
        raise typer.Exit(code=1) from exc
    except (RuntimeError, json.JSONDecodeError) as exc:
        err_msg = f"Isolated execution failed: {exc}"
        write_error_report(
            output_report=output_report,
            output_markdown=output_markdown,
            agent_label=agent_entrypoint or "unknown",
            scenarios_count=scenarios_count,
            generation_mode=generation_mode,
            evaluated_categories=evaluated_categories,
            message=err_msg,
        )
        err_console.print(f"[red]{escape_markup(err_msg)}[/red]")
        raise typer.Exit(code=1) from exc
    except JsonSchemaValidationError as exc:
        err_msg = f"Trace schema validation failed: {exc.message}"
        write_error_report(
            output_report=output_report,
            output_markdown=output_markdown,
            agent_label=agent_entrypoint or "unknown",
            scenarios_count=scenarios_count,
            generation_mode=generation_mode,
            evaluated_categories=evaluated_categories,
            message=err_msg,
        )
        err_console.print(f"[red]{escape_markup(err_msg)}[/red]")
        raise typer.Exit(code=1) from exc


def evaluate_and_emit_reports(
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
    console: Console,
    not_evaluated_message: str,
    fail_on_not_evaluated: bool,
) -> int:
    """Evaluate traces, emit JSON/SARIF/Markdown artifacts, render output, and return exit code."""
    from secagent.engine import EvaluationResult, PolicyReporter, evaluation_status

    if traces:
        base_eval = engine.evaluate_traces(traces)
        if tool_def_violations:
            merged_violations = [*tool_def_violations, *base_eval.violations]
            evaluation = EvaluationResult(
                status=evaluation_status(merged_violations),
                total_spans_evaluated=base_eval.total_spans_evaluated,
                violations=merged_violations,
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
        all_errored = generation_mode != "external_trace" and all_dynamic_traces_errored(traces)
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
            status=evaluation_status(tool_def_violations),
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

    comment = format_markdown_report(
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
            warn_only=report["status"] == "WARN",
        )
    else:
        safe_msg = escape_markup(message)
        if report["status"] == "ERROR" or (report["status"] == "FAIL" and exit_code != 0):
            console.print(f"[bold red]{safe_msg}[/bold red]")
        elif report["status"] in {"WARN", "FAIL"}:
            console.print(f"[bold yellow]{safe_msg} (non-blocking WARN only)[/bold yellow]")
        elif report["status"] == "PASS":
            console.print(f"[bold green]{safe_msg}[/bold green]")
        else:
            console.print(f"[bold yellow]{safe_msg}[/bold yellow]")
    return exit_code


def load_or_synthesize_scenarios(
    *,
    generator: Any,
    tools: list[Any],
    overrides: dict[str, str],
    seed: int,
    generation_mode: str,
    scenarios_per_tool: int,
    no_cache: bool,
    cache_dir: Path,
    source_fingerprint: str | None,
    agent_module: Any,
    console: Console,
    err_console: Console,
    fingerprint_fn: Callable[[Any], str],
    synthesize_per_tool: Callable[..., list[Any]],
    synthesize_whole_suite: Callable[..., list[Any]],
    announce_generation: bool = False,
) -> list[dict[str, Any]]:
    from secagent.generator.cache import ScenarioCache

    scenario_dicts: list[dict[str, Any]] | None = None
    cache = None if no_cache else ScenarioCache(cache_dir)
    key = ""
    if cache is not None:
        fp = source_fingerprint if source_fingerprint is not None else fingerprint_fn(agent_module)
        key = cache.key(
            tools=tools,
            policy_overrides=overrides,
            seed=seed,
            settings={"mode": generation_mode, "scenarios_per_tool": scenarios_per_tool},
            source_fingerprint=fp,
        )
        scenario_dicts = cache.load(key)
    if scenario_dicts is None:
        if announce_generation:
            console.print("[cyan]Generating scenarios tailored to agent...[/cyan]")
        synthesizer = (
            synthesize_per_tool if generation_mode == "per_tool" else synthesize_whole_suite
        )
        scenarios = synthesizer(
            generator,
            tools,
            scenarios_per_tool=scenarios_per_tool,
            policy_overrides=overrides,
            seed=seed,
        )
        scenario_dicts = [scenario.to_dict() for scenario in scenarios]
        if cache is not None:
            cache.save(key, scenario_dicts)
    return scenario_dicts


def run_scan_mcp(
    *,
    manifest: Path,
    policies: Path,
    pin_file: Path | None,
    update_pins: bool,
    output_report: Path,
    output_sarif: Path | None,
    output_markdown: Path | None,
    quiet: bool,
    json_output: bool,
    console: Console,
) -> int:
    """Execute ``secagent scan-mcp`` and return exit code."""
    from secagent.engine import (
        EvaluationResult,
        PolicyLoader,
        PolicyLoadError,
        PolicyReporter,
        evaluation_status,
    )
    from secagent.harness.mcp_scanner import (
        build_pin_document,
        compute_manifest_sha256,
        compute_tool_pins,
        load_mcp_manifest,
        load_pin_file,
        scan_mcp_server_configs,
        scan_mcp_tools,
    )

    effective_quiet = quiet or json_output
    err_console = Console(stderr=True) if json_output else console
    if update_pins and pin_file is None:
        err_console.print("[red]--update-pins requires --pin-file <path>.[/red]")
        return 1

    extra_patterns: dict[str, str] | None = None
    enable_poisoning = True
    try:
        ruleset = PolicyLoader(effective_policy_path(policies)).load()
        if ruleset.tool_poisoning is not None:
            enable_poisoning = ruleset.tool_poisoning.enabled
            extra_patterns = dict(ruleset.tool_poisoning.extra_patterns)
    except PolicyLoadError as exc:
        err_console.print(f"[red]{escape_markup(str(exc))}[/red]")
        return 1

    try:
        tools = load_mcp_manifest(manifest)
        server_count, server_config_violations = scan_mcp_server_configs(manifest)
        manifest_sha256 = compute_manifest_sha256(manifest)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_console.print(f"[red]Failed to load MCP manifest: {escape_markup(str(exc))}[/red]")
        return 1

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
        if output_markdown is not None:
            output_markdown.parent.mkdir(parents=True, exist_ok=True)
            output_markdown.write_text(
                format_markdown_report(
                    report,
                    agent_name=str(manifest),
                    scenarios_evaluated=0,
                    report_path=str(output_report),
                ),
                encoding="utf-8",
            )
        if json_output:
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
        else:
            err_console.print(f"[bold yellow]{escape_markup(str(report['message']))}[/bold yellow]")
        return 1

    expected_pins: dict[str, str] | None = None
    expected_manifest_sha256: str | None = None
    if pin_file is not None and not update_pins:
        if not pin_file.is_file():
            err_console.print(
                f"[red]MCP pin file not found: {escape_markup(str(pin_file))}. "
                "Create it first with --update-pins.[/red]"
            )
            return 1
        try:
            expected_pins, expected_manifest_sha256 = load_pin_file(pin_file)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            err_console.print(f"[red]Failed to load pin file: {escape_markup(str(exc))}[/red]")
            return 1

    base_eval = scan_mcp_tools(
        tools,
        expected_pins=expected_pins,
        manifest_sha256=manifest_sha256,
        expected_manifest_sha256=expected_manifest_sha256,
        extra_patterns=extra_patterns,
        enable_poisoning_scan=enable_poisoning,
    )
    if server_config_violations:
        merged_violations = [*base_eval.violations, *server_config_violations]
        evaluation = EvaluationResult(
            status=evaluation_status(merged_violations),
            total_spans_evaluated=max(base_eval.total_spans_evaluated, server_count),
            violations=merged_violations,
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
            pin_doc = build_pin_document(tools, manifest_path=manifest)
            pin_file.write_text(json.dumps(pin_doc, sort_keys=True, indent=2), encoding="utf-8")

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
            format_markdown_report(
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
            warn_only=report["status"] == "WARN",
        )
    else:
        safe_msg = escape_markup(str(report["message"]))
        if evaluation.has_blocking_violations:
            console.print(f"[bold red]{safe_msg}[/bold red]")
        elif report["status"] == "WARN":
            console.print(f"[bold yellow]{safe_msg} (non-blocking WARN only)[/bold yellow]")
        else:
            console.print(f"[bold green]{safe_msg}[/bold green]")
    return 1 if evaluation.has_blocking_violations else 0
