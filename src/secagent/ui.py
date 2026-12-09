"""Rich terminal UI components for SecAgent CLI."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.tree import Tree

_TIER_COLORS = {
    "pay": "bold red",
    "admin": "bold magenta",
    "net": "bold yellow",
    "write": "cyan",
    "read": "green",
    "pure": "dim",
}

_SEVERITY_BADGE = {
    "CRITICAL": "[bold white on red] CRIT [/]",
    "HIGH": "[bold black on yellow] HIGH [/]",
    "MEDIUM": "[bold black on cyan] MED  [/]",
    "LOW": "[bold white on blue] LOW  [/]",
}

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_WORDMARK = """[bold cyan]  █▀▀ █▀▀ █▀▀ ▄▀█ █▀▀ █▀▀ █▄░█ ▀█▀[/]
[bold blue]  ▄▄█ ██▄ █▄▄ █▀█ █▄█ ██▄ █░▀█ ░█░[/]"""


def _workspace_status() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    policy_path = Path("policies/security_rules.yaml")
    if policy_path.is_file():
        rows.append(("Policies", f"[cyan]{policy_path}[/] [dim](detected)[/]"))
    else:
        rows.append(("Policies", "[dim]packaged defaults[/]"))

    report_path = Path("report.json")
    if report_path.is_file():
        try:
            data = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return rows
            status = str(data.get("status") or "UNKNOWN")
            violations = int(data.get("violations_detected") or len(data.get("violations") or []))
            color = "green" if status == "PASS" else ("red" if status == "FAIL" else "yellow")
            rows.append(
                (
                    "Last Scan",
                    f"[cyan]{report_path}[/] ([{color}]{escape(status)}[/] · {violations} violations)",
                )
            )
        except (OSError, ValueError, TypeError):
            pass
    return rows


def render_welcome_banner(console: Console, version: str) -> None:
    """Render the bare-command welcome banner with auto-detected workspace status."""
    console.print()
    console.print(_WORDMARK)
    console.print(f"  [dim]v{version} · Deterministic AI Agent Security Gate[/]")
    console.print()

    status_table = Table.grid(padding=(0, 2))
    status_table.add_column(style="dim", justify="right")
    status_table.add_column()
    for label, value in _workspace_status():
        status_table.add_row(label, value)

    status_table.add_row("", "")
    status_table.add_row("[bold]scan[/]", "Run deterministic OWASP security gate")
    status_table.add_row("[bold]scan-mcp[/]", "Audit MCP tool manifests & rug-pull pins")
    status_table.add_row("[bold]generate[/]", "Synthesize & cache adversarial test scenarios")
    status_table.add_row("[bold]fuzz[/]", "Mutate tool inputs and test policy boundaries")
    status_table.add_row("[bold]serve[/]", "Open interactive trace waterfall dashboard")

    console.print(
        Panel(
            status_table,
            title=f"[bold cyan]◆ SecAgent v{version}[/]",
            border_style="dim",
            box=box.ROUNDED,
            padding=(0, 2),
        )
    )
    console.print(
        "  [dim]Try:[/] [cyan]secagent scan --agent examples.finance_agent.agent:app[/] "
        "[dim]·[/] [cyan]--help[/]\n"
    )


def render_scan_header(
    console: Console,
    *,
    version: str,
    target: str,
    policies_path: str,
    rule_count: int | None = None,
    mode: str = "dry-run sandbox",
) -> None:
    """Render a compact rounded header panel at the start of a scan."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", width=10)
    grid.add_column()
    grid.add_row("Target", f"[bold]{escape(target or 'baseline_smoke')}[/]")
    policy_text = f"[cyan]{escape(policies_path)}[/]"
    if rule_count is not None:
        policy_text += f" [dim]({rule_count} rules)[/]"
    grid.add_row("Policies", policy_text)
    grid.add_row("Mode", f"[dim]{escape(mode)}[/]")
    console.print(
        Panel(
            grid,
            title=f"[bold cyan]SecAgent v{version}[/]",
            border_style="dim",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def render_discovered_tools(
    console: Console,
    tools: Sequence[Any],
    dry_run_tiers: frozenset[str] = frozenset({"pay", "admin", "write", "net"}),
    *,
    mock_unclassified: bool = True,
) -> None:
    """Render a compact tree of discovered tools, permission tiers, and sandbox mode."""
    if not tools:
        return
    tree = Tree(f"[bold]Discovered Tools[/] [dim]({len(tools)})[/]")
    for tool in tools:
        name = str(getattr(tool, "name", "unknown"))
        tier = str(getattr(tool, "permission_tier", "read"))
        tier_source = getattr(tool, "tier_source", None)
        tier_style = _TIER_COLORS.get(tier, "white")
        is_mocked = tier in dry_run_tiers or (mock_unclassified and tier_source == "default")
        sandbox_tag = "[dim cyan]MOCKED[/]" if is_mocked else "[dim green]LIVE[/]"
        tree.add(f"{escape(name):<22} [{tier_style}]{escape(tier):<6}[/] {sandbox_tag}")
    console.print(tree)


_OWASP_TRACKS = ("ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI08", "ASI10")


def _format_evidence_summary(evidence: Any, max_len: int = 120) -> str:
    """Format a compact single-line evidence preview for terminal diagnostic cards."""
    if not isinstance(evidence, dict) or not evidence:
        return ""
    parts: list[str] = []
    for key in list(evidence.keys())[:3]:
        val = evidence[key]
        val_str = json.dumps(val, default=str) if isinstance(val, (dict, list)) else str(val)
        parts.append(f"{key}={val_str}")
    text = ", ".join(parts)
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def render_owasp_strip(
    console: Console,
    violations: Sequence[dict[str, Any]],
    *,
    evaluated_categories: Sequence[str] | None = None,
) -> None:
    """Render a compact 1-line OWASP ASI pass/fail scorecard fitting within 80 columns."""
    counts: dict[str, int] = {}
    for v in violations:
        cat = str(v.get("owasp_category") or "")
        code = cat.split(":", 1)[0].split("-", 1)[0].strip().upper()
        if code:
            counts[code] = counts.get(code, 0) + 1

    evaluated = (
        {c.upper() for c in evaluated_categories} if evaluated_categories is not None else None
    )
    chips: list[str] = []
    for code in _OWASP_TRACKS:
        n = counts.get(code, 0)
        if n:
            chips.append(f"[bold red]{code} ✗({n})[/]")
        elif evaluated is not None and code not in evaluated:
            chips.append(f"[dim]{code} –[/]")
        else:
            chips.append(f"[green]{code} ✓[/]")
    console.print("  [dim]OWASP[/] " + " ".join(chips))


def render_violations(
    console: Console,
    violations: Sequence[dict[str, Any]],
    *,
    max_display: int = 5,
    report_path: Path | None = None,
) -> None:
    """Render Semgrep/Ruff-style diagnostic cards grouped by (rule_id, tool_name) and sorted by severity."""
    if not violations:
        return

    grouped: dict[tuple[str, str], tuple[dict[str, Any], int]] = {}
    for v in violations:
        key = (
            str(v.get("rule_id") or "UNKNOWN"),
            str(v.get("offending_tool_name") or "unknown"),
        )
        if key in grouped:
            first_v, count = grouped[key]
            grouped[key] = (first_v, count + 1)
        else:
            grouped[key] = (v, 1)

    groups = sorted(
        grouped.values(),
        key=lambda pair: _SEVERITY_ORDER.get(str(pair[0].get("severity") or "HIGH").upper(), 99),
    )
    console.print()
    for v, count in groups[:max_display]:
        severity = str(v.get("severity") or "HIGH")
        badge = _SEVERITY_BADGE.get(severity, f"[bold]{escape(severity)}[/]")
        rule_id = escape(str(v.get("rule_id") or "UNKNOWN"))
        rule_name = escape(str(v.get("rule_name") or ""))
        owasp = escape(str(v.get("owasp_category") or "UNKNOWN"))
        tool = escape(str(v.get("offending_tool_name") or "unknown"))
        raw_span_id = str(v.get("offending_span_id") or "unknown")
        span_id = escape(raw_span_id)
        raw_step = v.get("offending_step_index")
        if isinstance(raw_step, int) and not isinstance(raw_step, bool) and raw_step < 0:
            step_suffix = " · [dim]static definition[/]"
        else:
            step_suffix = f" · step #{escape(str(raw_step if raw_step is not None else '?'))}"
        evidence_text = _format_evidence_summary(v.get("evidence"))
        remediation = escape(str(v.get("remediation") or ""))
        count_suffix = f" [bold yellow](×{count})[/]" if count > 1 else ""

        tree = Tree(f"{badge} [bold]{rule_id}[/] [dim]· {rule_name}[/]{count_suffix}")
        tree.add(f"[dim]OWASP   [/] {owasp}")
        tree.add(f"[dim]Span    [/] [cyan]{tool}[/] ([dim]{span_id}[/]){step_suffix}")
        if evidence_text:
            tree.add(f"[dim]Evidence[/] [dim]{escape(evidence_text)}[/]")
        if remediation:
            tree.add(f"[dim]Fix     [/] [green]{remediation}[/]")
        console.print(tree)

    if len(groups) > max_display:
        target_report = escape(str(report_path or "report.json"))
        console.print(
            f"\n  [dim]... showing {max_display} of {len(groups)} violation groups "
            f"({len(violations)} total — see {target_report} for full details).[/]"
        )


def render_summary_card(
    console: Console,
    *,
    status: str,
    scenarios: int,
    spans: int,
    violations: int,
    report_path: Path,
    markdown_path: Path | None = None,
    sarif_path: Path | None = None,
    elapsed_ms: float | None = None,
    violation_list: Sequence[dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    evaluated_categories: Sequence[str] | None = None,
    is_mcp: bool = False,
    warn_only: bool = False,
) -> None:
    """Render the final verdict summary card with next-step instructions."""
    effective_status = "WARN" if (status == "FAIL" and warn_only) else status
    border = (
        "green"
        if effective_status == "PASS"
        else ("red" if effective_status in {"FAIL", "ERROR"} else "yellow")
    )
    verdict_style = f"bold {border}"
    artifact_parts = [str(report_path)]
    if markdown_path is not None and markdown_path != report_path:
        artifact_parts.append(str(markdown_path))
    if sarif_path is not None:
        artifact_parts.append(str(sarif_path))
    artifacts = " · ".join(artifact_parts)

    timing = f" · {elapsed_ms:.1f} ms" if elapsed_ms is not None else ""
    count_summary = (
        f"Tools: {scenarios} · Violations: {violations}{timing}"
        if is_mcp
        else f"Scenarios: {scenarios} · Spans: {spans} · Violations: {violations}{timing}"
    )
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", width=10)
    grid.add_column()
    grid.add_row(
        "Verdict",
        f"[{verdict_style}]{escape(effective_status)}[/]  [dim]{count_summary}[/]",
    )
    if isinstance(coverage, dict) and coverage.get("total_traces"):
        rate_pct = int(round(float(coverage.get("tool_invocation_rate", 0.0)) * 100))
        cov_text = (
            f"{coverage.get('scenarios_with_tool_calls', 0)}/{coverage.get('total_traces', 0)} "
            f"scenarios invoked tools ({rate_pct}%)"
        )
        util_rate = coverage.get("utility_pass_rate")
        if util_rate is not None:
            cov_text += f" · Utility pass: {int(round(float(util_rate) * 100))}%"
        if coverage.get("low_coverage_warning"):
            cov_text = f"[bold yellow]LOW COVERAGE:[/] {cov_text}"
        grid.add_row("Coverage", cov_text)
    grid.add_row("Artifacts", f"[cyan]{escape(artifacts)}[/]")
    grid.add_row("Next", f"[cyan]secagent serve --report {escape(str(report_path))}[/]")

    console.print()
    if status != "NOT_EVALUATED" and violation_list is not None:
        render_owasp_strip(console, violation_list, evaluated_categories=evaluated_categories)
        console.print()
    console.print(
        Panel(
            grid,
            title="[bold]Summary[/]",
            border_style=border,
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def make_progress(console: Console, *, quiet: bool = False) -> Progress:
    """Create a Rich progress bar disabled automatically in CI/pipes/quiet mode."""
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=24),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=quiet or not console.is_terminal,
    )
