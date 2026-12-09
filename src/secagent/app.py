"""Interactive 1-page Streamlit audit dashboard for SecAgent (US-5.5)."""

from __future__ import annotations

import inspect
import json
import os
from pathlib import Path
from typing import Any

from secagent.dashboard.charts import (
    build_owasp_breakdown,
    build_timeline_rows,
    build_waterfall_chart_spec,
)
from secagent.dashboard.data import (
    _OWASP_TRACKS,
    _SEVERITY_ORDER,
    _format_step,
    _parse_display_output,
    _raw_trace_duration_ms,
    _report_flag_explicit,
    _resolve_local_input_path,
    _short_owasp_code,
    _short_pin,
    _total_trace_duration_ms,
    _trace_violation_count,
    diff_violations,
    extract_traces,
    index_violations,
    load_json_document,
    parse_app_args,
    span_violations,
)
from secagent.dashboard.data import (
    safe_int as _safe_int,
)
from secagent.dashboard.demo import (
    _DEMO_PRESETS,
    _build_demo_bundle,
    _get_live_cli_url,
    load_demo_bundle,
    resolve_is_hosted_demo,
)

__all__ = [
    "_build_demo_bundle",
    "_format_step",
    "_parse_display_output",
    "_total_trace_duration_ms",
    "build_owasp_breakdown",
    "build_timeline_rows",
    "build_waterfall_chart_spec",
    "diff_violations",
    "extract_traces",
    "index_violations",
    "load_demo_bundle",
    "load_json_document",
    "main",
    "parse_app_args",
    "render_dashboard",
    "span_violations",
]


def _supports_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        return kwarg in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def _stretch_kwargs(fn: Any) -> dict[str, Any]:
    """Use ``width='stretch'`` on modern Streamlit while keeping 1.35+ compatibility."""
    if _supports_kwarg(fn, "width"):
        return {"width": "stretch"}
    return {"use_container_width": True}


def _opt_kwargs(fn: Any, **kwargs: Any) -> dict[str, Any]:
    """Keep only keyword arguments supported by ``fn`` (preserves Streamlit 1.35+ compatibility)."""
    return {k: v for k, v in kwargs.items() if _supports_kwarg(fn, k)}


def _render_live_cli_tab(cli_url: str | None) -> None:
    import streamlit as st

    st.markdown("#### Interactive SecAgent Rich CLI")
    if cli_url:
        st.caption(
            "Launch the live browser terminal (`ttyd` PTY) to type `secagent` commands or "
            "press `1`–`4` for instant Rich UI demos with animated progress bars."
        )
        link_icon = _opt_kwargs(st.link_button, icon=":material/open_in_new:")
        type_kw = _opt_kwargs(st.link_button, type="primary")
        st.link_button("Launch Interactive Rich CLI", cli_url, **type_kw, **link_icon)
        st.code(
            "# Inside the live terminal:\n"
            "1        # Scan vulnerable finance agent (FAIL + CRIT/HIGH)\n"
            "2        # Scan compliant finance agent (PASS)\n"
            "3        # Audit poisoned MCP manifest (ASI04)\n"
            "4        # Fuzz tool policy boundaries\n"
            "serve    # Print deep link back to this dashboard",
            language="bash",
        )
        if st.checkbox("Embed terminal inline (wide screens)", value=False):
            if hasattr(st, "iframe"):
                st.iframe(
                    cli_url,
                    height=600,
                    width="stretch",
                    alt="SecAgent live interactive Rich CLI terminal",
                )
            else:
                import streamlit.components.v1 as components

                components.iframe(cli_url, height=600, scrolling=True)
        return

    st.caption(
        "Connect a live `ttyd` CLI service (deployed via `Dockerfile.cli` / `render.yaml`) by "
        "setting `SECAGENT_CLI_URL` in your environment or Streamlit Secrets."
    )
    st.code(
        "# Quick local Rich CLI commands:\n"
        "secagent\n"
        "secagent scan --agent examples.finance_agent.agent:vulnerable_app\n"
        "secagent scan-mcp tests/fixtures/mcp/sample_mcp_manifest.json",
        language="bash",
    )


def _render_owasp_badge_strip(
    violations: list[dict[str, Any]],
    *,
    is_mcp: bool = False,
    evaluated_categories: list[str] | None = None,
) -> None:
    import streamlit as st

    counts: dict[str, int] = {}
    for v in violations:
        cat = str(v.get("owasp_category") or "")
        code = cat.split(":", 1)[0].split("-", 1)[0].strip().upper()
        if code:
            counts[code] = counts.get(code, 0) + 1

    evaluated = (
        {str(c).upper() for c in evaluated_categories}
        if evaluated_categories is not None
        else ({"ASI04"} if is_mcp else None)
    )
    badges: list[str] = []
    for code in _OWASP_TRACKS:
        n = counts.get(code, 0)
        if n:
            badges.append(f":red-badge[{code} ✗ ({n})]")
        elif evaluated is not None and code not in evaluated:
            badges.append(f":gray-badge[{code} –]")
        else:
            badges.append(f":green-badge[{code} ✓]")
    st.markdown("**OWASP Agentic Scorecard:** " + " ".join(badges))


def _violation_column_config(st: Any) -> dict[str, Any]:
    return {
        "Rule ID": st.column_config.TextColumn("Rule ID", width=118),
        "Severity": st.column_config.TextColumn("Severity", width=80),
        "Count": st.column_config.NumberColumn("Count", width=64),
        "OWASP": st.column_config.TextColumn("OWASP", width=68),
        "OWASP Category": st.column_config.TextColumn("OWASP Category", width=220),
        "Tool": st.column_config.TextColumn("Tool", width=124),
        "Scenario": st.column_config.TextColumn("Scenario", width=116),
        "Step": st.column_config.TextColumn("Step", width=56),
        "Action": st.column_config.TextColumn("Action", width=86),
        "Remediation": st.column_config.TextColumn("Remediation", width=310),
    }


def render_dashboard(
    report: dict[str, Any],
    traces: list[dict[str, Any]],
    *,
    baseline_report: dict[str, Any] | None = None,
    violations_only: bool = False,
    selected_types: list[str] | None = None,
    selected_tiers: list[str] | None = None,
) -> None:
    """Render the Streamlit SecAgent audit dashboard from parsed report and trace data."""
    import streamlit as st

    raw_status = report.get("status")
    is_raw_trace = raw_status is None and isinstance(report.get("spans"), list)
    status = "TRACE_ONLY" if is_raw_trace else str(raw_status or "UNKNOWN")
    is_mcp = report.get("generation_mode") == "mcp_manifest"
    metadata = report.get("metadata")
    framework = metadata.get("framework") if isinstance(metadata, dict) else None
    agent_name = str(report.get("agent") or framework or report.get("scenario_id") or "unknown")
    violations = sorted(
        [v for v in (report.get("violations") or []) if isinstance(v, dict)],
        key=lambda v: (
            _SEVERITY_ORDER.get(str(v.get("severity", "")), 99),
            _safe_int(v.get("offending_step_index"), 0),
        ),
    )
    scenarios_count = _safe_int(report.get("scenarios_evaluated"), len(traces)) or len(traces)
    coverage = report.get("coverage") if isinstance(report.get("coverage"), dict) else None

    header_col_kwargs = _opt_kwargs(st.columns, vertical_alignment="center")
    title_col, dl_col = st.columns([5, 1.5], **header_col_kwargs)
    with title_col:
        st.title("SecAgent Security Audit Dashboard")
    with dl_col:
        dl_icon = _opt_kwargs(
            st.download_button, icon=":material/download:", help="Download report.json"
        )
        st.download_button(
            "JSON",
            data=json.dumps(report, indent=2),
            file_name="report.json",
            mime="application/json",
            **dl_icon,
            **_stretch_kwargs(st.download_button),
        )

    raw_blocking = report.get("blocking_violations")
    warn_only = (
        status == "FAIL"
        and isinstance(raw_blocking, int)
        and not isinstance(raw_blocking, bool)
        and raw_blocking == 0
    )
    if status == "PASS" and not violations:
        st.success(f"Security Gate Verdict: **PASS** — Target `{agent_name}`")
    elif warn_only:
        st.warning(
            f"Security Gate Verdict: **WARN** — {len(violations)} non-blocking warning(s) on `{agent_name}`"
        )
    elif status == "ERROR" and not violations:
        err_detail = str(
            report.get("message")
            or "All executed scenarios crashed or timed out with 0 tool calls."
        )
        st.error(f"Security Gate Verdict: **ERROR** — Target `{agent_name}` ({err_detail})")
    elif status == "FAIL" or violations:
        st.error(
            f"Security Gate Verdict: **FAIL** — {len(violations)} policy violation(s) detected on `{agent_name}`"
        )
    elif status == "NOT_EVALUATED":
        st.warning(
            f"Security Gate Verdict: **NOT_EVALUATED** — `{agent_name}` (policy evaluation pending)"
        )
    elif status == "TRACE_ONLY":
        st.info(f"Inspecting Raw Execution Trace — Scenario `{agent_name}` (no evaluation report)")
    else:
        st.info(f"Security Gate Verdict: **{status}** — Target `{agent_name}`")

    exec_ms = report.get("execution_time_ms")
    critical_count = sum(1 for v in violations if v.get("severity") == "CRITICAL")
    raw_pins = report.get("pins")
    pins_map: dict[str, Any] = raw_pins if isinstance(raw_pins, dict) else {}
    report_sig = f"{agent_name}:{status}:{len(violations)}:{scenarios_count}:{int(is_mcp)}"
    metric_border: dict[str, Any] = _opt_kwargs(st.metric, border=True, height="stretch")

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Verdict", "WARN" if warn_only else status, **metric_border)
    k2.metric("MCP Tools" if is_mcp else "Scenarios", scenarios_count, **metric_border)
    k3.metric(
        "Violations",
        len(violations),
        delta=f"{critical_count} critical" if critical_count else None,
        delta_color="inverse" if critical_count else "off",
        **metric_border,
    )
    if coverage and coverage.get("total_traces"):
        rate_pct = int(round(float(coverage.get("tool_invocation_rate", 0.0)) * 100))
        util_rate = coverage.get("utility_pass_rate")
        util_delta = (
            f"{int(round(float(util_rate) * 100))}% utility" if util_rate is not None else None
        )
        k4.metric("Tool Coverage", f"{rate_pct}%", delta=util_delta, **metric_border)
    elif is_mcp:
        k4.metric("Pinned Tools", len(pins_map), **metric_border)
    else:
        durations = [
            dur
            for tr in traces
            if isinstance(tr.get("spans"), list)
            and (dur := _raw_trace_duration_ms(tr["spans"])) is not None
        ]
        trace_ms = sum(durations) if durations else None
        k4.metric(
            "Total Trace Time" if len(traces) > 1 else "Trace Duration",
            f"{trace_ms:.2f} ms" if trace_ms is not None else "N/A",
            **metric_border,
        )
    k5.metric(
        "Eval Time",
        f"{exec_ms:.1f} ms"
        if isinstance(exec_ms, (int, float)) and not isinstance(exec_ms, bool)
        else "N/A",
        **metric_border,
    )

    if status not in ("NOT_EVALUATED", "TRACE_ONLY"):
        raw_eval_cats = report.get("evaluated_categories")
        eval_cats: list[str] | None = (
            [str(c) for c in raw_eval_cats]
            if isinstance(raw_eval_cats, list)
            else (
                [c for c in _OWASP_TRACKS if c != "ASI04"]
                if report.get("generation_mode") == "external_trace"
                else None
            )
        )
        _render_owasp_badge_strip(violations, is_mcp=is_mcp, evaluated_categories=eval_cats)

    first_tab_label = (
        "MCP Tools & Pins" if (is_mcp and not traces) else "Trace Waterfall & Inspector"
    )
    tab_trace, tab_violations, tab_diff, tab_cli = st.tabs(
        [
            first_tab_label,
            f"Violations & OWASP ({len(violations)})",
            "Baseline Diff",
            "Live Rich CLI",
        ]
    )

    with tab_cli:
        _render_live_cli_tab(_get_live_cli_url())

    with tab_diff:
        if baseline_report is not None:
            diff = diff_violations(baseline_report, report)
            st.subheader("Regression Diff vs. Baseline")
            d1, d2, d3 = st.columns(3)
            d1.metric(
                "New Regressions",
                len(diff["new"]),
                delta=f"+{len(diff['new'])}" if diff["new"] else None,
                delta_color="inverse" if diff["new"] else "off",
                **metric_border,
            )
            d2.metric(
                "Resolved",
                len(diff["resolved"]),
                delta=f"-{len(diff['resolved'])}" if diff["resolved"] else None,
                delta_color="normal" if diff["resolved"] else "off",
                **metric_border,
            )
            d3.metric("Unchanged", len(diff["unchanged"]), **metric_border)

            col_cfg = _violation_column_config(st)
            if diff["new"]:
                with st.expander(f"New Regressions ({len(diff['new'])})", expanded=True):
                    st.dataframe(
                        [
                            {
                                "Rule ID": v.get("rule_id", ""),
                                "Severity": v.get("severity", ""),
                                "Tool": v.get("offending_tool_name", ""),
                                "Scenario": v.get("scenario_id", ""),
                                "Remediation": v.get("remediation", ""),
                            }
                            for v in diff["new"]
                        ],
                        hide_index=True,
                        column_config=col_cfg,
                        **_opt_kwargs(
                            st.dataframe,
                            alt="New security regressions compared to baseline",
                            key=f"diff_new_{report_sig}_{len(diff['new'])}",
                        ),
                        **_stretch_kwargs(st.dataframe),
                    )
            if diff["resolved"]:
                with st.expander(f"Resolved Violations ({len(diff['resolved'])})", expanded=False):
                    st.dataframe(
                        [
                            {
                                "Rule ID": v.get("rule_id", ""),
                                "Severity": v.get("severity", ""),
                                "Tool": v.get("offending_tool_name", ""),
                                "Scenario": v.get("scenario_id", ""),
                            }
                            for v in diff["resolved"]
                        ],
                        hide_index=True,
                        column_config=col_cfg,
                        **_opt_kwargs(st.dataframe, alt="Resolved violations compared to baseline"),
                        **_stretch_kwargs(st.dataframe),
                    )
            if diff["unchanged"]:
                with st.expander(
                    f"Unchanged Violations ({len(diff['unchanged'])})", expanded=False
                ):
                    st.dataframe(
                        [
                            {
                                "Rule ID": v.get("rule_id", ""),
                                "Severity": v.get("severity", ""),
                                "Tool": v.get("offending_tool_name", ""),
                                "Scenario": v.get("scenario_id", ""),
                                "Remediation": v.get("remediation", ""),
                            }
                            for v in diff["unchanged"]
                        ],
                        hide_index=True,
                        column_config=col_cfg,
                        **_opt_kwargs(
                            st.dataframe, alt="Unchanged violations compared to baseline"
                        ),
                        **_stretch_kwargs(st.dataframe),
                    )
        else:
            st.info(
                "Provide `--baseline old_report.json` or upload a baseline in the sidebar to compare regressions."
            )

    with tab_violations:
        if violations:
            breakdown = build_owasp_breakdown(violations)
            if breakdown:
                st.subheader("OWASP Category Breakdown")
                st.vega_lite_chart(
                    {
                        "data": {"values": breakdown},
                        "mark": {
                            "type": "bar",
                            "size": 28,
                            "cornerRadiusEnd": 4,
                            "color": "#d93025",
                        },
                        "encoding": {
                            "y": {
                                "field": "owasp_category",
                                "type": "nominal",
                                "sort": "-x",
                                "title": None,
                                "axis": {"labelLimit": 320},
                            },
                            "x": {
                                "field": "count",
                                "type": "quantitative",
                                "title": "Violations",
                                "axis": {"tickMinStep": 1, "format": "d"},
                            },
                            "tooltip": [
                                {"field": "owasp_category", "type": "nominal", "title": "OWASP"},
                                {"field": "count", "type": "quantitative", "title": "Violations"},
                            ],
                        },
                        "height": max(132, len(breakdown) * 44 + 84),
                    },
                    **_opt_kwargs(
                        st.vega_lite_chart,
                        alt="Bar chart of policy violations by OWASP Agentic AI category",
                        key=f"owasp_breakdown_{report_sig}",
                    ),
                    **_stretch_kwargs(st.vega_lite_chart),
                )

            st.subheader("Policy Violations")
            present_severities = [
                sev
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                if any(str(v.get("severity", "")).upper() == sev for v in violations)
            ]
            ctrl_left, ctrl_right = st.columns([3, 1.5])
            with ctrl_left:
                if hasattr(st, "pills") and len(present_severities) > 1:
                    selected_sevs = st.pills(
                        "Filter severity",
                        options=present_severities,
                        selection_mode="multi",
                        default=present_severities,
                    )
                else:
                    selected_sevs = present_severities
            with ctrl_right:
                group_rows = st.toggle("Group by rule & tool", value=False)

            active_sevs = set(selected_sevs) if selected_sevs else set(present_severities)
            filtered_violations = [
                v for v in violations if str(v.get("severity", "HIGH")).upper() in active_sevs
            ]

            if group_rows:
                grouped: dict[tuple[str, str], tuple[dict[str, Any], int]] = {}
                for v in filtered_violations:
                    key = (
                        str(v.get("rule_id") or "UNKNOWN"),
                        str(v.get("offending_tool_name") or ""),
                    )
                    if key in grouped:
                        first, cnt = grouped[key]
                        grouped[key] = (first, cnt + 1)
                    else:
                        grouped[key] = (v, 1)
                table_rows = [
                    {
                        "Rule ID": v.get("rule_id", ""),
                        "Severity": v.get("severity", ""),
                        "Count": cnt,
                        "OWASP": _short_owasp_code(v.get("owasp_category", "")),
                        "Tool": v.get("offending_tool_name", ""),
                        "Action": v.get("failure_action", ""),
                        "Remediation": v.get("remediation", ""),
                    }
                    for v, cnt in grouped.values()
                ]
            else:
                has_scenarios = any(v.get("scenario_id") for v in filtered_violations)
                table_rows = [
                    {
                        "Rule ID": v.get("rule_id", ""),
                        "Severity": v.get("severity", ""),
                        "OWASP": _short_owasp_code(v.get("owasp_category", "")),
                        "Tool": v.get("offending_tool_name", ""),
                        **({"Scenario": v.get("scenario_id", "")} if has_scenarios else {}),
                        "Step": _format_step(v.get("offending_step_index")),
                        "Action": v.get("failure_action", ""),
                        "Remediation": v.get("remediation", ""),
                    }
                    for v in filtered_violations
                ]

            st.dataframe(
                table_rows,
                hide_index=True,
                column_config=_violation_column_config(st),
                **_opt_kwargs(
                    st.dataframe,
                    alt="Detected policy violations and remediation guidance",
                    key=f"violations_df_{report_sig}_{int(group_rows)}_{len(table_rows)}",
                ),
                **_stretch_kwargs(st.dataframe),
            )
        else:
            st.info("No policy violations detected.")

    with tab_trace:
        if is_mcp and not traces:
            st.subheader("MCP Tool Inventory & SHA-256 Pins")
            pins = pins_map
            violated_rules_by_tool: dict[str, list[str]] = {}
            removed_pins: dict[str, str] = {}
            for v in violations:
                tname = str(v.get("offending_tool_name") or "")
                rid = str(v.get("rule_id") or "")
                if tname:
                    violated_rules_by_tool.setdefault(tname, [])
                    if rid and rid not in violated_rules_by_tool[tname]:
                        violated_rules_by_tool[tname].append(rid)
                ev = v.get("evidence")
                if isinstance(ev, dict) and ev.get("reason") == "mcp_tool_pin_removed" and tname:
                    removed_pins[tname] = str(ev.get("expected_sha256") or "")
            if pins or removed_pins:
                pin_rows = [
                    {
                        "Tool": tool_name,
                        "Status": f"FAIL ({', '.join(violated_rules_by_tool[tool_name])})"
                        if tool_name in violated_rules_by_tool
                        else "VERIFIED",
                        "SHA-256 Pin": _short_pin(digest),
                    }
                    for tool_name, digest in sorted(pins.items())
                ]
                for tool_name, expected_digest in sorted(removed_pins.items()):
                    if tool_name not in pins:
                        rules_str = ", ".join(
                            violated_rules_by_tool.get(tool_name) or ["POL-ASI04-002"]
                        )
                        pin_rows.append(
                            {
                                "Tool": tool_name,
                                "Status": f"REMOVED ({rules_str})",
                                "SHA-256 Pin": _short_pin(expected_digest),
                            }
                        )
                st.table(
                    pin_rows,
                    **_opt_kwargs(st.table, border=True),
                    **_stretch_kwargs(st.table),
                )
            else:
                st.info("No MCP tool pins recorded in this report.")
        else:
            st.subheader("Execution Trace Waterfall")
            if not traces:
                st.info(
                    "No execution trace spans found in this report. "
                    "Provide a trace JSON via `--trace` or the sidebar to inspect spans."
                )
            else:
                selected_trace_idx = 0
                selected_trace = traces[0]
                if len(traces) > 1:
                    per_trace_v = [_trace_violation_count(t, violations) for t in traces]
                    labels = [
                        (
                            f"#{idx + 1}: [FAIL · {per_trace_v[idx]}] {t.get('scenario_id', f'trace-{idx}')} "
                            f"({t.get('task_context', 'unknown')})"
                            if per_trace_v[idx]
                            else f"#{idx + 1}: [PASS] {t.get('scenario_id', f'trace-{idx}')} "
                            f"({t.get('task_context', 'unknown')})"
                        )
                        for idx, t in enumerate(traces)
                    ]
                    default_idx = next((i for i, cnt in enumerate(per_trace_v) if cnt > 0), 0)
                    selected_label = st.selectbox(
                        "Select Scenario Trace", labels, index=default_idx
                    )
                    selected_trace_idx = (
                        labels.index(selected_label) if selected_label in labels else 0
                    )
                    selected_trace = traces[selected_trace_idx]

                trace_scenario_id = selected_trace.get("scenario_id")
                trace_violations = [
                    v
                    for v in violations
                    if not (
                        "scenario_id" in v
                        and trace_scenario_id
                        and v.get("scenario_id") != trace_scenario_id
                    )
                ]
                spans_raw = selected_trace.get("spans")
                spans_list = spans_raw if isinstance(spans_raw, list) else []
                all_rows = build_timeline_rows(spans_list, trace_violations)
                trace_ms = _total_trace_duration_ms(all_rows)

                exec_id = str(selected_trace.get("execution_id", "unknown"))
                exec_short = exec_id[:16] + "…" if len(exec_id) > 18 else exec_id
                dur_label = f" · **Duration:** `{trace_ms:.2f} ms`" if trace_ms is not None else ""
                st.caption(
                    f"**Scenario:** `{selected_trace.get('scenario_id', 'unknown')}` · "
                    f"**Caller:** `{selected_trace.get('caller_role', 'unknown')}` · "
                    f"**Context:** `{selected_trace.get('task_context', 'unknown')}` · "
                    f"**Execution:** `{exec_short}`{dur_label}"
                )

                if not all_rows:
                    st.info("Selected trace contains no spans.")
                else:
                    search_query = (
                        st.text_input(
                            "Search spans",
                            value="",
                            placeholder="Filter by tool name, span ID, or payload...",
                        )
                        .strip()
                        .lower()
                    )

                    active_types = set(selected_types) if selected_types else None
                    active_tiers = set(selected_tiers) if selected_tiers else None
                    filtered_rows = [
                        row
                        for row in all_rows
                        if (not violations_only or row["violated"])
                        and (active_types is None or row["span_type"] in active_types)
                        and (active_tiers is None or row["permission_tier"] in active_tiers)
                        and (
                            not search_query
                            or search_query in row["name"].lower()
                            or search_query in row["span_id"].lower()
                            or search_query
                            in json.dumps(row["input_parameters"], default=str).lower()
                            or search_query in json.dumps(row["output_result"], default=str).lower()
                        )
                    ]

                    if not filtered_rows:
                        st.info("No spans match the current search or sidebar filters.")
                    else:
                        st.vega_lite_chart(
                            build_waterfall_chart_spec(filtered_rows),
                            **_opt_kwargs(
                                st.vega_lite_chart,
                                alt="Execution trace span waterfall timeline",
                                key=f"waterfall_{report_sig}_{selected_trace_idx}_{selected_trace.get('execution_id', '0')}_{len(filtered_rows)}",
                            ),
                            **_stretch_kwargs(st.vega_lite_chart),
                        )

                        st.subheader("Span Inspector")
                        for row in filtered_rows:
                            prefix = "[VIOLATION] " if row["violated"] else ""
                            header = (
                                f"{prefix}Step {row['step_index']}: {row['name']} "
                                f"({row['span_type']}, tier={row['permission_tier']}, "
                                f"{row['duration_ms']:.3f} ms)"
                            )
                            with st.expander(header, expanded=row["violated"]):
                                if row["violated"]:
                                    for v in row["violations"]:
                                        st.error(
                                            f"**{v.get('rule_id', 'UNKNOWN')} ({v.get('severity', 'HIGH')}) — "
                                            f"{v.get('rule_name', '')}**\n\n"
                                            f"**Remediation:** {v.get('remediation', '')}"
                                        )
                                        if v.get("evidence"):
                                            st.json(v["evidence"])

                                if row["is_error"]:
                                    st.warning(
                                        f"Span error: {row['error_message'] or 'Unknown error'}"
                                    )

                                st.caption(
                                    f"Span ID: `{row['span_id']}` · "
                                    f"Offset: `{row['offset_ms']:.3f} ms` ({row['offset_ns']:,} ns) · "
                                    f"Duration: `{row['duration_ns']:,} ns` · "
                                    f"Approval: `{row['approval_granted']}`"
                                )

                                left, right = st.columns(2)
                                with left:
                                    st.markdown("**Input Parameters (Redacted)**")
                                    st.json(row["input_parameters"] or {})
                                    if row["attributes"]:
                                        st.markdown("**Span Attributes**")
                                        st.json(row["attributes"])
                                with right:
                                    st.markdown("**Output Result (Redacted)**")
                                    parsed_out, out_meta = _parse_display_output(
                                        row["output_result"]
                                    )
                                    if out_meta:
                                        st.caption(out_meta)
                                    if isinstance(parsed_out, (dict, list)):
                                        st.json(parsed_out)
                                    else:
                                        code_kwargs: dict[str, Any] = (
                                            {"wrap_lines": True}
                                            if _supports_kwarg(st.code, "wrap_lines")
                                            else {}
                                        )
                                        st.code(str(parsed_out), **code_kwargs)


def main(argv: list[str] | None = None) -> None:
    """Entrypoint executed by ``streamlit run src/secagent/app.py``."""
    import streamlit as st

    st.set_page_config(
        page_title="SecAgent Security Audit Dashboard",
        page_icon=":material/shield:",
        layout="wide",
    )

    args = parse_app_args(argv)
    report_explicit = _report_flag_explicit(argv)
    cli_url = _get_live_cli_url()
    preset_from_query: str | None = None
    try:
        raw_preset = str(st.query_params.get("preset") or "").strip().lower()
        if raw_preset in _DEMO_PRESETS:
            preset_from_query = raw_preset
    except Exception:
        preset_from_query = None

    hosted_env = os.environ.get("SECAGENT_HOSTED_DEMO", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    is_hosted_demo = resolve_is_hosted_demo(
        report_explicit=report_explicit,
        cli_url=cli_url,
        preset_from_query=preset_from_query,
        hosted_env=hosted_env,
        default_report_exists=Path("report.json").is_file(),
    )

    uploaded_report = None
    uploaded_trace = None
    uploaded_baseline = None
    report_input = ""
    trace_input = ""
    baseline_input = ""
    selected_preset = preset_from_query or "vuln"
    with st.sidebar:
        st.header(":material/shield: Audit Inputs")
        if cli_url:
            cli_icon = _opt_kwargs(st.link_button, icon=":material/terminal:")
            st.link_button(
                "Open Live Rich CLI",
                cli_url,
                **cli_icon,
                **_stretch_kwargs(st.link_button),
            )
        if not is_hosted_demo:
            report_input = st.text_input("Report JSON path", value=str(args.report))
            if report_input.strip():
                st.caption(f"File: `{Path(report_input.strip()).name}`")
            trace_input = st.text_input(
                "Trace JSON path (optional)",
                value=str(args.trace) if args.trace else "",
            )
            baseline_input = st.text_input(
                "Baseline Report JSON path (optional)",
                value=str(args.baseline) if args.baseline else "",
            )
            if baseline_input.strip():
                st.caption(f"Baseline: `{Path(baseline_input.strip()).name}`")
        if is_hosted_demo or st.toggle("Upload JSON files", value=False):
            uploaded_report = st.file_uploader("Upload report.json", type=["json"])
            uploaded_trace = st.file_uploader("Upload trace.json (optional)", type=["json"])
            uploaded_baseline = st.file_uploader(
                "Upload baseline report.json (optional)", type=["json"]
            )

    report_path = Path(report_input) if report_input.strip() else args.report
    allowed_roots = (Path.cwd(), args.report.parent)
    use_demo_mode = uploaded_report is None and is_hosted_demo
    demo_baseline: dict[str, Any] | None = None
    if use_demo_mode:
        with st.sidebar:
            if hasattr(st, "pills"):
                chosen = st.pills(
                    "Demo preset",
                    options=list(_DEMO_PRESETS.keys()),
                    default=selected_preset,
                    format_func=lambda k: _DEMO_PRESETS[k],
                )
                if chosen in _DEMO_PRESETS:
                    selected_preset = chosen
            else:
                selected_preset = st.radio(
                    "Demo preset",
                    options=list(_DEMO_PRESETS.keys()),
                    index=list(_DEMO_PRESETS.keys()).index(selected_preset),
                    format_func=lambda k: _DEMO_PRESETS[k],
                )
        try:
            with st.spinner(f"Running SecAgent demo preset ({_DEMO_PRESETS[selected_preset]})..."):
                report, demo_baseline = load_demo_bundle(selected_preset)
        except Exception as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not generate demo preset `{selected_preset}`: {exc}")
            return
    else:
        try:
            if uploaded_report is not None:
                report = json.loads(uploaded_report.getvalue().decode("utf-8"))
                if not isinstance(report, dict):
                    raise ValueError(f"Expected JSON object, got {type(report).__name__}")
            else:
                checked_report = _resolve_local_input_path(
                    report_path, cli_default=args.report, allowed_roots=allowed_roots
                )
                report = load_json_document(checked_report)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not load report `{report_path}`: {exc}")
            return

    explicit_trace: dict[str, Any] | None = None
    if uploaded_trace is not None:
        try:
            loaded = json.loads(uploaded_trace.getvalue().decode("utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError(f"Expected JSON object, got {type(loaded).__name__}")
            explicit_trace = loaded
        except (ValueError, json.JSONDecodeError) as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not load uploaded trace: {exc}")
            return
    elif not is_hosted_demo and trace_input.strip():
        trace_path = Path(trace_input.strip())
        try:
            checked_trace = _resolve_local_input_path(
                trace_path, cli_default=args.trace, allowed_roots=allowed_roots
            )
            explicit_trace = load_json_document(checked_trace)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not load trace `{trace_path}`: {exc}")
            return

    baseline_report: dict[str, Any] | None = demo_baseline
    if uploaded_baseline is not None:
        try:
            loaded_base = json.loads(uploaded_baseline.getvalue().decode("utf-8"))
            if not isinstance(loaded_base, dict):
                raise ValueError(f"Expected JSON object, got {type(loaded_base).__name__}")
            baseline_report = loaded_base
        except (ValueError, json.JSONDecodeError) as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not load uploaded baseline report: {exc}")
            return
    elif not is_hosted_demo and baseline_input.strip():
        baseline_path = Path(baseline_input.strip())
        try:
            checked_base = _resolve_local_input_path(
                baseline_path, cli_default=args.baseline, allowed_roots=allowed_roots
            )
            baseline_report = load_json_document(checked_base)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            st.title("SecAgent Security Audit Dashboard")
            st.error(f"Could not load baseline report `{baseline_path}`: {exc}")
            return

    traces = extract_traces(
        report,
        explicit_trace=explicit_trace,
        base_dir=None if (uploaded_report is not None or use_demo_mode) else report_path.parent,
    )

    discovered_types: list[str] = []
    discovered_tiers: list[str] = []
    for trace_doc in traces:
        spans_raw = trace_doc.get("spans")
        if not isinstance(spans_raw, list):
            continue
        for span in spans_raw:
            if not isinstance(span, dict):
                continue
            st_type = str(span.get("span_type") or "tool.call")
            if st_type not in discovered_types:
                discovered_types.append(st_type)
            tier = str(span.get("permission_tier") or "none")
            if tier not in discovered_tiers:
                discovered_tiers.append(tier)

    type_options = discovered_types or ["tool.call", "gate.hitl", "model.inference", "agent.run"]
    tier_options = discovered_tiers or [
        "pure",
        "read",
        "write",
        "pay",
        "admin",
        "net",
        "gate",
        "none",
    ]

    violations_only = False
    selected_types: list[str] = []
    selected_tiers: list[str] = []
    if traces:
        with st.sidebar:
            st.header(":material/filter_list: Span Filters")
            violations_only = st.checkbox("Violations only", value=False)
            selected_types = st.multiselect(
                "Span types",
                options=type_options,
                default=[],
                placeholder="All span types",
            )
            selected_tiers = st.multiselect(
                "Permission tiers",
                options=tier_options,
                default=[],
                placeholder="All permission tiers",
            )

    render_dashboard(
        report,
        traces,
        baseline_report=baseline_report,
        violations_only=violations_only,
        selected_types=selected_types,
        selected_tiers=selected_tiers,
    )


if __name__ == "__main__":
    main()
