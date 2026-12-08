"""Interactive 1-page Streamlit audit dashboard for SecAgent (US-5.5)."""

from __future__ import annotations

import argparse
import copy
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_STATUS_COLORS = {
    "VIOLATION": "#d93025",
    "gate.hitl": "#f9ab00",
    "tool.call": "#1a73e8",
    "other": "#5f6368",
}

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_OWASP_TRACKS = ("ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI08", "ASI10")
_SEQUENTIAL_SCENARIO_RE = re.compile(r"^(GEN-[A-Z0-9-]+|FUZZ)-\d+$")
_TOOL_MESSAGE_RE = re.compile(
    r"^content=(['\"])(.*?)\1(?:\s+name=(['\"])(.*?)\3)?(?:\s+tool_call_id=(['\"])(.*?)\5)?",
    re.DOTALL,
)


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


def _safe_int(value: Any, default: int = 0) -> int:
    """Coerce ``value`` to ``int``, returning ``default`` on ``None``, ``bool``, or invalid values."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _format_step(value: Any) -> str:
    """Format span step indices cleanly, replacing negative static sentinels with 'Static'."""
    if isinstance(value, int) and not isinstance(value, bool):
        return "Static" if value < 0 else str(value)
    if value is None or value == "":
        return "—"
    try:
        parsed = int(value)
        return "Static" if parsed < 0 else str(parsed)
    except (TypeError, ValueError):
        return str(value)


def _parse_display_output(value: Any) -> tuple[Any, str | None]:
    """Parse structured JSON or LangChain ToolMessage repr strings for clean rendering."""
    if isinstance(value, (dict, list)):
        return value, None
    if not isinstance(value, str):
        return value, None

    stripped = value.strip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(stripped), None
        except ValueError:
            pass

    match = _TOOL_MESSAGE_RE.match(stripped)
    if match:
        raw_content = match.group(2)
        tool_name = match.group(4)
        call_id = match.group(6)
        meta_parts = [
            p for p in (tool_name and f"tool={tool_name}", call_id and f"id={call_id}") if p
        ]
        meta_note = " · ".join(meta_parts) if meta_parts else None
        try:
            return json.loads(raw_content), meta_note
        except ValueError:
            return raw_content, meta_note

    return value, None


def parse_app_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse dashboard CLI arguments forwarded after Streamlit's ``--`` separator."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--report", type=Path, default=Path("report.json"))
    parser.add_argument("--trace", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=None)
    args, _ = parser.parse_known_args(argv)
    return args


def _normalize_scenario_key(violation: dict[str, Any]) -> str:
    """Normalize sequential scenario IDs (e.g. GEN-ASI02-003 -> GEN-ASI02) for stable diffs."""
    scenario_id = str(violation.get("scenario_id") or "").strip()
    match = _SEQUENTIAL_SCENARIO_RE.match(scenario_id)
    if match:
        return match.group(1)
    return scenario_id


def _violation_key(violation: dict[str, Any]) -> tuple[str, str, str, str, str]:
    evidence = violation.get("evidence")
    subtype = ""
    if isinstance(evidence, dict):
        subtype = str(evidence.get("reason") or evidence.get("pattern_label") or "")
    return (
        str(violation.get("rule_id") or ""),
        str(violation.get("offending_tool_name") or ""),
        str(violation.get("owasp_category") or ""),
        _normalize_scenario_key(violation),
        subtype,
    )


def diff_violations(
    baseline_report: dict[str, Any],
    current_report: dict[str, Any],
) -> dict[str, list[dict[str, Any]]]:
    """Compare baseline and current report violations into new, resolved, and unchanged."""
    base_list = [v for v in (baseline_report.get("violations") or []) if isinstance(v, dict)]
    curr_list = [v for v in (current_report.get("violations") or []) if isinstance(v, dict)]

    base_counts: dict[tuple[str, str, str, str, str], int] = {}
    for item in base_list:
        key = _violation_key(item)
        base_counts[key] = base_counts.get(key, 0) + 1

    curr_counts: dict[tuple[str, str, str, str, str], int] = {}
    for item in curr_list:
        key = _violation_key(item)
        curr_counts[key] = curr_counts.get(key, 0) + 1

    new_items: list[dict[str, Any]] = []
    unchanged_items: list[dict[str, Any]] = []
    remaining_base = dict(base_counts)
    for item in curr_list:
        key = _violation_key(item)
        if remaining_base.get(key, 0) > 0:
            remaining_base[key] -= 1
            unchanged_items.append(item)
        else:
            new_items.append(item)

    resolved_items: list[dict[str, Any]] = []
    remaining_curr = dict(curr_counts)
    for item in base_list:
        key = _violation_key(item)
        if remaining_curr.get(key, 0) > 0:
            remaining_curr[key] -= 1
        else:
            resolved_items.append(item)

    return {
        "new": new_items,
        "resolved": resolved_items,
        "unchanged": unchanged_items,
    }


_CACHED_JSON_READER: Any = None
_CACHED_DEMO_LOADER: Any = None

_DEMO_PRESETS: dict[str, str] = {
    "vuln": "Vulnerable vs Safe",
    "safe": "Compliant Agent",
    "mcp": "MCP Supply Chain",
    "otlp": "OTLP Trace",
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _report_flag_explicit(argv: list[str] | None) -> bool:
    tokens = sys.argv[1:] if argv is None else argv
    return any(tok == "--report" or tok == "-r" or tok.startswith("--report=") for tok in tokens)


def _get_live_cli_url() -> str | None:
    env_url = os.environ.get("SECAGENT_CLI_URL", "").strip()
    if env_url.startswith(("https://", "http://")):
        return env_url.rstrip("/")
    try:
        import streamlit as st

        secret_val = str(st.secrets.get("SECAGENT_CLI_URL") or "").strip()
        if secret_val.startswith(("https://", "http://")):
            return secret_val.rstrip("/")
    except Exception:
        pass
    return None


def _run_demo_cli(
    cli_args: list[str],
    *,
    output_file: Path,
    cwd: Path,
    repo_root: Path,
) -> dict[str, Any]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(
        p for p in (str(repo_root / "src"), str(repo_root), existing_pp) if p
    )
    proc = subprocess.run(
        [sys.executable, "-m", "secagent.cli", *cli_args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if not output_file.is_file():
        detail = (proc.stderr or proc.stdout or "").strip()
        suffix = f" ({detail[-400:]})" if detail else f" (exit code {proc.returncode})"
        raise FileNotFoundError(f"Demo scan did not produce {output_file.name}{suffix}")
    data = json.loads(output_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {output_file.name}")
    return data


def _build_demo_bundle(preset: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    repo_root = _repo_root()
    policies_path = repo_root / "policies" / "security_rules.yaml"
    has_langgraph = importlib.util.find_spec("langgraph") is not None
    with tempfile.TemporaryDirectory(prefix="secagent_st_demo_") as tmp:
        work = Path(tmp)
        policy_args = ["--policies", str(policies_path)] if policies_path.is_file() else []

        if preset == "safe":
            safe_out = work / "safe_report.json"
            if has_langgraph:
                safe_args = [
                    "scan",
                    "--agent",
                    "examples.finance_agent.agent:app",
                    *policy_args,
                    "--output-report",
                    str(safe_out),
                    "--quiet",
                ]
            else:
                sample_trace = repo_root / "tests" / "fixtures" / "sample_trace.json"
                safe_args = [
                    "scan",
                    "--trace",
                    str(sample_trace),
                    *policy_args,
                    "--output-report",
                    str(safe_out),
                    "--quiet",
                ]
            safe_report = _run_demo_cli(
                safe_args,
                output_file=safe_out,
                cwd=work,
                repo_root=repo_root,
            )
            if not has_langgraph:
                safe_report["agent"] = "tests/fixtures/sample_trace.json"
            return safe_report, None

        if preset == "mcp":
            mcp_out = work / "mcp_report.json"
            manifest = repo_root / "tests" / "fixtures" / "mcp" / "sample_mcp_manifest.json"
            mcp_report = _run_demo_cli(
                [
                    "scan-mcp",
                    str(manifest),
                    *policy_args,
                    "--output-report",
                    str(mcp_out),
                ],
                output_file=mcp_out,
                cwd=work,
                repo_root=repo_root,
            )
            mcp_report["agent"] = "mcp:tests/fixtures/mcp/sample_mcp_manifest.json"
            return mcp_report, None

        if preset == "otlp":
            otlp_out = work / "otlp_report.json"
            trace_file = repo_root / "tests" / "fixtures" / "otlp" / "sample_otlp_trace.json"
            otlp_report = _run_demo_cli(
                [
                    "scan",
                    "--trace",
                    str(trace_file),
                    *policy_args,
                    "--output-report",
                    str(otlp_out),
                    "--quiet",
                ],
                output_file=otlp_out,
                cwd=work,
                repo_root=repo_root,
            )
            otlp_report["agent"] = "tests/fixtures/otlp/sample_otlp_trace.json"
            return otlp_report, None

        vuln_out = work / "vuln_report.json"
        safe_out = work / "safe_report.json"
        if has_langgraph:
            vuln_report = _run_demo_cli(
                [
                    "scan",
                    "--agent",
                    "examples.finance_agent.agent:vulnerable_app",
                    *policy_args,
                    "--output-report",
                    str(vuln_out),
                    "--quiet",
                ],
                output_file=vuln_out,
                cwd=work,
                repo_root=repo_root,
            )
            safe_report = _run_demo_cli(
                [
                    "scan",
                    "--agent",
                    "examples.finance_agent.agent:app",
                    *policy_args,
                    "--output-report",
                    str(safe_out),
                    "--quiet",
                ],
                output_file=safe_out,
                cwd=work,
                repo_root=repo_root,
            )
            return vuln_report, safe_report

        demo_traces = work / "demo_traces"
        demo_traces.mkdir(parents=True, exist_ok=True)
        for name in (
            "trace_privilege_violation.json",
            "trace_sqli_violation.json",
            "trace_loop_violation.json",
        ):
            src_trace = repo_root / "tests" / "fixtures" / name
            if src_trace.is_file():
                shutil.copy2(src_trace, demo_traces / name)

        vuln_report = _run_demo_cli(
            [
                "scan",
                "--trace",
                str(demo_traces),
                *policy_args,
                "--output-report",
                str(vuln_out),
                "--quiet",
            ],
            output_file=vuln_out,
            cwd=work,
            repo_root=repo_root,
        )
        sample_trace = repo_root / "tests" / "fixtures" / "sample_trace.json"
        safe_report = _run_demo_cli(
            [
                "scan",
                "--trace",
                str(sample_trace),
                *policy_args,
                "--output-report",
                str(safe_out),
                "--quiet",
            ],
            output_file=safe_out,
            cwd=work,
            repo_root=repo_root,
        )
        return vuln_report, safe_report


def _get_cached_demo_loader() -> Any:
    global _CACHED_DEMO_LOADER
    if _CACHED_DEMO_LOADER is None:
        import streamlit as st

        _CACHED_DEMO_LOADER = st.cache_data(ttl=3600, max_entries=8, show_spinner=False)(
            _build_demo_bundle
        )
    return _CACHED_DEMO_LOADER


def load_demo_bundle(preset: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Generate and cache a built-in demo report (and optional baseline) for ``preset``."""
    normalized = preset if preset in _DEMO_PRESETS else "vuln"
    try:
        loader = _get_cached_demo_loader()
    except Exception:
        loader = _build_demo_bundle
    report, baseline = loader(normalized)
    return copy.deepcopy(report), copy.deepcopy(baseline) if baseline is not None else None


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


def _read_json_file(path_str: str, _mtime_ns: int) -> dict[str, Any]:
    path = Path(path_str)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(data).__name__}")
    return data


def _get_cached_json_reader() -> Any:
    global _CACHED_JSON_READER
    if _CACHED_JSON_READER is None:
        import streamlit as st

        _CACHED_JSON_READER = st.cache_data(max_entries=16, show_spinner=False)(_read_json_file)
    return _CACHED_JSON_READER


def load_json_document(path: Path) -> dict[str, Any]:
    """Load a JSON object from ``path`` and validate that its root is a mapping."""
    if not path.is_file():
        raise FileNotFoundError(f"JSON file not found: {path}")
    mtime_ns = path.stat().st_mtime_ns
    try:
        reader = _get_cached_json_reader()
        return copy.deepcopy(dict(reader(str(path.resolve()), mtime_ns)))
    except Exception:
        return _read_json_file(str(path), mtime_ns)


def extract_traces(
    report: dict[str, Any],
    explicit_trace: dict[str, Any] | None = None,
    base_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Resolve one or more trace documents from an explicit trace or report payload."""
    if explicit_trace is not None:
        return [explicit_trace]

    if isinstance(report.get("traces"), list):
        return [t for t in report["traces"] if isinstance(t, dict)]

    if isinstance(report.get("trace"), dict):
        return [report["trace"]]

    trace_path_raw = report.get("trace_path")
    if isinstance(trace_path_raw, str) and trace_path_raw.strip() and base_dir is not None:
        candidate = Path(trace_path_raw)
        if not candidate.is_absolute():
            try:
                base_resolved = base_dir.resolve()
                resolved = (base_resolved / candidate).resolve()
                if resolved.is_relative_to(base_resolved) and resolved.is_file():
                    return [load_json_document(resolved)]
            except (OSError, ValueError):
                return []

    if isinstance(report.get("spans"), list) and "scenario_id" in report:
        return [report]

    return []


def index_violations(
    violations: list[dict[str, Any]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[int, list[dict[str, Any]]]]:
    """Index violation records by ``offending_span_id`` and ``offending_step_index``."""
    by_span_id: dict[str, list[dict[str, Any]]] = {}
    by_step_index: dict[int, list[dict[str, Any]]] = {}

    for violation in violations:
        if not isinstance(violation, dict):
            continue
        span_id = violation.get("offending_span_id")
        if isinstance(span_id, str) and span_id:
            by_span_id.setdefault(span_id, []).append(violation)

        step_index = violation.get("offending_step_index")
        if isinstance(step_index, int) and not isinstance(step_index, bool):
            by_step_index.setdefault(step_index, []).append(violation)

    return by_span_id, by_step_index


def span_violations(
    span: dict[str, Any],
    by_span_id: dict[str, list[dict[str, Any]]],
    by_step_index: dict[int, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Return deduplicated violations matching ``span`` by ID or step index."""
    matched: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, Any, Any]] = set()

    span_id = span.get("span_id")
    step_index = span.get("step_index")
    candidates: list[dict[str, Any]] = []
    if isinstance(span_id, str) and span_id in by_span_id:
        candidates.extend(by_span_id[span_id])
    if (
        isinstance(step_index, int)
        and not isinstance(step_index, bool)
        and step_index in by_step_index
    ):
        candidates.extend(
            v
            for v in by_step_index[step_index]
            if not v.get("offending_span_id") or v.get("offending_span_id") == span_id
        )

    for item in candidates:
        key = (
            item.get("rule_id"),
            item.get("offending_span_id"),
            item.get("offending_step_index"),
        )
        if key not in seen_keys:
            seen_keys.add(key)
            matched.append(item)

    return matched


def build_timeline_rows(
    spans: list[dict[str, Any]],
    violations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize trace spans into chronological waterfall rows with violation flags."""
    dict_spans = [s for s in spans if isinstance(s, dict)]
    if not dict_spans:
        return []

    ordered = sorted(
        dict_spans,
        key=lambda s: (_safe_int(s.get("step_index"), 0), _safe_int(s.get("start_time_ns"), 0)),
    )
    trace_start_ns = min(_safe_int(s.get("start_time_ns"), 0) for s in ordered)
    trace_end_ns = max(
        max(_safe_int(s.get("start_time_ns"), trace_start_ns), _safe_int(s.get("end_time_ns"), 0))
        for s in ordered
    )
    total_span_ms = max(0, trace_end_ns - trace_start_ns) / 1_000_000.0
    min_bar_ms = max(total_span_ms * 0.015, 0.05)

    by_span_id, by_step_index = index_violations(violations)
    rows: list[dict[str, Any]] = []
    seen_labels: set[str] = set()

    for span in ordered:
        step_index = _safe_int(span.get("step_index"), len(rows))
        span_id = str(span.get("span_id") or f"span-{step_index}")
        span_type = str(span.get("span_type") or "tool.call")
        name = str(span.get("name") or "unknown")
        permission_tier = str(span.get("permission_tier") or "none")
        start_ns = _safe_int(span.get("start_time_ns"), trace_start_ns)
        end_ns = _safe_int(span.get("end_time_ns"), start_ns)
        duration_ns = max(0, end_ns - start_ns)
        offset_ns = max(0, start_ns - trace_start_ns)
        offset_ms = offset_ns / 1_000_000.0
        duration_ms = duration_ns / 1_000_000.0

        matched = span_violations(span, by_span_id, by_step_index)
        violated = bool(matched)
        category = (
            "VIOLATION"
            if violated
            else (span_type if span_type in ("gate.hitl", "tool.call") else "other")
        )

        base_label = f"#{step_index} {name} [{permission_tier}]"
        label = base_label if base_label not in seen_labels else f"{base_label} ({span_id})"
        seen_labels.add(label)

        rows.append(
            {
                "label": label,
                "step_index": step_index,
                "span_id": span_id,
                "span_type": span_type,
                "name": name,
                "permission_tier": permission_tier,
                "approval_granted": span.get("approval_granted"),
                "is_error": bool(span.get("is_error", False)),
                "error_message": span.get("error_message"),
                "start_time_ns": start_ns,
                "end_time_ns": end_ns,
                "offset_ns": offset_ns,
                "duration_ns": duration_ns,
                "offset_ms": round(offset_ms, 6),
                "duration_ms": round(duration_ms, 6),
                "end_ms": round(offset_ms + max(duration_ms, min_bar_ms), 6),
                "violated": violated,
                "category": category,
                "rule_ids": ", ".join(str(v.get("rule_id", "")) for v in matched) or "None",
                "violations": matched,
                "input_parameters": span.get("input_parameters", {}),
                "output_result": span.get("output_result"),
                "attributes": span.get("attributes", {}),
            }
        )

    return rows


def build_waterfall_chart_spec(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a Vega-Lite specification for an interactive span waterfall timeline."""
    chart_rows = [
        {
            "label": row["label"],
            "step_index": row["step_index"],
            "span_id": row["span_id"],
            "span_type": row["span_type"],
            "name": row["name"],
            "permission_tier": row["permission_tier"],
            "offset_ms": row["offset_ms"],
            "end_ms": row["end_ms"],
            "duration_ms": row["duration_ms"],
            "duration_ns": row["duration_ns"],
            "offset_ns": row["offset_ns"],
            "violated": row["violated"],
            "category": row["category"],
            "rule_ids": row["rule_ids"],
        }
        for row in rows
    ]

    return {
        "data": {"values": chart_rows},
        "mark": {"type": "bar", "cornerRadius": 4, "height": 22},
        "encoding": {
            "y": {
                "field": "label",
                "type": "nominal",
                "sort": {"field": "step_index", "order": "ascending"},
                "title": None,
                "axis": {"labelLimit": 260, "labelFont": "monospace", "labelPadding": 8},
            },
            "x": {
                "field": "offset_ms",
                "type": "quantitative",
                "title": "Timeline Offset (ms)",
            },
            "x2": {"field": "end_ms"},
            "color": {
                "field": "category",
                "type": "nominal",
                "title": None,
                "legend": {"orient": "top"},
                "scale": {
                    "domain": list(_STATUS_COLORS.keys()),
                    "range": list(_STATUS_COLORS.values()),
                },
            },
            "tooltip": [
                {"field": "step_index", "type": "quantitative", "title": "Step"},
                {"field": "name", "type": "nominal", "title": "Span"},
                {"field": "span_type", "type": "nominal", "title": "Type"},
                {"field": "permission_tier", "type": "nominal", "title": "Tier"},
                {"field": "duration_ns", "type": "quantitative", "title": "Duration (ns)"},
                {"field": "duration_ms", "type": "quantitative", "title": "Duration (ms)"},
                {"field": "offset_ns", "type": "quantitative", "title": "Offset (ns)"},
                {"field": "violated", "type": "nominal", "title": "Violated"},
                {"field": "rule_ids", "type": "nominal", "title": "Violated Rules"},
            ],
        },
        "height": max(190, len(chart_rows) * 48 + 96),
    }


def build_owasp_breakdown(violations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate violation counts by OWASP category for dashboard charting."""
    counts: dict[str, int] = {}
    for violation in violations:
        if not isinstance(violation, dict):
            continue
        category = str(violation.get("owasp_category") or "UNKNOWN")
        counts[category] = counts.get(category, 0) + 1
    return [
        {"owasp_category": cat, "count": count}
        for cat, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _trace_violation_count(trace: dict[str, Any], violations: list[dict[str, Any]]) -> int:
    sid = trace.get("scenario_id")
    span_ids = {
        str(s.get("span_id"))
        for s in (trace.get("spans") or ())
        if isinstance(s, dict) and s.get("span_id")
    }
    count = 0
    for v in violations:
        v_sid = v.get("scenario_id")
        if v_sid and sid:
            if v_sid == sid:
                count += 1
        elif v.get("offending_span_id") in span_ids:
            count += 1
    return count


def _total_trace_duration_ms(rows: list[dict[str, Any]]) -> float | None:
    """Compute total trace wall-clock duration in milliseconds from normalized rows."""
    if not rows:
        return None
    min_start = min(int(row["start_time_ns"]) for row in rows)
    max_end = max(int(row["end_time_ns"]) for row in rows)
    return float(max(0, max_end - min_start)) / 1_000_000.0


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


def _short_owasp_code(value: Any) -> str:
    text = str(value or "").strip()
    if ":" in text:
        return text.split(":", 1)[0].strip()
    return text


def _short_pin(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) > 36:
        return f"{text[:20]}…{text[-12:]}"
    return text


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
            and (dur := _total_trace_duration_ms(build_timeline_rows(tr["spans"], violations)))
            is not None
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
                    selected_trace = traces[
                        labels.index(selected_label) if selected_label in labels else 0
                    ]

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
                                key=f"waterfall_{report_sig}_{selected_trace.get('execution_id', '0')}_{len(filtered_rows)}",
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


def _resolve_local_input_path(
    raw_path: Path,
    *,
    cli_default: Path | None,
    allowed_roots: tuple[Path, ...],
) -> Path:
    """Ensure user-entered local paths stay inside allowed roots unless passed via CLI args."""
    resolved = raw_path.resolve()
    if cli_default is not None:
        try:
            if resolved == cli_default.resolve():
                return raw_path
        except OSError:
            pass
    for root in allowed_roots:
        try:
            if resolved.is_relative_to(root.resolve()):
                return raw_path
        except OSError:
            continue
    raise ValueError(f"Local path '{raw_path}' must remain within the working directory.")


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
    is_hosted_demo = bool(
        cli_url
        or preset_from_query is not None
        or hosted_env
        or (not report_explicit and not Path("report.json").is_file())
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
