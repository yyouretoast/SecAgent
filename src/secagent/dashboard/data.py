"""Data normalization, argument parsing, diffing, and JSON loading for the dashboard."""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_OWASP_TRACKS = ("ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI08", "ASI10")
_SEQUENTIAL_SCENARIO_RE = re.compile(r"^(GEN-[A-Z0-9-]+|FUZZ)-\d+$")
_TOOL_MESSAGE_RE = re.compile(
    r"^content=(['\"])(.*?)\1(?:\s+name=(['\"])(.*?)\3)?(?:\s+tool_call_id=(['\"])(.*?)\5)?",
    re.DOTALL,
)

_CACHED_JSON_READER: Any = None


def safe_int(value: Any, default: int = 0) -> int:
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
    parser.add_argument("--report", "-r", type=Path, default=Path("report.json"))
    parser.add_argument("--trace", "-t", type=Path, default=None)
    parser.add_argument("--baseline", "-b", type=Path, default=None)
    args, _ = parser.parse_known_args(argv)
    return args


def _report_flag_explicit(argv: list[str] | None) -> bool:
    tokens = sys.argv[1:] if argv is None else argv
    return any(tok == "--report" or tok == "-r" or tok.startswith("--report=") for tok in tokens)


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


def _raw_trace_duration_ms(spans: list[dict[str, Any]]) -> float | None:
    """Compute wall-clock trace duration directly from raw spans without full row normalization."""
    dict_spans = [s for s in spans if isinstance(s, dict)]
    if not dict_spans:
        return None
    min_start = min(safe_int(s.get("start_time_ns"), 0) for s in dict_spans)
    max_end = max(
        max(safe_int(s.get("start_time_ns"), min_start), safe_int(s.get("end_time_ns"), 0))
        for s in dict_spans
    )
    return float(max(0, max_end - min_start)) / 1_000_000.0


def _total_trace_duration_ms(rows: list[dict[str, Any]]) -> float | None:
    """Compute total trace wall-clock duration in milliseconds from normalized rows."""
    if not rows:
        return None
    min_start = min(int(row["start_time_ns"]) for row in rows)
    max_end = max(int(row["end_time_ns"]) for row in rows)
    return float(max(0, max_end - min_start)) / 1_000_000.0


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
