"""Modular helpers for SecAgent's Streamlit audit dashboard."""

from secagent.dashboard.charts import (
    build_owasp_breakdown,
    build_timeline_rows,
    build_waterfall_chart_spec,
)
from secagent.dashboard.data import (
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
    safe_int,
    span_violations,
)
from secagent.dashboard.demo import (
    _build_demo_bundle,
    _get_live_cli_url,
    load_demo_bundle,
    resolve_is_hosted_demo,
)

__all__ = [
    "_build_demo_bundle",
    "_format_step",
    "_get_live_cli_url",
    "_parse_display_output",
    "_raw_trace_duration_ms",
    "_report_flag_explicit",
    "_resolve_local_input_path",
    "_short_owasp_code",
    "_short_pin",
    "_total_trace_duration_ms",
    "_trace_violation_count",
    "build_owasp_breakdown",
    "build_timeline_rows",
    "build_waterfall_chart_spec",
    "diff_violations",
    "extract_traces",
    "index_violations",
    "load_demo_bundle",
    "load_json_document",
    "parse_app_args",
    "resolve_is_hosted_demo",
    "safe_int",
    "span_violations",
]
