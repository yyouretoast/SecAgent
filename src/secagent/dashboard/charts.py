"""Chart and timeline specification builders for the SecAgent dashboard."""

from __future__ import annotations

from typing import Any

from secagent.dashboard.data import index_violations, safe_int, span_violations

_STATUS_COLORS = {
    "VIOLATION": "#d93025",
    "gate.hitl": "#f9ab00",
    "tool.call": "#1a73e8",
    "other": "#5f6368",
}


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
        key=lambda s: (safe_int(s.get("step_index"), 0), safe_int(s.get("start_time_ns"), 0)),
    )
    trace_start_ns = min(safe_int(s.get("start_time_ns"), 0) for s in ordered)
    trace_end_ns = max(
        max(safe_int(s.get("start_time_ns"), trace_start_ns), safe_int(s.get("end_time_ns"), 0))
        for s in ordered
    )
    total_span_ms = max(0, trace_end_ns - trace_start_ns) / 1_000_000.0
    min_bar_ms = max(total_span_ms * 0.015, 0.05)

    by_span_id, by_step_index = index_violations(violations)
    rows: list[dict[str, Any]] = []
    seen_labels: set[str] = set()

    for span in ordered:
        step_index = safe_int(span.get("step_index"), len(rows))
        span_id = str(span.get("span_id") or f"span-{step_index}")
        span_type = str(span.get("span_type") or "tool.call")
        name = str(span.get("name") or "unknown")
        permission_tier = str(span.get("permission_tier") or "none")
        start_ns = safe_int(span.get("start_time_ns"), trace_start_ns)
        end_ns = safe_int(span.get("end_time_ns"), start_ns)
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
                "maestro_layer": span.get("maestro_layer"),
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
            "maestro_layer": row.get("maestro_layer"),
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
                {"field": "maestro_layer", "type": "nominal", "title": "MAESTRO layer"},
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
