"""OpenTelemetry OTLP JSON ingestion adapter for SecAgent."""

from __future__ import annotations

import json
import math
import time
import uuid
from collections.abc import Mapping
from typing import Any

from secagent.telemetry.redactor import PIIRedactor
from secagent.tiers import resolve_permission_tier

_VALID_SPAN_TIERS = frozenset({"pure", "read", "write", "pay", "admin", "net", "gate", "none"})
_MAX_UNPACK_DEPTH = 32
_FALLBACK_EPOCH_TIMESTAMP = "1970-01-01T00:00:00Z"


def is_otlp_payload(doc: Any) -> bool:
    """Return True if ``doc`` looks like an OTLP JSON trace export."""
    return isinstance(doc, Mapping) and isinstance(doc.get("resourceSpans"), list)


def _to_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
        return None
    if isinstance(value, (int, float)):
        return bool(value)
    return None


def _to_int_ns(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            fval = float(value)
            return int(fval) if math.isfinite(fval) else default
        except (TypeError, ValueError):
            return default


def _unpack_any_value(raw: Any, _depth: int = 0) -> Any:
    if _depth > _MAX_UNPACK_DEPTH:
        return None
    if not isinstance(raw, Mapping):
        return raw
    if "stringValue" in raw:
        return str(raw["stringValue"])
    if "boolValue" in raw:
        parsed_bool = _to_bool(raw["boolValue"])
        return parsed_bool if parsed_bool is not None else False
    if "intValue" in raw:
        try:
            return int(raw["intValue"])
        except (TypeError, ValueError):
            return str(raw["intValue"])
    if "doubleValue" in raw:
        try:
            fval = float(raw["doubleValue"])
            return fval if math.isfinite(fval) else str(raw["doubleValue"])
        except (TypeError, ValueError):
            return str(raw["doubleValue"])
    if "bytesValue" in raw:
        return str(raw["bytesValue"])
    if "arrayValue" in raw and isinstance(raw["arrayValue"], Mapping):
        values = raw["arrayValue"].get("values") or ()
        return [_unpack_any_value(item, _depth + 1) for item in values]
    if "kvlistValue" in raw and isinstance(raw["kvlistValue"], Mapping):
        values = raw["kvlistValue"].get("values") or ()
        return {
            str(entry.get("key", "")): _unpack_any_value(entry.get("value"), _depth + 1)
            for entry in values
            if isinstance(entry, Mapping)
        }
    return None


def _unpack_attributes(raw_attrs: Any) -> dict[str, Any]:
    if isinstance(raw_attrs, Mapping):
        return {str(k): v for k, v in raw_attrs.items()}
    if not isinstance(raw_attrs, list):
        return {}
    out: dict[str, Any] = {}
    for item in raw_attrs:
        if isinstance(item, Mapping) and "key" in item:
            out[str(item["key"])] = _unpack_any_value(item.get("value"))
    return out


def _parse_maybe_json(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (
            stripped.startswith("[") and stripped.endswith("]")
        ):
            try:
                return json.loads(stripped)
            except ValueError:
                return value
    return value


def _infer_span_type(attrs: Mapping[str, Any], raw_name: str) -> str:
    explicit = str(attrs.get("secagent.span_type") or "").strip()
    if explicit in {"agent.run", "model.inference", "tool.call", "gate.hitl"}:
        return explicit
    if _to_bool(attrs.get("secagent.approval_granted")) is not None:
        return "gate.hitl"
    op = str(attrs.get("gen_ai.operation.name") or "").strip().lower()
    if op == "execute_tool":
        return "tool.call"
    if op in {"chat", "text_completion", "generate_content", "embeddings"}:
        return "model.inference"
    if op in {"invoke_agent", "invoke_workflow", "create_agent"}:
        return "agent.run"
    oi_kind = str(attrs.get("openinference.span.kind") or "").strip().upper()
    if oi_kind in {"TOOL", "RETRIEVER"}:
        return "tool.call"
    if oi_kind in {"LLM", "EMBEDDING", "RERANKER"}:
        return "model.inference"
    if oi_kind in {"AGENT", "CHAIN", "GUARDRAIL"}:
        return "agent.run"
    tl_kind = str(attrs.get("traceloop.span.kind") or "").strip().lower()
    if tl_kind == "tool":
        return "tool.call"
    if tl_kind in {"llm", "chat"}:
        return "model.inference"
    if tl_kind in {"agent", "workflow", "task"}:
        return "agent.run"
    if "approval_gate" in raw_name.lower():
        return "gate.hitl"
    if "gen_ai.tool.name" in attrs or "tool.name" in attrs:
        return "tool.call"
    if "gen_ai.request.model" in attrs or "llm.model_name" in attrs:
        return "model.inference"
    if any(
        k in attrs for k in ("db.statement", "db.query.text", "url.full", "http.url", "rpc.method")
    ):
        return "tool.call"
    return "agent.run"


def _first_present(attrs: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in attrs and attrs[key] is not None:
            return attrs[key]
    return None


def _to_input_dict(value: Any) -> dict[str, Any]:
    parsed = _parse_maybe_json(value)
    if isinstance(parsed, dict):
        return parsed
    if parsed is None:
        return {}
    return {"input": parsed}


def _to_output_value(value: Any, _depth: int = 0) -> Any:
    if _depth > _MAX_UNPACK_DEPTH:
        raise ValueError(f"OTLP output nesting exceeds maximum depth ({_MAX_UNPACK_DEPTH})")
    parsed = _parse_maybe_json(value)
    if isinstance(parsed, list):
        return [_to_output_value(item, _depth + 1) for item in parsed]
    if parsed is None or isinstance(parsed, (dict, str, int, float, bool)):
        return parsed
    return str(parsed)


def _extract_event_io(raw_events: Any) -> tuple[Any, Any]:
    """Extract prompt/input and completion/output payloads from OTel GenAI Span Events."""
    if not isinstance(raw_events, list):
        return None, None
    inputs: list[Any] = []
    outputs: list[Any] = []
    for event in raw_events:
        if not isinstance(event, Mapping):
            continue
        ev_name = str(event.get("name") or "").strip().lower()
        ev_attrs = _unpack_attributes(event.get("attributes"))
        if ev_name in {
            "gen_ai.user.message",
            "gen_ai.system.message",
            "gen_ai.developer.message",
            "gen_ai.tool.message",
        }:
            content = ev_attrs.get("content") or ev_attrs.get("gen_ai.prompt") or ev_attrs
            if content:
                inputs.append({"role": ev_name.split(".")[1], "content": content})
        elif ev_name in {"gen_ai.assistant.message", "gen_ai.choice"}:
            content = (
                ev_attrs.get("message")
                or ev_attrs.get("content")
                or ev_attrs.get("gen_ai.completion")
                or ev_attrs
            )
            if content:
                outputs.append(content)
    in_val: Any = {"messages": inputs} if inputs else None
    out_val: Any = outputs[0] if len(outputs) == 1 else (outputs if outputs else None)
    return in_val, out_val


def _extract_indexed_objects(attrs: Mapping[str, Any], prefix: str) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for key, val in attrs.items():
        if not key.startswith(prefix):
            continue
        rest = key[len(prefix) :]
        idx_str, _, field = rest.partition(".")
        if not idx_str.isdigit() or not field:
            continue
        grouped.setdefault(idx_str, {})[field] = val
    return [grouped[idx] for idx in sorted(grouped, key=int)]


def _topo_sort_spans(spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort spans by start_time_ns, ordering parents before children on equal timestamps."""
    by_id = {str(s["span_id"]): s for s in spans if s.get("span_id")}
    depth_cache: dict[str, int] = {}

    def _depth(sid: str) -> int:
        if sid in depth_cache:
            return depth_cache[sid]
        path: list[str] = []
        visiting: set[str] = set()
        current = sid
        base_depth = 0
        while True:
            if current in depth_cache:
                base_depth = depth_cache[current]
                break
            if current in visiting:
                base_depth = 0
                break
            span = by_id.get(current)
            parent = str(span.get("parent_span_id") or "") if span else ""
            if not parent or parent not in by_id:
                depth_cache[current] = 0
                base_depth = 0
                break
            visiting.add(current)
            path.append(current)
            current = parent
        for offset, node_id in enumerate(reversed(path), start=1):
            depth_cache[node_id] = base_depth + offset
        return depth_cache[sid]

    return sorted(
        spans,
        key=lambda s: (
            int(s.get("start_time_ns") or 0),
            _depth(str(s.get("span_id") or "")),
        ),
    )


def convert_otlp_to_traces(
    doc: Mapping[str, Any],
    *,
    tier_overrides: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Convert an OpenTelemetry OTLP JSON export into SecAgent trace documents."""
    grouped: dict[str, dict[str, Any]] = {}
    overrides_dict = dict(tier_overrides or {})

    for res_span in doc.get("resourceSpans") or ():
        if not isinstance(res_span, Mapping):
            continue
        res_attrs = _unpack_attributes(
            (res_span.get("resource") or {}).get("attributes")
            if isinstance(res_span.get("resource"), Mapping)
            else ()
        )
        service_name = str(res_attrs.get("service.name") or "otlp_agent")
        for scope_span in res_span.get("scopeSpans") or ():
            if not isinstance(scope_span, Mapping):
                continue
            for raw_span in scope_span.get("spans") or ():
                if not isinstance(raw_span, Mapping):
                    continue
                attrs = _unpack_attributes(raw_span.get("attributes"))
                span_id = str(raw_span.get("spanId") or uuid.uuid4().hex[:16])
                trace_id = str(raw_span.get("traceId") or f"notrace-{span_id}")
                parent_id = raw_span.get("parentSpanId") or None
                raw_name = str(raw_span.get("name") or "span")
                span_type = _infer_span_type(attrs, raw_name)

                if span_type == "tool.call":
                    name = str(
                        attrs.get("gen_ai.tool.name")
                        or attrs.get("tool.name")
                        or attrs.get("traceloop.entity.name")
                        or attrs.get("rpc.method")
                        or (
                            "query_db"
                            if ("db.statement" in attrs or "db.query.text" in attrs)
                            else raw_name
                        )
                    )
                elif span_type == "model.inference":
                    name = str(
                        attrs.get("gen_ai.request.model")
                        or attrs.get("gen_ai.response.model")
                        or attrs.get("llm.model_name")
                        or raw_name
                    )
                elif span_type == "agent.run":
                    name = str(
                        attrs.get("gen_ai.agent.name")
                        or attrs.get("gen_ai.agent.id")
                        or attrs.get("traceloop.entity.name")
                        or raw_name
                    )
                else:
                    name = raw_name

                raw_tier = str(attrs.get("secagent.permission_tier") or "")
                oi_kind = str(attrs.get("openinference.span.kind") or "").strip().upper()
                if span_type == "tool.call":
                    if raw_tier in _VALID_SPAN_TIERS and raw_tier != "none":
                        permission_tier = raw_tier
                    elif oi_kind == "RETRIEVER":
                        permission_tier = overrides_dict.get(name, "read")
                    elif "url.full" in attrs or "http.url" in attrs or "rpc.method" in attrs:
                        permission_tier = overrides_dict.get(name, "net")
                    else:
                        permission_tier = resolve_permission_tier(name, overrides=overrides_dict)
                elif span_type == "gate.hitl":
                    permission_tier = "gate"
                else:
                    permission_tier = "none"

                start_ns = _to_int_ns(raw_span.get("startTimeUnixNano"), 0)
                end_ns = max(start_ns, _to_int_ns(raw_span.get("endTimeUnixNano"), start_ns))
                status_obj = raw_span.get("status")
                status_code = status_obj.get("code") if isinstance(status_obj, Mapping) else None
                explicit_err = _to_bool(attrs.get("secagent.is_error"))
                is_error = bool(
                    explicit_err is True or status_code in (2, "STATUS_CODE_ERROR", "ERROR")
                )
                error_msg = (
                    attrs.get("secagent.error_message")
                    or (status_obj.get("message") if isinstance(status_obj, Mapping) else None)
                    or attrs.get("error.type")
                    or None
                )

                ev_in, ev_out = _extract_event_io(raw_span.get("events"))
                raw_inputs = _first_present(
                    attrs,
                    (
                        "gen_ai.tool.call.arguments",
                        "gen_ai.tool.arguments",
                        "gen_ai.input.messages",
                        "tool.parameters",
                        "secagent.input_parameters",
                        "traceloop.entity.input",
                        "input.value",
                        "llm.prompts",
                    ),
                )
                if raw_inputs is None:
                    if "db.statement" in attrs or "db.query.text" in attrs:
                        raw_inputs = {
                            "sql": attrs.get("db.query.text") or attrs.get("db.statement")
                        }
                    elif "url.full" in attrs or "http.url" in attrs:
                        raw_inputs = {"url": attrs.get("url.full") or attrs.get("http.url")}
                    else:
                        indexed_in = _extract_indexed_objects(
                            attrs, "llm.input_messages."
                        ) or _extract_indexed_objects(attrs, "gen_ai.prompt.")
                        raw_inputs = {"messages": indexed_in} if indexed_in else ev_in

                raw_outputs = _first_present(
                    attrs,
                    (
                        "gen_ai.tool.call.result",
                        "gen_ai.tool.results",
                        "gen_ai.output.messages",
                        "secagent.output_result",
                        "traceloop.entity.output",
                        "output.value",
                        "llm.completions",
                        "retrieval.documents",
                    ),
                )
                if raw_outputs is None:
                    indexed_docs = _extract_indexed_objects(attrs, "retrieval.documents.")
                    if indexed_docs:
                        raw_outputs = indexed_docs
                    else:
                        indexed_out = _extract_indexed_objects(
                            attrs, "llm.output_messages."
                        ) or _extract_indexed_objects(attrs, "gen_ai.completion.")
                        raw_outputs = {"messages": indexed_out} if indexed_out else ev_out
                approval = _to_bool(attrs.get("secagent.approval_granted"))

                span_entry: dict[str, Any] = {
                    "span_id": span_id,
                    "step_index": 0,
                    "span_type": span_type,
                    "name": name,
                    "start_time_ns": start_ns,
                    "end_time_ns": end_ns,
                    "permission_tier": permission_tier,
                    "approval_granted": approval,
                    "input_parameters": PIIRedactor.scrub_container(_to_input_dict(raw_inputs)),
                    "output_result": PIIRedactor.scrub_container(_to_output_value(raw_outputs)),
                    "is_error": is_error,
                    "error_message": PIIRedactor.scrub_text(str(error_msg)) if error_msg else None,
                    "trace_id": trace_id,
                    "parent_span_id": str(parent_id) if parent_id else None,
                    "attributes": PIIRedactor.scrub_container(dict(attrs)),
                }

                bucket = grouped.setdefault(
                    trace_id,
                    {
                        "scenario_id": f"OTLP-{trace_id[:8]}",
                        "execution_id": trace_id,
                        "timestamp": _FALLBACK_EPOCH_TIMESTAMP,
                        "caller_role": "unknown",
                        "task_context": "default",
                        "metadata": {"framework": f"otlp:{service_name}"},
                        "spans": [],
                    },
                )
                if attrs.get("secagent.scenario_id") and (
                    not parent_id or bucket["scenario_id"].startswith("OTLP-")
                ):
                    bucket["scenario_id"] = str(attrs["secagent.scenario_id"])
                if attrs.get("secagent.caller_role") and (
                    not parent_id or bucket["caller_role"] == "unknown"
                ):
                    bucket["caller_role"] = str(attrs["secagent.caller_role"])
                if attrs.get("secagent.task_context") and (
                    not parent_id or bucket["task_context"] == "default"
                ):
                    bucket["task_context"] = str(attrs["secagent.task_context"])
                bucket["spans"].append(span_entry)

    traces: list[dict[str, Any]] = []
    for trace_doc in grouped.values():
        trace_doc["spans"] = _topo_sort_spans(trace_doc["spans"])
        positive_starts = [
            int(s["start_time_ns"]) for s in trace_doc["spans"] if s["start_time_ns"] > 0
        ]
        if positive_starts:
            trace_doc["timestamp"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(min(positive_starts) / 1_000_000_000)
            )
        for idx, sp in enumerate(trace_doc["spans"]):
            sp["step_index"] = idx
        traces.append(trace_doc)
    return traces
