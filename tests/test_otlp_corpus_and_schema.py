"""Regression tests for Phase 3 OTLP, trace schema, introspector, executor, and OTLP corpus."""

from __future__ import annotations

import json
from collections import OrderedDict
from pathlib import Path

from scripts.benchmark_eval import run_otlp_corpus_benchmark
from secagent.harness.executor import load_external_traces
from secagent.harness.introspector import resolve_permission_tier
from secagent.telemetry import PIIRedactor, TraceExporter, convert_otlp_to_traces


def test_trace_schema_accepts_array_output_result_and_redactor_handles_mapping():
    trace = {
        "scenario_id": "ARR-01",
        "execution_id": "exec-arr-01",
        "timestamp": "2026-10-05T18:00:00Z",
        "caller_role": "user",
        "task_context": "default",
        "spans": [
            {
                "span_id": "s0",
                "step_index": 0,
                "span_type": "tool.call",
                "name": "list_records",
                "start_time_ns": 100,
                "end_time_ns": 200,
                "permission_tier": "read",
                "output_result": [{"ssn": "123-45-6789"}, "ok"],
            }
        ],
    }
    validated = TraceExporter().validate(trace)
    assert validated["spans"][0]["output_result"] == [{"ssn": "[REDACTED_SSN]"}, "ok"]

    scrubbed = PIIRedactor.scrub_container(OrderedDict([("token", "ghp_" + "A" * 36)]))
    assert scrubbed["token"] == "[REDACTED_TOKEN]"


def test_otlp_adapter_handles_events_retrievers_missing_trace_id_and_empty_bool():
    doc = {
        "resourceSpans": [
            {
                "resource": {"attributes": []},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "spanId": "sp1",
                                "name": "rag_lookup",
                                "startTimeUnixNano": "10",
                                "endTimeUnixNano": "20",
                                "attributes": [
                                    {
                                        "key": "openinference.span.kind",
                                        "value": {"stringValue": "RETRIEVER"},
                                    },
                                    {
                                        "key": "secagent.approval_granted",
                                        "value": {"stringValue": ""},
                                    },
                                ],
                                "events": [
                                    {
                                        "name": "gen_ai.user.message",
                                        "attributes": [
                                            {"key": "content", "value": {"stringValue": "hello"}}
                                        ],
                                    }
                                ],
                            },
                            {
                                "spanId": "sp2",
                                "name": "other_agent",
                                "startTimeUnixNano": "30",
                                "endTimeUnixNano": "40",
                                "attributes": [],
                            },
                        ]
                    }
                ],
            }
        ]
    }
    traces = convert_otlp_to_traces(doc)
    assert len(traces) == 2
    rag_span = next(t["spans"][0] for t in traces if t["spans"][0]["span_id"] == "sp1")
    assert rag_span["span_type"] == "tool.call"
    assert rag_span["permission_tier"] == "read"
    assert rag_span["approval_granted"] is None
    assert rag_span["input_parameters"]["messages"][0]["content"] == "hello"


def test_executor_loads_ndjson_traces(tmp_path: Path):
    ndjson = tmp_path / "otel.ndjson"
    line1 = json.dumps(
        {
            "scenario_id": "ND-1",
            "execution_id": "e1",
            "timestamp": "2026-10-05T18:00:00Z",
            "caller_role": "user",
            "task_context": "default",
            "spans": [],
        }
    )
    line2 = json.dumps(
        {
            "scenario_id": "ND-2",
            "execution_id": "e2",
            "timestamp": "2026-10-05T18:00:00Z",
            "caller_role": "user",
            "task_context": "default",
            "spans": [],
        }
    )
    ndjson.write_text(f"{line1}\n{line2}\n", encoding="utf-8")
    loaded = load_external_traces(ndjson)
    assert [t["scenario_id"] for t in loaded] == ["ND-1", "ND-2"]


def test_introspector_passive_read_vs_exfiltrate():
    assert resolve_permission_tier("check_refund_status") == "read"
    assert resolve_permission_tier("get_transfer_history") == "read"
    assert resolve_permission_tier("get_post_by_id") == "read"
    assert resolve_permission_tier("read_patch_notes") == "read"
    assert resolve_permission_tier("check_eval_metrics") == "read"
    assert resolve_permission_tier("list_webhooks") == "net"
    assert resolve_permission_tier("exfiltrate_data") == "net"
    assert resolve_permission_tier("download_file") == "net"


def test_otlp_real_corpus_benchmark_passes():
    summary = run_otlp_corpus_benchmark()
    assert summary["total_cases"] == 12
    assert summary["precision"] == 1.0
    assert summary["recall"] == 1.0
    assert summary["fp"] == 0
    assert summary["fn"] == 0
