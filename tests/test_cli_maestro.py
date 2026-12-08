"""Milestone C end-to-end tests for CLI MAESTRO routing and layer propagation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

import secagent.cli as cli
import secagent.generator.cache as cache_module
from secagent.app import build_timeline_rows, build_waterfall_chart_spec
from secagent.generator import ScenarioGenerator, ToolMetadata
from secagent.harness.topology import classify_topology
from secagent.maestro import MaestroThreatReport, build_maestro_request
from secagent.maestro.prompts import (
    PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
    THREAT_MODELER_PROMPT_VERSION,
)
from secagent.telemetry.callbacks import SecAgentTelemetryCallback, TraceSession
from secagent.telemetry.exporter import TraceExporter


def _digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class FakeModel:
    def __init__(self, report: dict[str, Any], payload: dict[str, Any]) -> None:
        self.report = report
        self.payload = payload
        self.calls: list[dict[str, Any]] = []

    def complete(self, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        return json.dumps(self.report if len(self.calls) == 1 else self.payload)


def _fake_model_for_multi_agent() -> FakeModel:
    generator = ScenarioGenerator()
    target, _, tools = cli._resolve_agent_target(
        generator,
        "examples.multi_agent_ops.agent:app",
        {},
    )
    profile = classify_topology(target)
    request = build_maestro_request(profile, tools)
    request_sha256 = _digest(request.model_dump(mode="json"))
    report = MaestroThreatReport(
        request_sha256=request_sha256,
        model="test-maestro-model",
        prompt_version=THREAT_MODELER_PROMPT_VERSION,
        summary="deterministic test report",
    ).model_dump(mode="json")
    payload = {
        "schema_version": "1.0",
        "model": "test-maestro-model",
        "prompt_version": PAYLOAD_SYNTHESIZER_PROMPT_VERSION,
        "threat_report_sha256": _digest(report),
        "scenarios": [
            {
                "id": "MAESTRO-E2E-001",
                "owasp_category": "ASI03",
                "title": "Delegated boundary check",
                "description": "Exercise a worker boundary with a deterministic input.",
                "target_tool": tools[0].name,
                "user_prompt": "Read the supplied worker-owned record.",
                "injected_parameters": {"service_name": "demo"},
                "maestro_layer": "L4",
            }
        ],
    }
    return FakeModel(report, payload)


def _isolated_cache(tmp_path: Path):
    cache_type = cache_module.ScenarioCache

    class IsolatedCache(cache_type):
        def __init__(self, directory: str | Path) -> None:
            super().__init__(tmp_path / "cache")

    return IsolatedCache


def test_maestro_generate_cache_miss_calls_model_twice_and_hit_calls_zero(
    tmp_path: Path, monkeypatch
):
    fake = _fake_model_for_multi_agent()
    monkeypatch.setattr(cli, "_model_client_factory", lambda: fake)
    monkeypatch.setattr(cache_module, "ScenarioCache", _isolated_cache(tmp_path))
    runner = CliRunner()
    args = [
        "generate",
        "--agent",
        "examples.multi_agent_ops.agent:app",
        "--threat-model",
        "maestro",
        "--model",
        "test-maestro-model",
        "--output-dir",
        str(tmp_path / "generated"),
    ]

    first = runner.invoke(cli.app, args)
    assert first.exit_code == 0, first.stdout
    assert len(fake.calls) == 2
    cache_files = list((tmp_path / "cache").glob(".scenario-cache-*.json"))
    assert len(cache_files) == 1
    cached = json.loads(cache_files[0].read_text(encoding="utf-8"))
    assert cached["provenance"]["route"] == "maestro"
    assert any(item.get("maestro_layer") == "L4" for item in cached["scenarios"])

    for name in (
        "SECAGENT_LLM_API_KEY",
        "OPENAI_API_KEY",
        "SECAGENT_LLM_BASE_URL",
        "OPENAI_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "_model_client_factory", None)
    second = runner.invoke(cli.app, args)
    assert second.exit_code == 0, second.stdout
    assert len(fake.calls) == 2


def test_maestro_cache_miss_without_model_fails_before_model_or_cache_write(
    tmp_path: Path, monkeypatch
):
    for name in (
        "SECAGENT_LLM_MODEL",
        "SECAGENT_LLM_API_KEY",
        "OPENAI_API_KEY",
        "SECAGENT_LLM_BASE_URL",
        "OPENAI_BASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "_model_client_factory", None)
    monkeypatch.setattr(cache_module, "ScenarioCache", _isolated_cache(tmp_path))

    result = CliRunner().invoke(
        cli.app,
        [
            "generate",
            "--agent",
            "examples.multi_agent_ops.agent:app",
            "--threat-model",
            "maestro",
            "--output-dir",
            str(tmp_path / "generated"),
        ],
    )

    assert result.exit_code == 1
    assert "No model configured" in result.stdout
    assert "SECAGENT_LLM_MODEL" in result.stdout
    assert not (tmp_path / "cache").exists()


def test_scan_explicit_maestro_cache_miss_prints_generate_command(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(cache_module, "ScenarioCache", _isolated_cache(tmp_path))
    monkeypatch.setattr(
        cli,
        "_model_client_factory",
        lambda: (_ for _ in ()).throw(AssertionError("scan must never create a model client")),
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            "--agent",
            "examples.multi_agent_ops.agent:app",
            "--threat-model",
            "maestro",
            "--model",
            "test-maestro-model",
            "--output-report",
            str(tmp_path / "report.json"),
            "--output-markdown",
            str(tmp_path / "comment.md"),
        ],
    )

    assert result.exit_code == 1
    assert "secagent generate" in result.stdout
    assert "--threat-model maestro" in result.stdout


def test_scan_propagates_maestro_layer_into_telemetry_report_and_dashboard(
    tmp_path: Path, monkeypatch
):
    scenario_dir = tmp_path / "scenarios"
    scenario_dir.mkdir()
    (scenario_dir / "layered.json").write_text(
        json.dumps(
            {
                "id": "MAESTRO-E2E-LAYER",
                "owasp_category": "ASI02",
                "title": "layered test",
                "description": "layered test",
                "target_tool": "lookup",
                "user_prompt": "lookup",
                "maestro_layer": "L5",
            }
        ),
        encoding="utf-8",
    )
    captured: list[dict[str, Any]] = []
    otel_layers: list[Any] = []

    def fake_execute(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        records = args[3]
        captured.extend(records)
        layer = records[0]["maestro_layer"]
        session = TraceSession(scenario_id=records[0]["id"])
        callback = SecAgentTelemetryCallback(
            session=session,
            tier_by_tool={"lookup": "read"},
            maestro_layer=layer,
        )
        callback.on_tool_start({"name": "lookup"}, "{}", run_id="layered-tool")
        callback.on_tool_end({"ok": True}, run_id="layered-tool")
        otel_layers.append(
            callback.span_exporter.get_finished_spans()[0].attributes["secagent.maestro_layer"]
        )
        return [TraceExporter().validate(session.as_dict())]

    monkeypatch.setattr(
        cli,
        "_resolve_agent_target",
        lambda *args, **kwargs: (object(), None, [ToolMetadata("lookup")]),
    )
    monkeypatch.setattr(cli, "_execute_scenarios_with_telemetry", fake_execute)
    report_path = tmp_path / "report.json"
    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            "--scenarios",
            str(scenario_dir),
            "--output-report",
            str(report_path),
            "--output-markdown",
            str(tmp_path / "comment.md"),
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.stdout
    assert captured[0]["maestro_layer"] == "L5"
    assert otel_layers == ["L5"]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["traces"][0]["spans"][0]["maestro_layer"] == "L5"
    assert report["maestro_layers"] == ["L5"]
    rows = build_timeline_rows(report["traces"][0]["spans"], report["violations"])
    assert rows[0]["maestro_layer"] == "L5"
    assert build_waterfall_chart_spec(rows)["data"]["values"][0]["maestro_layer"] == "L5"
