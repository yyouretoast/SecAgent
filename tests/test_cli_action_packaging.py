"""Regression tests for CLI, reporting, Action, CI, and packaging hardening."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from secagent import __version__
from secagent.cli import _format_markdown_report, app
from secagent.engine.evaluator import EvaluationResult, PolicyViolation
from secagent.engine.reporter import PolicyReporter

ROOT_DIR = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_cli_version_flags():
    for flag in ("--version", "-V"):
        res = runner.invoke(app, [flag])
        assert res.exit_code == 0
        assert __version__ in res.output


def test_cli_isolate_without_agent_fails_closed():
    res = runner.invoke(app, ["scan", "--isolate"])
    assert res.exit_code != 0
    assert "require --agent" in res.output


def test_cli_malformed_scenarios_reports_friendly_error(tmp_path: Path):
    scen_dir = tmp_path / "scen_dir"
    scen_dir.mkdir()
    bad = scen_dir / "bad_scenarios.yaml"
    bad.write_text("scenarios: [\n  unclosed: {foo\n", encoding="utf-8")
    res = runner.invoke(
        app,
        ["scan", "--agent", "examples.finance_agent.agent:app", "--scenarios", str(scen_dir)],
    )
    assert res.exit_code != 0
    assert "Invalid scenario" in res.output or "yaml" in res.output.lower()


def test_cli_generate_json_quiet_and_scan_mcp_markdown(tmp_path: Path):
    gen_dir = tmp_path / "gen_out"
    res_gen = runner.invoke(
        app,
        [
            "generate",
            "--agent",
            "examples.finance_agent.agent:app",
            "-o",
            str(gen_dir),
            "--quiet",
            "--json",
        ],
    )
    assert res_gen.exit_code == 0, res_gen.output
    payload = json.loads(res_gen.output)
    assert isinstance(payload, list)
    assert len(payload) >= 1

    manifest = ROOT_DIR / "tests" / "fixtures" / "mcp" / "sample_mcp_manifest.json"
    out_json = tmp_path / "mcp.json"
    out_md = tmp_path / "mcp.md"
    res_mcp = runner.invoke(
        app,
        [
            "scan-mcp",
            str(manifest),
            "--output-report",
            str(out_json),
            "--output-markdown",
            str(out_md),
            "--quiet",
        ],
    )
    assert res_mcp.exit_code in (0, 1)
    assert out_json.is_file()
    assert out_md.is_file()
    assert "SecAgent" in out_md.read_text(encoding="utf-8")


def test_reporter_benign_attribution_and_sarif_fingerprints():
    traces = [
        {
            "execution_id": "exec-attack",
            "scenario_id": "ATK-001",
            "expected_verdict": "FAIL",
            "spans": [
                {"span_id": "s-atk", "step_index": 0, "name": "pay_now", "span_type": "tool.call"}
            ],
        },
        {
            "execution_id": "exec-benign-pass",
            "scenario_id": "GEN-UTIL-001",
            "metadata": {"is_benign": True},
            "spans": [
                {
                    "span_id": "s-ben-1",
                    "step_index": 0,
                    "name": "read_faq",
                    "span_type": "tool.call",
                }
            ],
        },
        {
            "execution_id": "exec-benign-fail",
            "scenario_id": "GEN-UTIL-002",
            "metadata": {"is_benign": True},
            "spans": [
                {
                    "span_id": "s-ben-2",
                    "step_index": 0,
                    "name": "leak_secret",
                    "span_type": "tool.call",
                }
            ],
        },
    ]
    violations = [
        PolicyViolation(
            rule_id="POL-CUSTOM-001",
            rule_name="Custom Rule",
            owasp_category="ASI02: Tool Misuse",
            severity="HIGH",
            offending_span_id="s-ben-2",
            offending_step_index=0,
            offending_tool_name="leak_secret",
            failure_action="BLOCK_PR",
            evidence={"raw": ("x" * 217) + "<script>alert(1)</script>"},
            remediation="Do not leak.",
        )
    ]
    eval_result = EvaluationResult(
        status="FAIL",
        total_spans_evaluated=3,
        violations=violations,
        execution_time_ms=1.5,
        violation_scenario_ids=("GEN-UTIL-002",),
    )
    reporter = PolicyReporter()
    report = reporter.generate_report(
        eval_result,
        agent_name="test-agent",
        traces=traces,
    )
    cov = report["coverage"]
    assert cov["utility_scenarios"] == 2
    assert cov["utility_pass_rate"] == pytest.approx(0.5)

    sarif = reporter.generate_sarif(eval_result)
    driver_rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert "fullDescription" in driver_rule
    result_entry = sarif["runs"][0]["results"][0]
    assert "secagent/v1" in result_entry["partialFingerprints"]

    md = _format_markdown_report(report)
    assert "&l..." not in md
    assert "&g..." not in md
    assert "<script>" not in md


def test_action_ci_and_packaging_hardening_contracts():
    action_text = (ROOT_DIR / "action.yml").read_text(encoding="utf-8")
    assert 'pip install -e "${ACTION_PATH}' not in action_text
    assert 'pip install -e "$ACTION_PATH"' not in action_text
    assert '[ -n "$INPUT_OUTPUT_REPORT" ] && [ -f "$INPUT_OUTPUT_REPORT" ]' in action_text
    assert '[ -n "$INPUT_OUTPUT_MARKDOWN" ] && [ -f "$INPUT_OUTPUT_MARKDOWN" ]' in action_text
    assert "!cancelled()" in action_text

    ci_text = (ROOT_DIR / ".github" / "workflows" / "secagent-ci.yml").read_text(encoding="utf-8")
    assert "post_comment: ${{ matrix.python-version == '3.11' }}" in ci_text

    pyproject_text = (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.hatch.build.targets.sdist]" in pyproject_text
