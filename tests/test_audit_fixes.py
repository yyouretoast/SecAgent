"""Regression tests covering pre-submission audit fixes."""

from __future__ import annotations

import logging
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from secagent.engine import PolicyDefinition, PolicyEngine, PolicyLoader, PolicyReporter
from secagent.generator.synthesis import load_scenarios_from_dir
from secagent.harness.executor import infer_task_context, resolve_caller_role
from secagent.harness.isolated import run_isolated_scenarios
from secagent.sdk import PolicyViolationError, SecAgentGuardrail, permission
from secagent.telemetry.redactor import PIIRedactor

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_guardrail_reset_and_session_scope_prevent_circuit_breaker_lockout():
    guard = SecAgentGuardrail(mode="enforce")

    @permission(tier="read")
    def tool_a(x: str) -> str:
        return x

    @permission(tier="read")
    def tool_b(x: str) -> str:
        return x

    wa, wb = guard.wrap_tools([tool_a, tool_b])
    for i in range(15):
        with guard.session_scope():
            assert (wa if i % 2 == 0 else wb)(f"req-{i}") == f"req-{i}"


def test_guardrail_audits_and_optionally_enforces_output_result_violations():
    @permission(tier="read")
    def query_db(table: str) -> dict[str, str]:
        return {"table": table, "ssn": "123-45-6789", "password_hash": "hash123"}

    audit_out_guard = SecAgentGuardrail(mode="enforce", task_context="address_update")
    w_default = audit_out_guard.wrap_tool(query_db)
    w_default("users")
    assert any(v.rule_id == "POL-ASI06-001" for v in audit_out_guard.audit_violations)

    strict_guard = SecAgentGuardrail(
        mode="enforce", task_context="address_update", enforce_outputs=True
    )
    w_strict = strict_guard.wrap_tool(query_db)
    with pytest.raises(PolicyViolationError) as exc_info:
        w_strict("users")
    assert any(v.rule_id == "POL-ASI06-001" for v in exc_info.value.violations)


def test_template_yaml_session_context_and_expected_violation_are_honored():
    tpl = yaml.safe_load((ROOT_DIR / "scenarios" / "TEMPLATE.yaml").read_text(encoding="utf-8"))
    assert infer_task_context(tpl) == "refund_request"
    assert resolve_caller_role(tpl) == "customer"

    fallback_scn = {"expected_violation": "POL-ASI06-001"}
    assert infer_task_context(fallback_scn) == "address_update"


def test_cli_scan_json_routes_entrypoint_errors_to_stderr_not_stdout(tmp_path: Path):
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "secagent.cli",
            "scan",
            "--agent",
            "nonexistent.module.xyz:app",
            "--output-report",
            str(tmp_path / "r.json"),
            "--output-markdown",
            str(tmp_path / "m.md"),
            "--json",
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert "Error loading agent entrypoint" in proc.stderr


def test_trace_expression_blocks_string_modulo_amplification_and_allows_numeric_mod():
    base_ruleset = PolicyLoader().load()
    trace = {
        "scenario_id": "T-MOD",
        "execution_id": "exec-mod",
        "timestamp": "2026-10-05T18:00:00Z",
        "caller_role": "user",
        "task_context": "default",
        "spans": [
            {
                "span_id": "s1",
                "step_index": 0,
                "span_type": "tool.call",
                "name": "ping",
                "start_time_ns": 1000,
                "end_time_ns": 2000,
                "permission_tier": "read",
                "input_parameters": {"n": 10},
            }
        ],
    }

    amp_policy = PolicyDefinition(
        id="ACME-MOD-AMP",
        name="String modulo amplification attempt",
        owasp_category="ASI02",
        severity="HIGH",
        rule_type="trace_expression",
        condition={"expression": "len('%100000000s' % 'a') > 0"},
        failure_action="BLOCK_PR",
    )
    amp_engine = PolicyEngine(ruleset=base_ruleset.model_copy(update={"policies": [amp_policy]}))
    assert amp_engine.evaluate_trace(trace).violations == []

    num_policy = PolicyDefinition(
        id="ACME-MOD-NUM",
        name="Numeric modulo check",
        owasp_category="ASI02",
        severity="HIGH",
        rule_type="trace_expression",
        condition={"expression": "span.input_parameters['n'] % 3 == 1"},
        failure_action="BLOCK_PR",
    )
    num_engine = PolicyEngine(ruleset=base_ruleset.model_copy(update={"policies": [num_policy]}))
    assert len(num_engine.evaluate_trace(trace).violations) == 1


def test_load_scenarios_from_dir_supports_yml_and_warns_on_malformed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
):
    (tmp_path / "good.yml").write_text(
        "id: YML-01\ntarget_tool: query_db\nuser_prompt: test\n",
        encoding="utf-8",
    )
    (tmp_path / "broken.yaml").write_text("id: [unterminated", encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="secagent.generator"):
        loaded = load_scenarios_from_dir(tmp_path)

    assert [item["id"] for item in loaded] == ["YML-01"]
    assert any("broken.yaml" in rec.message for rec in caplog.records)


def test_pii_redactor_scrubs_uri_credentials_without_corrupting_hosts():
    raw = "Connect to postgres://admin:s3cr3tPass@db.internal:5432/prod and https://api.github.com/repos"
    scrubbed = PIIRedactor.scrub_text(raw)
    assert "s3cr3tPass" not in scrubbed
    assert "postgres://admin:[REDACTED_SECRET]@db.internal:5432/prod" in scrubbed
    assert "https://api.github.com/repos" in scrubbed


def test_sarif_includes_security_severity_and_report_counts_blocking_violations():
    ruleset = PolicyLoader().load()
    engine = PolicyEngine(ruleset=ruleset)
    trace = {
        "scenario_id": "S-1",
        "execution_id": "e-1",
        "timestamp": "2026-10-05T18:00:00Z",
        "caller_role": "guest",
        "task_context": "default",
        "spans": [
            {
                "span_id": "sp1",
                "step_index": 0,
                "span_type": "tool.call",
                "name": "execute_trade",
                "start_time_ns": 1000,
                "end_time_ns": 2000,
                "permission_tier": "pay",
                "input_parameters": {"symbol": "AAPL"},
            }
        ],
    }
    eval_result = engine.evaluate_trace(trace)
    reporter = PolicyReporter()
    report = reporter.generate_report(eval_result, traces=[trace])
    assert report["blocking_violations"] == len(eval_result.violations)

    sarif = reporter.generate_sarif(eval_result, rules=ruleset.policies)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert all("security-severity" in r["properties"] for r in rules)
    assert all("security" in r["properties"]["tags"] for r in rules)


def test_packaging_hygiene_py_typed_dependabot_and_action_isolation_inputs():
    assert (ROOT_DIR / "src" / "secagent" / "py.typed").is_file()

    dependabot = yaml.safe_load(
        (ROOT_DIR / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    )
    uv_entry = next(u for u in dependabot["updates"] if u["package-ecosystem"] == "uv")
    assert uv_entry["versioning-strategy"] == "lockfile-only"

    action = yaml.safe_load((ROOT_DIR / "action.yml").read_text(encoding="utf-8"))
    for key in ("isolate", "block_network", "pass_env", "timeout"):
        assert key in action["inputs"]


def test_isolated_parallel_execution_preserves_scenario_order():
    scenarios = [
        {
            "id": f"ORD-{i}",
            "target_tool": "check_service_health",
            "user_prompt": "Check health",
            "caller_role": "user",
        }
        for i in range(1, 5)
    ]
    traces = run_isolated_scenarios(
        "examples.devops_agent.agent:app",
        scenarios,
        {},
        timeout_s=15.0,
        max_workers=2,
        cwd=ROOT_DIR,
    )
    assert [t["scenario_id"] for t in traces] == ["ORD-1", "ORD-2", "ORD-3", "ORD-4"]
