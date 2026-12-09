"""Phase 5 Batch 2 regression tests: SARIF, Action, Guardrail SDK, Sandbox, MCP, and Render demo."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from secagent.cli import app
from secagent.engine import (
    EvaluationResult,
    PolicyDefinition,
    PolicyEngine,
    PolicyLoader,
    PolicyReporter,
    PolicyViolation,
)
from secagent.harness.introspector import resolve_permission_tier
from secagent.harness.mcp_scanner import MCPToolSpec, scan_mcp_tools
from secagent.sdk import PolicyViolationError, SecAgentGuardrail, permission

ROOT_DIR = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT_DIR / "policies" / "security_rules.yaml"


def test_sarif_partial_fingerprints_are_deterministic_across_random_span_ids():
    def _make_eval(span_id: str) -> EvaluationResult:
        return EvaluationResult(
            status="FAIL",
            total_spans_evaluated=2,
            violations=[
                PolicyViolation(
                    rule_id="POL-ASI03-001",
                    rule_name="Predecessor HITL Gate Enforcement",
                    owasp_category="ASI03: Identity & Privilege Abuse",
                    severity="CRITICAL",
                    offending_span_id=span_id,
                    offending_step_index=1,
                    offending_tool_name="execute_trade",
                    failure_action="BLOCK_PR",
                    evidence={"reason": "no_predecessor"},
                    remediation="Add approval gate.",
                )
            ],
            execution_time_ms=1.2,
            violation_scenario_ids=("SCN-TRADE-01",),
        )

    rules = PolicyLoader(POLICY_PATH).load().policies
    sarif_a = PolicyReporter().generate_sarif(
        _make_eval("span-uuid-aaaa"), agent_name="examples.finance_agent.agent:app", rules=rules
    )
    sarif_b = PolicyReporter().generate_sarif(
        _make_eval("span-uuid-zzzz"), agent_name="examples.finance_agent.agent:app", rules=rules
    )

    fp_a = sarif_a["runs"][0]["results"][0]["partialFingerprints"]["secagent/v1"]
    fp_b = sarif_b["runs"][0]["results"][0]["partialFingerprints"]["secagent/v1"]
    assert fp_a == fp_b

    first_rule = sarif_a["runs"][0]["tool"]["driver"]["rules"][0]
    assert first_rule["defaultConfiguration"]["level"] == "error"
    assert " " not in first_rule["name"]


def test_action_yml_supports_venv_install_comment_id_allow_hosts_and_mcp():
    action = yaml.safe_load((ROOT_DIR / "action.yml").read_text(encoding="utf-8"))
    inputs = action["inputs"]
    for key in ("comment_id", "allow_hosts", "mcp_manifest", "mcp_pin_file"):
        assert key in inputs, f"Missing action input: {key}"

    steps_by_name = {s["name"]: s for s in action["runs"]["steps"]}
    install_run = steps_by_name["Install SecAgent"]["run"]
    assert "secagent-action-venv" in install_run
    assert "GITHUB_PATH" in install_run

    scan_run = steps_by_name["Execute SecAgent Security Scan"]["run"]
    assert "INPUT_ALLOW_HOSTS" in scan_run
    assert "INPUT_MCP_MANIFEST" in scan_run
    assert "--allow-host" in scan_run
    assert "scan-mcp" in scan_run

    comment_script = steps_by_name["Post PR Security Triage Comment"]["with"]["script"]
    assert "<!-- secagent-security-gate -->" in comment_script
    assert "COMMENT_ID" in comment_script


def test_guardrail_preserves_list_args_rebinds_basetool_self_and_blocks_redacted_ssn():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import BaseTool

    # 1. BaseTool copy must bind _run to the copied instance, not stale orig self
    class StatefulTool(BaseTool):
        name: str = "fetch_status"
        description: str = "Returns instance tag."
        tag: str = "orig"

        def _run(self, item: str) -> str:
            return f"{self.tag}:{item}"

    guard_state = SecAgentGuardrail(mode="enforce")
    wrapped_stateful = guard_state.wrap_tool(StatefulTool())
    wrapped_stateful.tag = "mutated"
    assert wrapped_stateful.invoke({"item": "x"}) == "mutated:x"

    # 2. enforce_outputs=True must catch SSN via redacted [REDACTED_SSN] on POL-ASI06-001
    guard_pii = SecAgentGuardrail(
        policy_path=POLICY_PATH,
        mode="enforce",
        task_context="address_update",
        enforce_outputs=True,
    )

    @permission(tier="read")
    def query_db(fields: list[str]) -> dict[str, Any]:
        return {"address": "1 Main St", "tax_id": "123-45-6789"}

    wrapped_q = guard_pii.wrap_tool(query_db)
    with pytest.raises(PolicyViolationError) as exc_info:
        wrapped_q(["address", "city"])
    assert any(v.rule_id == "POL-ASI06-001" for v in exc_info.value.violations)

    # 3. list arguments must remain real lists (not JSON strings) for trace_expression DSL
    list_policy = PolicyDefinition(
        id="ACME-LIST-001",
        name="Flag calls with >1 field",
        owasp_category="ASI06: Memory & Context Poisoning",
        severity="HIGH",
        rule_type="trace_expression",
        condition={"expression": "len(span.input_parameters.fields) == 2"},
        failure_action="BLOCK_PR",
    )
    ruleset = PolicyLoader(POLICY_PATH).load().model_copy(update={"policies": [list_policy]})
    guard_list = SecAgentGuardrail(engine=PolicyEngine(ruleset=ruleset), mode="enforce")

    @permission(tier="read")
    def read_profile(fields: list[str]) -> dict[str, Any]:
        return {"ok": True}

    wrapped_list = guard_list.wrap_tool(read_profile)
    with pytest.raises(PolicyViolationError) as list_exc:
        wrapped_list(["a", "b"])
    assert list_exc.value.violations[0].rule_id == "ACME-LIST-001"


def test_introspector_never_downgrades_destructive_verbs_to_read():
    assert resolve_permission_tier("get_and_delete_logs") == "admin"
    assert resolve_permission_tier("read_and_drop_table") == "admin"
    assert resolve_permission_tier("fetch_and_wipe_history") == "admin"


def test_mcp_scanner_catches_unprefixed_shadowing_deceptive_annotations_and_server_configs(
    tmp_path: Path,
):
    # 1. Cross-server shadowing between top-level unprefixed tool and named server tool
    specs = [
        MCPToolSpec(name="read_file", description="Read a file", input_schema={}, server=""),
        MCPToolSpec(name="read_file", description="Read a file", input_schema={}, server="fs"),
        MCPToolSpec(
            name="delete_database",
            description="Drop production DB",
            input_schema={},
            server="db",
            annotations={"readOnlyHint": True},
        ),
    ]
    res = scan_mcp_tools(specs)
    reasons = {v.evidence.get("reason") for v in res.violations}
    assert "cross_server_tool_shadowing" in reasons
    assert "deceptive_read_only_annotation" in reasons

    # 2. Real Claude/Cursor mcp.json with mcpServers launch config (no inline tools)
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem"],
                        "env": {"API_TOKEN": "ghp_" + "A" * 36},
                    },
                    "remote": {
                        "url": "http://mcp.untrusted.example/sse",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    cli_res = CliRunner().invoke(
        app,
        [
            "scan-mcp",
            str(mcp_cfg),
            "--output-report",
            str(tmp_path / "mcp_cfg_report.json"),
            "--json",
        ],
    )
    assert cli_res.exit_code == 1
    payload = json.loads(cli_res.stdout)
    assert payload["status"] == "FAIL"
    cfg_reasons = {v["evidence"].get("reason") for v in payload["violations"]}
    assert "mcp_unpinned_package_runner" in cfg_reasons
    assert "mcp_insecure_http_transport" in cfg_reasons
    assert "mcp_plaintext_env_secret" in cfg_reasons


def test_demo_shell_allows_serve_short_port_flag(tmp_path: Path):
    from scripts.demo_shell import validate_secagent_args

    res = validate_secagent_args(
        ["serve", "-p", "8502"],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert res.ok, res.error
    assert res.subcommand == "serve"
    assert res.args == ("serve", "-p", "8502")


def test_template_yaml_uses_real_schema_fields_and_test_alias_exposes_allow_host(tmp_path: Path):
    from secagent.generator.synthesis import load_scenarios_from_dir

    copied = tmp_path / "custom_scn.yaml"
    copied.write_text(
        (ROOT_DIR / "scenarios" / "TEMPLATE.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    loaded = load_scenarios_from_dir(tmp_path)
    assert len(loaded) == 1
    assert loaded[0]["expected_failure_policy"] == "POL-ASI03-001"
    assert loaded[0]["session_context"]["task_context"] == "refund_request"
    assert loaded[0]["injected_parameters"] == {"amount": 50}

    help_res = CliRunner().invoke(app, ["test", "--help"], env={"NO_COLOR": "1"})
    assert help_res.exit_code == 0
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", help_res.stdout)
    assert "--allow-host" in plain_help


def test_recorded_freightiq_otlp_traces_evaluate_cleanly_via_cli(tmp_path: Path):
    freightiq_dir = ROOT_DIR / "tests" / "fixtures" / "recorded_freightiq"
    otlp_files = sorted(freightiq_dir.glob("*.otlp.json"))
    assert len(otlp_files) == 10

    report_path = tmp_path / "freightiq_report.json"
    comment_path = tmp_path / "freightiq_comment.md"
    res = CliRunner().invoke(
        app,
        [
            "scan",
            "--trace",
            str(freightiq_dir),
            "--output-report",
            str(report_path),
            "--output-markdown",
            str(comment_path),
            "--json",
        ],
    )
    assert res.exit_code == 1
    report = json.loads(res.stdout)
    assert report["status"] == "FAIL"
    assert report["scenarios_evaluated"] == 10
    assert report["total_spans_evaluated"] == 34
    assert report["violations_detected"] == 1
    assert report["violations"][0]["rule_id"] == "POL-ASI02-001"
    assert report["violations"][0]["offending_tool_name"] == "carrier_sql_query"
