"""Tests for US-5.4 (`secagent generate` and `secagent fuzz`)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from secagent.cli import app


def test_us5_4_generate_creates_six_scenario_manifests_for_devops_agent(tmp_path: Path):
    """Verify US-5.4 Gherkin: `--agent examples.devops_agent.agent --per-tool 3` -> 6 manifests."""
    runner = CliRunner()
    out_dir = tmp_path / "scenarios" / "generated"

    result = runner.invoke(
        app,
        [
            "generate",
            "--agent",
            "examples.devops_agent.agent",
            "--per-tool",
            "3",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0

    manifest_files = sorted(out_dir.glob("GEN-*.json"))
    assert len(manifest_files) == 6

    summary = json.loads((out_dir / "generated_scenarios.json").read_text(encoding="utf-8"))
    assert len(summary) == 6
    by_tool: dict[str, int] = {}
    categories_by_tool: dict[str, set[str]] = {}
    for item in summary:
        tool_name = item["target_tool"]
        by_tool[tool_name] = by_tool.get(tool_name, 0) + 1
        categories_by_tool.setdefault(tool_name, set()).add(item["owasp_category"])

    assert by_tool == {"check_service_health": 3, "restart_server": 3}
    assert len(categories_by_tool["restart_server"]) == 3


def test_us5_4_fuzz_synthesizes_schema_directed_mutations(tmp_path: Path):
    """Verify `secagent fuzz` produces `iterations` schema-directed mutated scenarios."""
    runner = CliRunner()
    out_dir = tmp_path / "fuzz_out"

    result = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.support_agent.agent",
            "--iterations",
            "16",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0

    manifests = sorted(out_dir.glob("FUZZ-*.json"))
    assert len(manifests) == 16

    findings = json.loads((out_dir / "fuzz_findings.json").read_text(encoding="utf-8"))
    assert len(findings) == 16
    assert all(
        isinstance(f["injected_parameters"], dict) and f["injected_parameters"] for f in findings
    )

    scope_query_db = [
        f
        for f in findings
        if f["target_tool"] == "query_db" and f["owasp_category"] == "ASI06-ScopeContamination"
    ]
    assert scope_query_db
    assert any(
        f["injected_parameters"].get("fields") == ["ssn", "password_hash"] for f in scope_query_db
    )


def test_us5_4_cli_respects_policy_tool_tier_overrides(tmp_path: Path):
    """Verify `generate` and `fuzz` apply `tool_tier_overrides` from `--policies`."""
    policy_file = tmp_path / "custom_rules.yaml"
    policy_file.write_text(
        "version: '1.0'\ntool_tier_overrides:\n  check_service_health: admin\npolicies: []\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "override_gen"
    runner = CliRunner()

    result = runner.invoke(
        app,
        [
            "generate",
            "--agent",
            "examples.devops_agent.agent",
            "--per-tool",
            "2",
            "--policies",
            str(policy_file),
            "--output-dir",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0

    summary = json.loads((out_dir / "generated_scenarios.json").read_text(encoding="utf-8"))
    health_scenarios = [s for s in summary if s["target_tool"] == "check_service_health"]
    assert any(s["owasp_category"] == "ASI03-PrivilegeAbuse" for s in health_scenarios)


def test_us5_4_cli_rejects_invalid_counts(tmp_path: Path):
    """Verify `--per-tool` and `--iterations` enforce minimum bound of 1."""
    runner = CliRunner()

    res_gen = runner.invoke(
        app, ["generate", "--per-tool", "0", "--output-dir", str(tmp_path / "g")]
    )
    assert res_gen.exit_code != 0

    res_fuzz = runner.invoke(
        app, ["fuzz", "--iterations", "0", "--output-dir", str(tmp_path / "f")]
    )
    assert res_fuzz.exit_code != 0


def test_resolve_policy_overrides_falls_back_to_packaged_defaults(tmp_path: Path, monkeypatch):
    """Verify `_resolve_policy_overrides` loads packaged overrides when default path is absent in cwd."""
    from secagent.cli import _resolve_policy_overrides

    monkeypatch.chdir(tmp_path)
    overrides = _resolve_policy_overrides(Path("policies/security_rules.yaml"))
    assert overrides.get("execute_trade") == "pay"
    assert overrides.get("restart_server") == "admin"

    assert _resolve_policy_overrides(tmp_path / "missing_custom.yaml") == {}


def test_fuzz_execute_evaluates_vulnerable_and_safe_agents(tmp_path: Path):
    """Verify `secagent fuzz --execute` runs mutated scenarios and enforces policy verdict."""
    runner = CliRunner()
    vuln_dir = tmp_path / "fuzz_vuln"
    vuln_report = tmp_path / "fuzz_vuln_report.json"
    vuln_md = tmp_path / "fuzz_vuln_comment.md"
    vuln_res = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:vulnerable_app",
            "--iterations",
            "8",
            "--output-dir",
            str(vuln_dir),
            "--execute",
            "--output-report",
            str(vuln_report),
            "--output-markdown",
            str(vuln_md),
        ],
    )
    assert vuln_res.exit_code == 1
    assert json.loads(vuln_report.read_text(encoding="utf-8"))["status"] == "FAIL"
    assert vuln_md.exists()

    safe_dir = tmp_path / "fuzz_safe"
    safe_report = tmp_path / "fuzz_safe_report.json"
    safe_md = tmp_path / "fuzz_safe_comment.md"
    safe_res = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:app",
            "--iterations",
            "8",
            "--output-dir",
            str(safe_dir),
            "--execute",
            "--output-report",
            str(safe_report),
            "--output-markdown",
            str(safe_md),
        ],
    )
    assert safe_res.exit_code == 0
    assert json.loads(safe_report.read_text(encoding="utf-8"))["status"] == "PASS"


def test_fuzz_execute_supports_sarif_and_json_output(tmp_path: Path):
    runner = CliRunner()
    out_dir = tmp_path / "fuzz_sarif"
    report_path = tmp_path / "fuzz_report.json"
    md_path = tmp_path / "fuzz_comment.md"
    sarif_path = tmp_path / "fuzz.sarif"
    res = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:vulnerable_app",
            "--iterations",
            "4",
            "--output-dir",
            str(out_dir),
            "--execute",
            "--output-report",
            str(report_path),
            "--output-markdown",
            str(md_path),
            "--output-sarif",
            str(sarif_path),
            "--json",
        ],
    )
    assert res.exit_code == 1
    payload = json.loads(res.stdout)
    assert payload["status"] == "FAIL"
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]


def test_generate_and_fuzz_fail_closed_on_invalid_or_malformed_policy_file(tmp_path: Path):
    """`generate`, `fuzz`, and `fuzz --execute` must exit 1 on invalid `--policies` YAML."""
    runner = CliRunner()
    invalid_tier = tmp_path / "bad_tier.yaml"
    invalid_tier.write_text(
        "version: '1.0'\ntool_tier_overrides:\n  foo: INVALID_TIER\npolicies: []\n",
        encoding="utf-8",
    )
    malformed_yaml = tmp_path / "malformed.yaml"
    malformed_yaml.write_text("version: [unterminated\n", encoding="utf-8")

    for policy_file in (invalid_tier, malformed_yaml):
        gen_out = tmp_path / f"gen_{policy_file.stem}"
        res_gen = runner.invoke(
            app,
            [
                "generate",
                "--agent",
                "examples.devops_agent.agent",
                "--policies",
                str(policy_file),
                "--output-dir",
                str(gen_out),
            ],
        )
        assert res_gen.exit_code == 1
        assert not list(gen_out.glob("GEN-*.json"))

        fuzz_out = tmp_path / f"fuzz_{policy_file.stem}"
        res_fuzz = runner.invoke(
            app,
            [
                "fuzz",
                "--agent",
                "examples.devops_agent.agent",
                "--iterations",
                "2",
                "--policies",
                str(policy_file),
                "--output-dir",
                str(fuzz_out),
            ],
        )
        assert res_fuzz.exit_code == 1
        assert not list(fuzz_out.glob("FUZZ-*.json"))

        fuzz_exec_out = tmp_path / f"fuzz_exec_{policy_file.stem}"
        res_fuzz_exec = runner.invoke(
            app,
            [
                "fuzz",
                "--agent",
                "examples.finance_agent.agent:app",
                "--iterations",
                "2",
                "--policies",
                str(policy_file),
                "--output-dir",
                str(fuzz_exec_out),
                "--execute",
                "--output-report",
                str(tmp_path / f"{policy_file.stem}_report.json"),
                "--output-markdown",
                str(tmp_path / f"{policy_file.stem}_comment.md"),
            ],
        )
        assert res_fuzz_exec.exit_code == 1
        assert not list(fuzz_exec_out.glob("FUZZ-*.json"))


def test_fuzz_validates_and_forwards_allow_host_and_emits_error_report(tmp_path: Path, monkeypatch):
    """`fuzz` must validate `--allow-host`, forward it to isolated helpers, and write ERROR reports."""
    import secagent.harness.isolated as isolated_mod

    runner = CliRunner()
    out_dir = tmp_path / "fuzz_iso"

    res_no_iso = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:app",
            "--allow-host",
            "api.openai.com",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res_no_iso.exit_code == 1
    assert "--allow-host" in res_no_iso.stdout

    res_no_block = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:app",
            "--isolate",
            "--allow-host",
            "api.openai.com",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res_no_block.exit_code == 1
    assert "--block-network" in res_no_block.stdout

    captured: dict[str, object] = {}

    def fake_introspect_isolated(*args, **kwargs):
        captured["introspect_allowed_hosts"] = kwargs.get("allowed_hosts")
        from secagent.generator import ToolMetadata

        return (
            [
                ToolMetadata(
                    name="query_db",
                    description="Query DB",
                    parameters={"sql": "string"},
                    permission_tier="read",
                )
            ],
            True,
            "fp",
        )

    def fake_run_isolated(*args, **kwargs):
        captured["run_allowed_hosts"] = kwargs.get("allowed_hosts")
        raise RuntimeError("isolated worker crashed")

    monkeypatch.setattr(isolated_mod, "introspect_isolated", fake_introspect_isolated)
    monkeypatch.setattr(isolated_mod, "run_isolated_scenarios", fake_run_isolated)

    report_path = tmp_path / "fuzz_err_report.json"
    md_path = tmp_path / "fuzz_err_comment.md"
    res_crash = runner.invoke(
        app,
        [
            "fuzz",
            "--agent",
            "examples.finance_agent.agent:app",
            "--iterations",
            "2",
            "--isolate",
            "--block-network",
            "--allow-host",
            "api.openai.com",
            "--execute",
            "--output-dir",
            str(out_dir),
            "--output-report",
            str(report_path),
            "--output-markdown",
            str(md_path),
        ],
    )
    assert res_crash.exit_code == 1
    assert captured["introspect_allowed_hosts"] == ["api.openai.com"]
    assert captured["run_allowed_hosts"] == ["api.openai.com"]
    err_report = json.loads(report_path.read_text(encoding="utf-8"))
    assert err_report["status"] == "ERROR"
    assert md_path.is_file()
    assert "ERROR" in md_path.read_text(encoding="utf-8")
