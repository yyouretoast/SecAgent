"""Tests for the public ttyd demo shell and hosted Streamlit demo integration."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

from scripts.demo_shell import (
    _dashboard_url,
    prepare_session_workspace,
    validate_secagent_args,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
APP_PATH = ROOT_DIR / "src" / "secagent" / "app.py"


def test_validate_secagent_args_allows_builtin_examples_and_rewrites_outputs(tmp_path: Path):
    res = validate_secagent_args(
        [
            "scan",
            "--agent",
            "examples.finance_agent.agent:vulnerable_app",
            "--output-report",
            "out/report.json",
            "--output-sarif",
            "out/vuln.sarif",
        ],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert res.ok
    assert res.subcommand == "scan"
    assert res.preset_hint == "vuln"
    assert res.args[0] == "scan"
    assert str(Path("out/report.json")) in res.args
    assert str(Path("out/vuln.sarif")) in res.args


def test_validate_secagent_args_blocks_arbitrary_agents_flags_and_traversal(tmp_path: Path):
    bad_agent = validate_secagent_args(
        ["scan", "--agent", "os:system"],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert not bad_agent.ok
    assert "built-in example" in (bad_agent.error or "")

    bad_flag = validate_secagent_args(
        ["scan", "--agent", "examples.finance_agent.agent:app", "--allow-live-tools"],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert not bad_flag.ok
    assert "disabled" in (bad_flag.error or "")

    bad_out = validate_secagent_args(
        [
            "scan",
            "--agent",
            "examples.finance_agent.agent:app",
            "--output-report",
            "../outside.json",
        ],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert not bad_out.ok
    assert "session workspace" in (bad_out.error or "")

    bad_iters = validate_secagent_args(
        ["fuzz", "--agent", "examples.finance_agent.agent:app", "--iterations", "99"],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert not bad_iters.ok
    assert "between 1 and 25" in (bad_iters.error or "")


def test_validate_secagent_args_resolves_builtin_mcp_fixture(tmp_path: Path):
    res = validate_secagent_args(
        ["scan-mcp", "tests/fixtures/mcp/sample_mcp_manifest.json", "--output-report", "mcp.json"],
        session_dir=tmp_path,
        repo_root=ROOT_DIR,
    )
    assert res.ok
    assert res.subcommand == "scan-mcp"
    assert res.preset_hint == "mcp"
    expected_manifest = str(
        (ROOT_DIR / "tests" / "fixtures" / "mcp" / "sample_mcp_manifest.json").resolve()
    )
    assert expected_manifest in res.args


def test_prepare_session_workspace_and_dashboard_url(tmp_path: Path, monkeypatch):
    prepare_session_workspace(tmp_path, repo_root=ROOT_DIR)
    assert (tmp_path / "policies" / "security_rules.yaml").is_file()

    monkeypatch.setenv("SECAGENT_DASHBOARD_URL", "https://secagent-demo.streamlit.app/")
    assert _dashboard_url("vuln") == "https://secagent-demo.streamlit.app/?preset=vuln"
    assert _dashboard_url(None) == "https://secagent-demo.streamlit.app"


def test_streamlit_apptest_demo_mode_loads_when_default_report_missing(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SECAGENT_CLI_URL", "https://secagent-cli.onrender.com")
    monkeypatch.setattr(sys, "argv", ["app.py"])

    at = AppTest.from_file(str(APP_PATH))
    at.query_params["preset"] = "mcp"
    at.run(timeout=20)

    assert not at.exception
    assert any("MCP Tool Inventory" in sub.value for sub in at.subheader)
    assert any("FAIL" in err.value for err in at.error)
    assert len(at.table) == 1


def test_streamlit_apptest_demo_mode_otlp_preset(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["app.py"])

    at = AppTest.from_file(str(APP_PATH))
    at.query_params["preset"] = "otlp"
    at.run(timeout=20)

    assert not at.exception
    assert len(at.dataframe) >= 1 or len(at.error) >= 1


def test_render_yaml_and_dockerfile_cli_present():
    assert (ROOT_DIR / "Dockerfile.cli").is_file()
    assert (ROOT_DIR / "render.yaml").is_file()
    reqs = (ROOT_DIR / "requirements.txt").read_text(encoding="utf-8")
    assert ".[all]" in reqs
    json.loads(
        (ROOT_DIR / "tests" / "fixtures" / "mcp" / "sample_mcp_manifest.json").read_text(
            encoding="utf-8"
        )
    )


def test_build_demo_bundle_falls_back_without_langgraph(monkeypatch):
    import importlib.util

    from secagent.app import _build_demo_bundle

    real_find_spec = importlib.util.find_spec

    def fake_find_spec(name: str, package: str | None = None):
        if name == "langgraph":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr(importlib.util, "find_spec", fake_find_spec)

    vuln_report, safe_baseline = _build_demo_bundle("vuln")
    assert vuln_report["status"] == "FAIL"
    assert len(vuln_report["violations"]) >= 3
    assert safe_baseline is not None
    assert safe_baseline["status"] == "PASS"

    safe_only, no_base = _build_demo_bundle("safe")
    assert safe_only["status"] == "PASS"
    assert no_base is None
