"""Contract and integration tests for US-5.2 GitHub Action composite runner."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_action_yml_contract_and_injection_safety():
    """Verify action.yml defines required inputs, outputs, and avoids raw template interpolation in scripts."""
    action_path = ROOT_DIR / "action.yml"
    assert action_path.exists()

    action = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"

    expected_inputs = {
        "agent_entrypoint",
        "policies",
        "scenarios",
        "trace",
        "output_report",
        "output_markdown",
        "output_sarif",
        "post_comment",
    }
    assert expected_inputs.issubset(set(action.get("inputs", {}).keys()))

    expected_outputs = {"status", "report_path", "markdown_path", "sarif_path"}
    assert expected_outputs.issubset(set(action.get("outputs", {}).keys()))

    for step in action["runs"]["steps"]:
        run_script = step.get("run", "")
        js_script = step.get("with", {}).get("script", "")
        assert "${{" not in run_script, (
            f"Raw template expression in bash run step: {step.get('name')}"
        )
        assert "${{" not in js_script, (
            f"Raw template expression in JS script step: {step.get('name')}"
        )

    step_names = [s.get("name") for s in action["runs"]["steps"]]
    scan_idx = step_names.index("Execute SecAgent Security Scan")
    comment_idx = step_names.index("Post PR Security Triage Comment")
    gate_idx = step_names.index("Enforce Security Gate Verdict")
    assert scan_idx < comment_idx < gate_idx, (
        "Action must execute scan, then post PR comment, then enforce exit code 1"
    )
    gate_step = action["runs"]["steps"][gate_idx]
    assert "exit 1" in gate_step["run"]
    assert (
        gate_step.get("env", {}).get("SCAN_STATUS") == "${{ steps.secagent_scan.outputs.status }}"
    )
    scan_step = action["runs"]["steps"][scan_idx]
    assert "INPUT_OUTPUT_REPORT" in scan_step["run"]
    assert "INPUT_OUTPUT_SARIF" in scan_step["run"]
    assert "GITHUB_STEP_SUMMARY" in scan_step["run"]
    assert "status=$REPORT_STATUS" in scan_step["run"]
    assert 'REPORT_STATUS="WARN"' in scan_step["run"]
    assert '"$SCAN_STATUS" = "WARN"' in gate_step["run"]
    comment_step = action["runs"]["steps"][comment_idx]
    assert "updateComment" in comment_step["with"]["script"]
    assert "<!-- secagent-security-gate -->" in comment_step["with"]["script"]
    assert "try {" in comment_step["with"]["script"]
    assert "status === 403" in comment_step["with"]["script"]
    assert "core.setFailed" in comment_step["with"]["script"]
    assert "MAX_COMMENT_LENGTH = 65536" in comment_step["with"]["script"]
    assert "core.warning" in comment_step["with"]["script"]
    assert 'if [ -n "$INPUT_AGENT_ENTRYPOINT" ]' in scan_step["run"]
    assert 'if [ -n "$INPUT_OUTPUT_SARIF" ] && [ -f "$INPUT_OUTPUT_SARIF" ]' in scan_step["run"]
    assert "PP_SEP=" in scan_step["run"]
    assert "ERROR" in action["outputs"]["status"]["description"]
    assert "cannot be combined" in scan_step["run"]


def test_ci_workflow_uses_composite_action():
    """Verify .github/workflows/secagent-ci.yml invokes ./ composite action with write permissions."""
    wf_path = ROOT_DIR / ".github" / "workflows" / "secagent-ci.yml"
    assert wf_path.exists()

    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    job = wf["jobs"]["security-and-contract-tests"]
    assert job.get("permissions", {}).get("pull-requests") == "write"

    uses_steps = [s for s in job["steps"] if s.get("uses") == "./"]
    assert len(uses_steps) == 1
    assert ":" in uses_steps[0]["with"]["agent_entrypoint"]


def test_cli_subprocess_discovers_workspace_agent(tmp_path: Path):
    """Verify secagent scan resolves workspace modules without PYTHONPATH fallback warnings."""
    report_path = tmp_path / "report.json"
    comment_path = tmp_path / "comment.md"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "secagent.cli",
            "scan",
            "--agent",
            "examples.devops_agent.agent",
            "--output-report",
            str(report_path),
            "--output-markdown",
            str(comment_path),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "No module named 'examples'" not in proc.stdout
    assert "Notice: Introspection fell back" not in proc.stdout

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "NOT_EVALUATED"
    assert report["agent"] == "examples.devops_agent.agent"
    # examples.devops_agent.agent (2 tools) synthesizes ASI01/02/03/05/06/08 + ToxicFlow + utility baseline
    assert report["scenarios_evaluated"] == 12


def _find_bash() -> str:
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
    found = shutil.which("bash")
    if found:
        return found
    pytest.skip("bash is not available")


def _to_bash_path(path: Path) -> str:
    if sys.platform == "win32":
        posix = path.resolve().as_posix()
        if len(posix) >= 2 and posix[1] == ":":
            return f"/{posix[0].lower()}{posix[2:]}"
        return posix
    return str(path.resolve())


def _run_action_scan_and_gate(
    tmp_path: Path,
    *,
    exit_code: int,
    report_payload: dict | str | None,
    report_filename: str = "report.json",
    markdown_filename: str = "comment.md",
) -> tuple[dict[str, str], int, str]:
    bash = _find_bash()
    action = yaml.safe_load((ROOT_DIR / "action.yml").read_text(encoding="utf-8"))
    steps_by_name = {s["name"]: s for s in action["runs"]["steps"]}
    scan_script = steps_by_name["Execute SecAgent Security Scan"]["run"]
    gate_script = steps_by_name["Enforce Security Gate Verdict"]["run"]

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    report_path = tmp_path / report_filename
    markdown_path = tmp_path / markdown_filename
    github_output = tmp_path / "github_output.txt"
    github_summary = tmp_path / "github_summary.md"
    github_output.write_text("", encoding="utf-8")
    github_summary.write_text("", encoding="utf-8")

    # Provide a fake secagent CLI returning the requested exit code.
    fake_secagent = bin_dir / "secagent"
    fake_secagent.write_text(
        f"#!/usr/bin/env bash\nexit {exit_code}\n",
        encoding="utf-8",
    )
    fake_secagent.chmod(0o755)

    # Provide a python wrapper using the current interpreter so Windows/Git Bash always finds 3.11+.
    fake_python = bin_dir / "python"
    py_exe = _to_bash_path(Path(sys.executable))
    fake_python.write_text(
        f'#!/usr/bin/env bash\nexec "{py_exe}" "$@"\n',
        encoding="utf-8",
    )
    fake_python.chmod(0o755)

    if report_payload is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        raw_report = (
            report_payload if isinstance(report_payload, str) else json.dumps(report_payload)
        )
        # Re-create report via fake secagent because action.yml deletes pre-existing outputs first.
        report_src = tmp_path / "seed_report.json"
        report_src.write_text(raw_report, encoding="utf-8")
        fake_secagent.write_text(
            f'#!/usr/bin/env bash\ncp "{_to_bash_path(report_src)}" "{_to_bash_path(report_path)}"\nexit {exit_code}\n',
            encoding="utf-8",
        )

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{_to_bash_path(bin_dir)}:{env.get('PATH', '')}",
            "INPUT_AGENT_ENTRYPOINT": "",
            "INPUT_POLICIES": "policies/security_rules.yaml",
            "INPUT_SCENARIOS": "",
            "INPUT_TRACE": "trace.json",
            "INPUT_MCP_MANIFEST": "",
            "INPUT_MCP_PIN_FILE": "",
            "INPUT_OUTPUT_REPORT": _to_bash_path(report_path),
            "INPUT_OUTPUT_MARKDOWN": _to_bash_path(markdown_path),
            "INPUT_OUTPUT_SARIF": "",
            "INPUT_ISOLATE": "false",
            "INPUT_BLOCK_NETWORK": "false",
            "INPUT_ALLOW_HOSTS": "",
            "INPUT_PASS_ENV": "",
            "INPUT_TIMEOUT": "30",
            "WORK_DIR": _to_bash_path(tmp_path),
            "GITHUB_OUTPUT": _to_bash_path(github_output),
            "GITHUB_STEP_SUMMARY": _to_bash_path(github_summary),
        }
    )

    scan_proc = subprocess.run(
        [bash, "-euo", "pipefail", "-c", scan_script],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert scan_proc.returncode == 0, f"stdout={scan_proc.stdout}\nstderr={scan_proc.stderr}"

    outputs: dict[str, str] = {}
    lines = github_output.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            buf: list[str] = []
            i += 1
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            outputs[key] = "\n".join(buf)
        elif "=" in line:
            key, val = line.split("=", 1)
            outputs[key] = val
        i += 1

    gate_env = {**env, "SCAN_STATUS": outputs.get("status", "")}
    gate_proc = subprocess.run(
        [bash, "-euo", "pipefail", "-c", gate_script],
        env=gate_env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return outputs, gate_proc.returncode, gate_proc.stdout + gate_proc.stderr


def test_action_fail_to_warn_downgrade_requires_zero_blocking_violations(tmp_path: Path):
    # exit 0 + status=FAIL + blocking_violations=1 must NOT downgrade to WARN.
    out_block, gate_rc_block, _ = _run_action_scan_and_gate(
        tmp_path / "case_block",
        exit_code=0,
        report_payload={"status": "FAIL", "blocking_violations": 1},
    )
    assert out_block["status"] == "FAIL"
    assert gate_rc_block == 1

    # exit 0 + status=FAIL + missing blocking_violations must fail closed.
    out_missing, gate_rc_missing, _ = _run_action_scan_and_gate(
        tmp_path / "case_missing",
        exit_code=0,
        report_payload={"status": "FAIL"},
    )
    assert out_missing["status"] == "FAIL"
    assert gate_rc_missing == 1

    # exit 0 + status=FAIL + blocking_violations=0 downgrades to WARN.
    out_warn, gate_rc_warn, _ = _run_action_scan_and_gate(
        tmp_path / "case_warn",
        exit_code=0,
        report_payload={"status": "FAIL", "blocking_violations": 0},
    )
    assert out_warn["status"] == "WARN"
    assert gate_rc_warn == 0

    # Malicious / unknown status must be rejected by allowlist -> FAIL.
    out_bad, gate_rc_bad, _ = _run_action_scan_and_gate(
        tmp_path / "case_bad_status",
        exit_code=0,
        report_payload={"status": "PASS\nstatus=PASS", "blocking_violations": 0},
    )
    assert out_bad["status"] == "FAIL"
    assert gate_rc_bad == 1

    # Native WARN with blocking_violations=0 passes gate; WARN with blocking=1 or exit=1 fails closed.
    out_native_warn, gate_rc_native_warn, _ = _run_action_scan_and_gate(
        tmp_path / "case_native_warn",
        exit_code=0,
        report_payload={"status": "WARN", "blocking_violations": 0},
    )
    assert out_native_warn["status"] == "WARN"
    assert gate_rc_native_warn == 0

    out_warn_blocked, gate_rc_warn_blocked, _ = _run_action_scan_and_gate(
        tmp_path / "case_warn_blocked",
        exit_code=0,
        report_payload={"status": "WARN", "blocking_violations": 1},
    )
    assert out_warn_blocked["status"] == "FAIL"
    assert gate_rc_warn_blocked == 1

    out_warn_exit1, gate_rc_warn_exit1, _ = _run_action_scan_and_gate(
        tmp_path / "case_warn_exit1",
        exit_code=1,
        report_payload={"status": "WARN", "blocking_violations": 0},
    )
    assert out_warn_exit1["status"] == "FAIL"
    assert gate_rc_warn_exit1 == 1


def test_action_uses_randomized_heredoc_and_hardened_venv_install():
    action = yaml.safe_load((ROOT_DIR / "action.yml").read_text(encoding="utf-8"))
    steps_by_name = {s["name"]: s for s in action["runs"]["steps"]}
    install_run = steps_by_name["Install SecAgent"]["run"]
    scan_run = steps_by_name["Execute SecAgent Security Scan"]["run"]

    assert "SECAGENT_EOF\n" not in scan_run
    assert "secrets.token_hex" in scan_run
    assert "--upgrade pip" not in install_run
    assert ".lock" in install_run
    assert "VENV_KEY" in install_run
