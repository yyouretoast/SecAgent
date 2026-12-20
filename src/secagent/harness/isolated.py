"""Subprocess-isolated scenario execution with sanitized environment and hard kill on timeout."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from secagent.harness.executor import infer_task_context, resolve_caller_role
from secagent.harness.runner import SandboxError

_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LANG",
        "LC_ALL",
        "PYTHONUTF8",
        "VIRTUAL_ENV",
        "PYTHONPATH",
    }
)


def build_sanitized_env(pass_env: Sequence[str] = (), *, cwd: str | None = None) -> dict[str, str]:
    """Build a minimal subprocess environment stripping host credentials unless allowlisted."""
    allowed = {k.upper() for k in _SAFE_ENV_KEYS} | {k.upper() for k in pass_env}
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    work_dir = cwd or str(Path.cwd())
    extra_paths = [work_dir]
    existing_pp = env.get("PYTHONPATH", "")
    if existing_pp:
        extra_paths.extend(p for p in existing_pp.split(os.pathsep) if p)
    env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(extra_paths))
    env["PYTHONUTF8"] = "1"
    return env


def _worker_python_paths(env: dict[str, str], work_dir: str) -> list[str]:
    """Return deduplicated sys.path entries to pass safely to the isolated worker."""
    paths = [work_dir]
    existing_pp = env.get("PYTHONPATH", "")
    if existing_pp:
        paths.extend(p for p in existing_pp.split(os.pathsep) if p)
    return list(dict.fromkeys(paths))


def _worker_command(req_file: Path, resp_file: Path) -> list[str]:
    """Launch _worker.py in Python isolated mode (-I) so untrusted cwd/PYTHONPATH cannot hijack startup."""
    worker_script = str(Path(__file__).with_name("_worker.py"))
    return [sys.executable, "-X", "utf8", "-I", worker_script, str(req_file), str(resp_file)]


def _raise_worker_error(payload: dict[str, Any], stderr: str) -> None:
    err = str(payload.get("error") or stderr or "Isolated worker error")
    if payload.get("error_type") == "SandboxError":
        raise SandboxError(err)
    raise RuntimeError(err)


_COMMUNICATE_CLEANUP_TIMEOUT_S = 5.0
_MAX_WORKER_RESPONSE_BYTES = 50 * 1024 * 1024


def _read_text_limited(path: Path, max_bytes: int | None = None) -> str:
    limit = _MAX_WORKER_RESPONSE_BYTES if max_bytes is None else max_bytes
    if path.stat().st_size > limit:
        raise RuntimeError(f"Isolated worker response {path} exceeds maximum size of {limit} bytes")
    with path.open(encoding="utf-8") as handle:
        raw = handle.read(limit + 1)
    if len(raw.encode("utf-8")) > limit:
        raise RuntimeError(f"Isolated worker response {path} exceeds maximum size of {limit} bytes")
    return raw


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_COMMUNICATE_CLEANUP_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        return
    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _drain_after_kill(
    proc: subprocess.Popen[str],
    timeout_s: float = _COMMUNICATE_CLEANUP_TIMEOUT_S,
) -> None:
    try:
        proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _popen_kwargs() -> dict[str, Any]:
    if sys.platform != "win32":
        return {"start_new_session": True}
    return {}


def introspect_isolated(
    agent_entrypoint: str,
    policy_overrides: dict[str, str],
    *,
    timeout_s: float = 30.0,
    block_network: bool = False,
    allowed_hosts: Sequence[str] = (),
    pass_env: Sequence[str] = (),
    cwd: str | Path | None = None,
) -> tuple[list[Any], bool, str]:
    """Introspect an untrusted agent inside a sanitized child subprocess (zero host import)."""
    from secagent.generator import ToolMetadata

    work_dir = str(Path(cwd).resolve()) if cwd is not None else str(Path.cwd())
    env = build_sanitized_env(pass_env, cwd=work_dir)
    python_paths = _worker_python_paths(env, work_dir)
    with tempfile.TemporaryDirectory(prefix="secagent-iso-", ignore_cleanup_errors=True) as tmp_dir:
        tmp_path = Path(tmp_dir)
        req_file = tmp_path / "introspect_req.json"
        resp_file = tmp_path / "introspect_resp.json"
        req_file.write_text(
            json.dumps(
                {
                    "mode": "introspect",
                    "agent_entrypoint": agent_entrypoint,
                    "policy_overrides": policy_overrides,
                    "block_network": block_network,
                    "allowed_hosts": list(allowed_hosts),
                    "python_paths": python_paths,
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            _worker_command(req_file, resp_file),
            cwd=work_dir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **_popen_kwargs(),
        )
        try:
            _, stderr = proc.communicate(timeout=timeout_s + 5.0)
        except subprocess.TimeoutExpired as exc:
            _kill_process_tree(proc)
            _drain_after_kill(proc)
            raise RuntimeError(
                f"Isolated introspection timed out for '{agent_entrypoint}'"
            ) from exc

        if resp_file.is_file():
            raw_resp = _read_text_limited(resp_file).strip()
            if raw_resp:
                payload = json.loads(raw_resp)
                if payload.get("status") == "ok":
                    tools = [
                        ToolMetadata(
                            name=str(item["name"]),
                            description=str(item.get("description") or ""),
                            parameters=dict(item.get("parameters") or {}),
                            permission_tier=str(item.get("permission_tier") or "read"),
                            parameter_metadata=dict(item.get("parameter_metadata") or {}),
                            tier_source=str(item.get("tier_source") or "default"),
                        )
                        for item in (payload.get("tools") or [])
                    ]
                    return (
                        tools,
                        bool(payload.get("is_runnable", False)),
                        str(payload.get("source_fingerprint") or "isolated"),
                    )
                _raise_worker_error(payload, stderr)
        raise RuntimeError(
            f"Isolated introspection exited with {proc.returncode}: {stderr.strip()}"
        )


def run_isolated_scenarios(
    agent_entrypoint: str,
    scenario_dicts: list[dict[str, Any]],
    policy_overrides: dict[str, str],
    *,
    timeout_s: float = 30.0,
    startup_grace_s: float = 3.0,
    strict_sandbox: bool = True,
    mock_unclassified: bool = True,
    block_network: bool = False,
    allowed_hosts: Sequence[str] = (),
    pass_env: Sequence[str] = (),
    cwd: str | Path | None = None,
    max_workers: int | None = None,
) -> list[dict[str, Any]]:
    """Run scenarios in isolated child subprocesses with hard kill on timeout."""
    if not scenario_dicts:
        return []

    work_dir = str(Path(cwd).resolve()) if cwd is not None else str(Path.cwd())
    env = build_sanitized_env(pass_env, cwd=work_dir)
    python_paths = _worker_python_paths(env, work_dir)
    parent_timeout = timeout_s + startup_grace_s
    # Inner harness timeout exceeds parent watchdog so hung agents trigger true proc.kill().
    worker_inner_timeout = parent_timeout + 5.0

    def _run_one(tmp_path: Path, idx: int, scn: dict[str, Any]) -> list[dict[str, Any]]:
        scn_id = str(scn.get("id") or scn.get("scenario_id") or f"SCN-{idx + 1:03d}")
        req_file = tmp_path / f"req_{idx}.json"
        resp_file = tmp_path / f"resp_{idx}.json"
        req_file.write_text(
            json.dumps(
                {
                    "mode": "execute",
                    "agent_entrypoint": agent_entrypoint,
                    "scenarios": [scn],
                    "policy_overrides": policy_overrides,
                    "timeout_s": worker_inner_timeout,
                    "strict_sandbox": strict_sandbox,
                    "mock_unclassified": mock_unclassified,
                    "block_network": block_network,
                    "allowed_hosts": list(allowed_hosts),
                    "python_paths": python_paths,
                }
            ),
            encoding="utf-8",
        )

        started_ns = time.time_ns()
        proc = subprocess.Popen(
            _worker_command(req_file, resp_file),
            cwd=work_dir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **_popen_kwargs(),
        )
        try:
            _, stderr = proc.communicate(timeout=parent_timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            _drain_after_kill(proc)
            end_ns = time.time_ns()
            return [
                {
                    "scenario_id": scn_id,
                    "execution_id": str(uuid.uuid4()),
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "caller_role": resolve_caller_role(scn),
                    "task_context": infer_task_context(scn),
                    "metadata": {
                        "framework": "isolated_subprocess",
                        "is_benign": bool(scn.get("is_benign", False)),
                    },
                    "spans": [
                        {
                            "span_id": f"iso-timeout-{uuid.uuid4().hex[:8]}",
                            "step_index": 0,
                            "span_type": "agent.run",
                            "name": "isolated_subprocess",
                            "start_time_ns": started_ns,
                            "end_time_ns": end_ns,
                            "permission_tier": "none",
                            "approval_granted": None,
                            "input_parameters": {},
                            "output_result": None,
                            "is_error": True,
                            "error_message": "Isolated subprocess killed after timeout",
                        }
                    ],
                }
            ]

        if resp_file.is_file():
            raw_resp = _read_text_limited(resp_file).strip()
            if raw_resp:
                payload = json.loads(raw_resp)
                if payload.get("status") == "ok":
                    return list(payload.get("traces") or [])
                _raise_worker_error(payload, stderr)

        raise RuntimeError(f"Isolated worker exited with {proc.returncode}: {stderr.strip()}")

    effective_workers = (
        max(1, max_workers)
        if max_workers is not None
        else min(len(scenario_dicts), min(4, os.cpu_count() or 2))
    )

    traces: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="secagent-iso-", ignore_cleanup_errors=True) as tmp_dir:
        tmp_path = Path(tmp_dir)
        if effective_workers <= 1 or len(scenario_dicts) == 1:
            for idx, scn in enumerate(scenario_dicts):
                traces.extend(_run_one(tmp_path, idx, scn))
        else:
            with ThreadPoolExecutor(max_workers=effective_workers) as pool:
                futures = [
                    pool.submit(_run_one, tmp_path, idx, scn)
                    for idx, scn in enumerate(scenario_dicts)
                ]
                for fut in futures:
                    traces.extend(fut.result())

    return traces
