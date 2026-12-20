"""Batch 2 regression tests: worker sandbox races, process-tree cleanup, rollback, limits, and determinism."""

from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from secagent.engine import PolicyLoader, PolicyLoadError
from secagent.engine.rules.base import iter_string_values
from secagent.engine.rules.trace_expression import TraceExpressionRule, validate_regex_safety
from secagent.harness import isolated
from secagent.harness.executor import load_external_traces
from secagent.harness.introspector import (
    discover_tools,
    graph_tool_dicts,
    load_policy_overrides,
)
from secagent.harness.mcp_scanner import load_mcp_manifest, scan_mcp_server_configs
from secagent.harness.sandbox import VirtualizedToolWrapper
from secagent.telemetry.otlp_adapter import _to_output_value, _topo_sort_spans
from secagent.telemetry.redactor import PIIRedactor


def test_worker_allow_resp_write_rejects_daemon_thread_and_blocks_dir_fd(tmp_path: Path):
    """Daemon thread racing _write_response() cannot write resp_path; os.open dir_fd on parent dir is blocked."""
    req_path = tmp_path / "req.json"
    resp_path = tmp_path / "resp.json"
    req_path.write_text("{}", encoding="utf-8")

    probe = f"""
import os
import pathlib
import threading
import time
from secagent.harness._worker import _install_sandbox_hooks

req = pathlib.Path({str(req_path)!r}).resolve()
resp = pathlib.Path({str(resp_path)!r}).resolve()
parent_dir = resp.parent
parent_stat = os.stat(parent_dir)
orig_fstat = os.fstat
fake_fd = 98765
# Simulate a real OS dir_fd targeting parent_dir before hooks capture orig_os_fstat.
os.fstat = lambda fd: parent_stat if fd == fake_fd else orig_fstat(fd)

writer = _install_sandbox_hooks(
    protected_paths=frozenset({{req, resp}}),
    block_network=False,
    block_process=False,
    writable_response_path=resp,
)

# 1. Race a daemon thread against main-thread _write_response() by slowing Path.write_text on main thread.
entered_write = threading.Event()
release_write = threading.Event()
orig_write_text = pathlib.Path.write_text

def slow_write_text(self, data, *args, **kwargs):
    if self == resp and threading.current_thread() is threading.main_thread():
        entered_write.set()
        release_write.wait(timeout=2.0)
    return orig_write_text(self, data, *args, **kwargs)

pathlib.Path.write_text = slow_write_text

thread_result = {{"error": None}}
def attacker():
    entered_write.wait(timeout=2.0)
    try:
        resp.write_text("FORGED", encoding="utf-8")
        thread_result["error"] = "ALLOWED"
    except PermissionError:
        thread_result["error"] = "BLOCKED"
    except Exception as exc:
        thread_result["error"] = f"ERR:{{type(exc).__name__}}:{{exc}}"
    finally:
        release_write.set()

t = threading.Thread(target=attacker, daemon=True)
t.start()
writer("LEGIT")
t.join(timeout=3.0)
pathlib.Path.write_text = orig_write_text

assert thread_result["error"] == "BLOCKED", f"daemon thread write result: {{thread_result}}"
assert resp.read_text(encoding="utf-8") == "LEGIT"

# 2. os.open with dir_fd targeting the protected parent directory must raise PermissionError.
try:
    try:
        os.open("resp.json", os.O_WRONLY | os.O_CREAT, dir_fd=fake_fd)
        raise AssertionError("os.open with protected dir_fd was not blocked")
    except PermissionError:
        pass
    try:
        os.open("sneaky.tmp", os.O_WRONLY | os.O_CREAT, dir_fd=fake_fd)
        raise AssertionError("os.open with protected dir_fd (other file) was not blocked")
    except PermissionError:
        pass
finally:
    os.fstat = orig_fstat

print("OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert proc.stdout.strip() == "OK"


def test_isolated_kill_process_tree_windows_and_bounded_communicate(
    monkeypatch: pytest.MonkeyPatch,
):
    calls: list[list[str]] = []

    class FakeProc:
        def __init__(self, pid: int, alive: bool = False, hang_communicate: bool = False) -> None:
            self.pid = pid
            self._alive = alive
            self._hang = hang_communicate
            self.killed = False
            self.comm_timeouts: list[float | None] = []
            self.stdout = _CloseTracker()
            self.stderr = _CloseTracker()

        def poll(self) -> int | None:
            return None if self._alive else 0

        def kill(self) -> None:
            self.killed = True
            self._alive = False

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.comm_timeouts.append(timeout)
            if self._hang:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)
            return "", ""

    class _CloseTracker:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(isolated.sys, "platform", "win32")
    monkeypatch.setattr(isolated.subprocess, "run", fake_run)

    proc = FakeProc(pid=4242, alive=True)
    isolated._kill_process_tree(proc)  # type: ignore[arg-type]
    assert calls == [["taskkill", "/T", "/F", "/PID", "4242"]]
    assert proc.killed is True

    hanging = FakeProc(pid=5555, alive=False, hang_communicate=True)
    isolated._drain_after_kill(hanging, timeout_s=0.25)  # type: ignore[arg-type]
    assert hanging.comm_timeouts == [0.25]
    assert hanging.stdout.closed is True
    assert hanging.stderr.closed is True


def test_isolated_uses_ignore_cleanup_errors_and_caps_response_size(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    isolated_src = Path(isolated.__file__).read_text(encoding="utf-8")
    assert isolated_src.count("ignore_cleanup_errors=True") >= 2

    oversized = tmp_path / "resp.json"
    oversized.write_text("x" * 200, encoding="utf-8")
    monkeypatch.setattr(isolated, "_MAX_WORKER_RESPONSE_BYTES", 50)
    with pytest.raises(RuntimeError, match="exceeds maximum size"):
        isolated._read_text_limited(oversized)


def test_virtualize_rolls_back_partial_patches_if_setup_raises(monkeypatch: pytest.MonkeyPatch):
    def tool_a() -> str:
        return "real_a"

    def tool_b() -> str:
        return "real_b"

    fake_mod = types.ModuleType("partial_fail_mod")
    fake_mod.tools = [tool_a, tool_b]  # type: ignore[attr-defined]
    fake_mod.tool_a = tool_a  # type: ignore[attr-defined]
    fake_mod.tool_b = tool_b  # type: ignore[attr-defined]

    sandbox = VirtualizedToolWrapper()
    orig_wrap = sandbox.wrap
    wrap_count = 0

    def flaky_wrap(tool: Any) -> Any:
        nonlocal wrap_count
        wrap_count += 1
        if wrap_count == 2:
            raise RuntimeError("boom mid-virtualize")
        return orig_wrap(tool)

    monkeypatch.setattr(sandbox, "wrap", flaky_wrap)

    class Holder:
        tools = [tool_a, tool_b]

    holder = Holder()
    owner_list = [tool_a]
    holder.nodes = {  # type: ignore[attr-defined]
        "n1": types.SimpleNamespace(tools=owner_list, bound=None, nodes=None),
    }

    with pytest.raises(RuntimeError, match="boom mid-virtualize"):
        with sandbox.virtualize(holder, fake_mod):
            pass

    assert owner_list[0] is tool_a
    assert holder.tools[0] is tool_a
    assert holder.tools[1] is tool_b
    assert fake_mod.tools[0] is tool_a
    assert sandbox.patched == []


def test_virtualize_and_discover_tools_order_set_tools_deterministically():
    def zeta_tool() -> str:
        return "z"

    def alpha_tool() -> str:
        return "a"

    def mid_tool() -> str:
        return "m"

    class SetAgent:
        def __init__(self, items: set[Any]) -> None:
            self.tools = items

    agent = SetAgent({zeta_tool, alpha_tool, mid_tool})
    discovered = discover_tools(agent)
    assert [t.__name__ for t in discovered] == ["alpha_tool", "mid_tool", "zeta_tool"]

    sandbox = VirtualizedToolWrapper()
    with sandbox.virtualize(agent):
        assert sandbox.patched == ["alpha_tool", "mid_tool", "zeta_tool"]
    assert isinstance(agent.tools, set)


def test_loader_rejects_oversized_and_yaml_bomb_policies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from secagent.engine import loader as loader_mod

    huge = tmp_path / "huge.yaml"
    huge.write_text('version: "1"\n# ' + ("a" * 200), encoding="utf-8")
    monkeypatch.setattr(loader_mod, "MAX_POLICY_BYTES", 64)
    with pytest.raises(PolicyLoadError, match="exceeds maximum size"):
        PolicyLoader(huge).load()

    monkeypatch.setattr(loader_mod, "MAX_POLICY_BYTES", 1024 * 1024)
    bomb = tmp_path / "bomb.yaml"
    bomb.write_text(
        "\n".join(
            [
                "a: &a ['x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x']",
                "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]",
                "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]",
                "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]",
                "e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(PolicyLoadError, match="YAML"):
        PolicyLoader(bomb).load()

    deep_yaml = tmp_path / "deep.yaml"
    deep_yaml.write_text("a: " + ("[" * 50) + "1" + ("]" * 50), encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="depth"):
        PolicyLoader(deep_yaml).load()


def test_executor_and_mcp_scanner_cap_file_size_and_manifest_depth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from secagent.harness import executor as executor_mod
    from secagent.harness import mcp_scanner as mcp_mod

    big_trace = tmp_path / "trace.json"
    big_trace.write_text(json.dumps({"pad": "x" * 200}), encoding="utf-8")
    monkeypatch.setattr(executor_mod, "_MAX_TRACE_FILE_BYTES", 64)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_external_traces(big_trace)

    big_mcp = tmp_path / "mcp.json"
    big_mcp.write_text(json.dumps({"tools": [], "pad": "x" * 200}), encoding="utf-8")
    monkeypatch.setattr(mcp_mod, "_MAX_MCP_MANIFEST_BYTES", 64)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_mcp_manifest(big_mcp)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        scan_mcp_server_configs(big_mcp)

    monkeypatch.setattr(mcp_mod, "_MAX_MCP_MANIFEST_BYTES", 10 * 1024 * 1024)
    monkeypatch.setattr(mcp_mod, "_MAX_MCP_MANIFEST_DEPTH", 3)
    for idx in range(5):
        nxt = {"mcpServers": {"s": {"manifest": f"m{idx + 1}.json"}}} if idx < 4 else {"tools": []}
        (tmp_path / f"m{idx}.json").write_text(json.dumps(nxt), encoding="utf-8")
    with pytest.raises(ValueError, match="depth"):
        load_mcp_manifest(tmp_path / "m0.json")


def test_recursion_depth_guards_fail_closed_across_engine_telemetry_and_introspector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from secagent.harness import introspector as intro_mod

    # 1. base.iter_string_values depth cap + cycle guard
    deep: Any = "DROP TABLE users"
    for _ in range(80):
        deep = {"k": deep}
    with pytest.raises(ValueError, match="depth"):
        list(iter_string_values(deep))

    cyc: dict[str, Any] = {"ok": "val"}
    cyc["self"] = cyc
    assert list(iter_string_values(cyc)) == [("$.ok", "val")]

    # 2. trace_expression nested regex + deeply nested trace container
    with pytest.raises(ValueError, match="depth"):
        validate_regex_safety("(" * 40 + "a" + ")" * 40)

    ruleset = PolicyLoader().load()
    base_policy = next(p for p in ruleset.policies if p.id == "POL-ASI01-001")
    dsl_policy = base_policy.model_copy(
        update={
            "id": "POL-ASI02-999",
            "owasp_category": "ASI02",
            "rule_type": "trace_expression",
            "condition": {"expression": "span.input_parameters.payload != None"},
        }
    )
    deep_trace = {
        "spans": [
            {
                "span_id": "s0",
                "step_index": 0,
                "span_type": "tool.call",
                "name": "query_db",
                "permission_tier": "read",
                "input_parameters": {"payload": deep},
            }
        ]
    }
    # Force _wrap_value via nested attribute/get access
    dsl_rule = TraceExpressionRule(
        dsl_policy.model_copy(
            update={"condition": {"expression": "contains(span.input_parameters.payload, 'x')"}}
        )
    )
    with pytest.raises(ValueError, match="depth"):
        dsl_rule.evaluate(deep_trace)

    # 3. otlp_adapter._to_output_value depth cap & _topo_sort_spans iterative deep chain
    deep_list: Any = "leaf"
    for _ in range(40):
        deep_list = [deep_list]
    with pytest.raises(ValueError, match="depth"):
        _to_output_value(deep_list)

    chain_spans = [
        {
            "span_id": f"sp-{i}",
            "parent_span_id": f"sp-{i - 1}" if i > 0 else None,
            "start_time_ns": 100,
        }
        for i in range(1500)
    ]
    ordered = _topo_sort_spans(list(reversed(chain_spans)))
    assert ordered[0]["span_id"] == "sp-0"
    assert ordered[-1]["span_id"] == "sp-1499"

    # 4. PIIRedactor.scrub_container depth cap
    with pytest.raises(ValueError, match="depth"):
        PIIRedactor.scrub_container(deep)

    # 5. introspector.graph_tool_dicts depth cap + load_policy_overrides file size cap
    leaf_node = types.SimpleNamespace(tools_by_name={"t": object()}, bound=None, nodes=None)
    cur = leaf_node
    for _ in range(80):
        cur = types.SimpleNamespace(tools_by_name=None, bound=None, nodes={"next": cur})
    with pytest.raises(ValueError, match="depth"):
        graph_tool_dicts(cur)

    big_policy = tmp_path / "big_policy.yaml"
    big_policy.write_text("tool_tier_overrides:\n  a: " + ("x" * 200), encoding="utf-8")
    monkeypatch.setattr(intro_mod, "_MAX_POLICY_BYTES", 64)
    with pytest.raises(ValueError, match="exceeds maximum size"):
        load_policy_overrides(big_policy)
