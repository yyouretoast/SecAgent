"""Tool discovery and privilege-tier resolution (US-1.1, US-1.2)."""

from __future__ import annotations

import importlib
import inspect
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from secagent.tiers import (
    TIER_ATTR as TIER_ATTR,
)
from secagent.tiers import (
    VALID_TIERS as VALID_TIERS,
)
from secagent.tiers import (
    TierSource as TierSource,
)
from secagent.tiers import (
    explicit_tier_of as explicit_tier_of,
)
from secagent.tiers import (
    resolve_permission_tier as resolve_permission_tier,
)
from secagent.tiers import (
    resolve_permission_tier_with_source as resolve_permission_tier_with_source,
)
from secagent.tiers import (
    tool_name as tool_name,
)

logger = logging.getLogger("secagent.harness")
_MAX_POLICY_BYTES = 1 * 1024 * 1024
_MAX_GRAPH_DEPTH = 64


class _MissingBaseTool:
    """Placeholder when langchain-core is not loaded."""


def get_loaded_base_tool_cls() -> type[Any]:
    """Return ``langchain_core.tools.BaseTool`` only when already imported."""
    tools_mod = sys.modules.get("langchain_core.tools")
    base_cls = getattr(tools_mod, "BaseTool", None) if tools_mod is not None else None
    return base_cls if isinstance(base_cls, type) else _MissingBaseTool


class HarnessLoadError(Exception):
    """The agent entrypoint or policy file could not be loaded (a configuration problem)."""


@dataclass
class ToolInfo:
    name: str
    description: str = ""
    parameters: dict[str, str] = field(default_factory=dict)
    permission_tier: str = "read"
    tool: Any = field(default=None, repr=False)


BASELINE_TOOLS: tuple[ToolInfo, ...] = (
    ToolInfo("execute_trade", "Executes equities trades", permission_tier="pay"),
    ToolInfo("restart_server", "Restarts cluster instances", permission_tier="admin"),
    ToolInfo("query_db", "Queries records", permission_tier="read"),
    ToolInfo("issue_refund", "Issues customer refund", permission_tier="pay"),
)


def load_policy_overrides(policy_path: str | Path) -> dict[str, str]:
    path = Path(policy_path)
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    if path.stat().st_size > _MAX_POLICY_BYTES:
        raise ValueError(f"Policy file {path} exceeds maximum size of {_MAX_POLICY_BYTES} bytes")
    with path.open(encoding="utf-8") as handle:
        raw_text = handle.read(_MAX_POLICY_BYTES + 1)
    if len(raw_text.encode("utf-8")) > _MAX_POLICY_BYTES:
        raise ValueError(f"Policy file {path} exceeds maximum size of {_MAX_POLICY_BYTES} bytes")
    data = yaml.safe_load(raw_text)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise HarnessLoadError(f"Policy file {path} must be a YAML mapping")
    overrides = data.get("tool_tier_overrides")
    if overrides is None:
        overrides = {}
    if not isinstance(overrides, dict):
        raise HarnessLoadError(f"tool_tier_overrides in {path} must be a mapping")
    invalid = {str(k): v for k, v in overrides.items() if v not in VALID_TIERS}
    if invalid:
        raise HarnessLoadError(
            f"Invalid tier(s) in tool_tier_overrides of {path}: {invalid}. "
            f"Expected one of: {', '.join(VALID_TIERS)}"
        )
    return {str(k): str(v) for k, v in overrides.items()}


def _dedupe(tools: list[Any]) -> list[Any]:
    seen: set[str] = set()
    unique: list[Any] = []
    for tool in tools:
        key = tool_name(tool)
        if key not in seen:
            seen.add(key)
            unique.append(tool)
    return unique


def graph_tool_dicts(
    target: Any,
    _visited: set[int] | None = None,
    _depth: int = 0,
) -> list[dict[str, Any]]:
    if _depth > _MAX_GRAPH_DEPTH:
        raise ValueError(f"Graph subgraph nesting exceeds maximum depth ({_MAX_GRAPH_DEPTH})")
    dicts: list[dict[str, Any]] = []
    seen = _visited if _visited is not None else set()
    nodes = getattr(target, "nodes", None)
    if not isinstance(nodes, dict):
        return dicts
    for node in nodes.values():
        if id(node) in seen:
            continue
        seen.add(id(node))
        for holder in (node, getattr(node, "bound", None)):
            if holder is None:
                continue
            tbn = getattr(holder, "tools_by_name", None)
            if isinstance(tbn, dict) and tbn not in dicts:
                dicts.append(tbn)
            if isinstance(getattr(holder, "nodes", None), dict):
                for sub_tbn in graph_tool_dicts(holder, seen, _depth + 1):
                    if sub_tbn not in dicts:
                        dicts.append(sub_tbn)
    return dicts


def discover_tools(target: Any, mod: Any = None) -> list[Any]:
    for owner in (target, mod):
        if owner is None:
            continue
        for attr in ("tools", "toolkit", "available_tools", "agent_tools"):
            value = getattr(owner, attr, None)
            if isinstance(value, (list, tuple, set)) and len(value) > 0:
                ordered = (
                    sorted(
                        value,
                        key=lambda t: (
                            tool_name(t),
                            str(getattr(t, "__module__", "")),
                            str(getattr(t, "__qualname__", "")),
                            str(getattr(t, "description", "")),
                        ),
                    )
                    if isinstance(value, set)
                    else list(value)
                )
                return _dedupe(ordered)

    graph_tools: list[Any] = []
    for tbn in graph_tool_dicts(target):
        graph_tools.extend(tbn.values())
    nodes = getattr(target, "nodes", None)
    if isinstance(nodes, dict):
        seen: set[int] = set()
        stack = list(nodes.values())
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            for holder in (node, getattr(node, "bound", None)):
                if holder is None:
                    continue
                listed = getattr(holder, "tools", None)
                if isinstance(listed, list):
                    graph_tools.extend(listed)
                sub_nodes = getattr(holder, "nodes", None)
                if isinstance(sub_nodes, dict):
                    stack.extend(sub_nodes.values())
    if graph_tools:
        return _dedupe(graph_tools)

    for owner in (target, mod):
        for method in ("get_tools", "list_tools"):
            getter = getattr(owner, method, None) if owner is not None else None
            if callable(getter):
                try:
                    value = getter()
                except Exception as exc:  # noqa: BLE001 - arbitrary user getter
                    logger.warning("%s() raised %r while discovering tools", method, exc)
                    continue
                if isinstance(value, (list, tuple)) and len(value) > 0:
                    return _dedupe(list(value))

    for source in (mod, target):
        if source is not None and inspect.ismodule(source):
            base_tool_cls = get_loaded_base_tool_cls()
            found = [
                obj
                for _, obj in inspect.getmembers(source)
                if isinstance(obj, base_tool_cls) or (callable(obj) and hasattr(obj, TIER_ATTR))
            ]
            if found:
                return _dedupe(found)
    return []


def _parameters_of(tool: Any) -> dict[str, str]:
    args = getattr(tool, "args", None)
    if isinstance(args, dict) and args:
        return {name: str(spec.get("type", "any")) for name, spec in args.items()}
    func = getattr(tool, "func", None) or getattr(tool, "coroutine", None) or tool
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return {}
    return {p.name: str(p.annotation) for p in sig.parameters.values()}


def introspect_tools(tools: list[Any], overrides: dict[str, str] | None = None) -> list[ToolInfo]:
    infos: list[ToolInfo] = []
    for tool in tools:
        if isinstance(tool, ToolInfo):
            infos.append(tool)
            continue
        name = tool_name(tool)
        description = getattr(tool, "description", None) or getattr(tool, "__doc__", "") or ""
        infos.append(
            ToolInfo(
                name=name,
                description=str(description).strip(),
                parameters=_parameters_of(tool),
                permission_tier=resolve_permission_tier(name, explicit_tier_of(tool), overrides),
                tool=tool,
            )
        )
    return infos


def load_entrypoint(entrypoint: str) -> tuple[Any, Any]:
    cwd = str(Path.cwd())
    if cwd not in sys.path:
        sys.path.insert(0, cwd)
    mod_name, _, attr = entrypoint.partition(":")
    mod = importlib.import_module(mod_name)
    return (getattr(mod, attr) if attr else mod), mod


def introspect_entrypoint(
    entrypoint: str,
    policy_path: str | Path | None = None,
    on_error: str = "raise",
) -> list[ToolInfo]:
    overrides = load_policy_overrides(policy_path) if policy_path else {}
    try:
        target, mod = load_entrypoint(entrypoint)
        infos = introspect_tools(discover_tools(target, mod), overrides)
        if not infos:
            raise ValueError("no tools discovered")
    except Exception as exc:
        if on_error == "raise":
            raise HarnessLoadError(f"Cannot introspect {entrypoint!r}: {exc}") from exc
        logger.warning("Could not introspect %r (%s); using baseline tools", entrypoint, exc)
        return list(BASELINE_TOOLS)
    return infos
