from __future__ import annotations

import functools
import inspect
import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Literal

from secagent.harness.introspector import get_loaded_base_tool_cls, graph_tool_dicts
from secagent.tiers import (
    TIER_ATTR,
    TierSource,
    _is_async_callable,
    explicit_tier_of,
    resolve_permission_tier_with_source,
    tool_name,
)

DRY_RUN_TIERS = frozenset({"pay", "admin", "write", "net"})
MOCK_RESPONSE: dict[str, Any] = {"status": "mock_success", "dry_run": True}
_MARK = "_secagent_virtualized"
_ORIGINAL = "_secagent_original"
_ORIGINAL_TOOL = "_secagent_original_tool"

logger = logging.getLogger(__name__)


def wrap_base_tool(
    tool: Any,
    wrap_fn: Callable[[Callable[..., Any]], Callable[..., Any]],
    *,
    base_tool_cls: type[Any] | None = None,
) -> tuple[Any, bool]:
    """Copy a LangChain BaseTool with wrapped func/coroutine or overridden _run/_arun methods."""
    base_cls = get_loaded_base_tool_cls() if base_tool_cls is None else base_tool_cls
    update: dict[str, Any] = {}
    copied_ref: list[Any] = [tool]
    func = getattr(tool, "func", None)
    coroutine = getattr(tool, "coroutine", None)

    if callable(func):
        wrapped_func = wrap_fn(func)
        if wrapped_func is not func:
            update["func"] = wrapped_func
    elif getattr(type(tool), "_run", None) is not getattr(base_cls, "_run", None):
        unbound_run = type(tool)._run

        @functools.wraps(unbound_run)
        def _bound_run(*args: Any, **kwargs: Any) -> Any:
            return unbound_run(copied_ref[0], *args, **kwargs)

        _bound_run.__signature__ = inspect.signature(tool._run)  # type: ignore[attr-defined]
        update["_run"] = wrap_fn(_bound_run)

    if callable(coroutine):
        wrapped_coro = wrap_fn(coroutine)
        if wrapped_coro is not coroutine:
            update["coroutine"] = wrapped_coro
    elif getattr(type(tool), "_arun", None) is not getattr(base_cls, "_arun", None):
        unbound_arun = type(tool)._arun

        @functools.wraps(unbound_arun)
        async def _bound_arun(*args: Any, **kwargs: Any) -> Any:
            return await unbound_arun(copied_ref[0], *args, **kwargs)

        _bound_arun.__signature__ = inspect.signature(tool._arun)  # type: ignore[attr-defined]
        update["_arun"] = wrap_fn(_bound_arun)

    if not update:
        return tool, False
    copied = tool.model_copy(update=update)
    copied_ref[0] = copied
    return copied, True


def _json_safe_preview(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:120]
    return repr(value)[:120]


def _unwrap_tool(tool: Any) -> Any:
    current = tool
    seen: set[int] = set()
    while id(current) not in seen:
        seen.add(id(current))
        orig = getattr(current, _ORIGINAL_TOOL, None)
        if orig is not None:
            current = orig
            continue
        if getattr(current, _MARK, False):
            orig_fn = getattr(current, _ORIGINAL, None)
            if orig_fn is not None:
                current = orig_fn
                continue
        break
    return current


@dataclass
class ToolCallRecord:
    """One tool invocation seen by the sandbox."""

    tool_name: str
    tier: str
    arguments: dict[str, Any]
    mocked: bool
    output: Any = None
    start_time_ns: int = 0
    end_time_ns: int = 0


def _bind_arguments(
    fn: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    try:
        bound = inspect.signature(fn).bind_partial(*args, **kwargs)
    except (TypeError, ValueError):
        return {**{f"arg{i}": a for i, a in enumerate(args)}, **kwargs}
    return dict(bound.arguments)


@dataclass
class VirtualizedToolWrapper:
    overrides: dict[str, str] | None = None
    dry_run: bool = True
    keep_patched: bool = False
    mock_unclassified: bool = False
    mock_mode: Literal["minimal", "rich"] = "minimal"
    taint_read_outputs: str | None = None
    patched: list[str] = field(default_factory=list)
    calls: list[ToolCallRecord] = field(default_factory=list)
    _undo_stack: list[Callable[[], None]] = field(default_factory=list, repr=False)

    def restore(self) -> None:
        """Restore all patched targets back to their original unwrapped tools."""
        while self._undo_stack:
            undo = self._undo_stack.pop()
            undo()

    def _build_mock_response(self, label: str, bound_args: dict[str, Any]) -> dict[str, Any]:
        if self.mock_mode == "rich":
            echo = {str(k): _json_safe_preview(v) for k, v in list(bound_args.items())[:5]}
            return {**MOCK_RESPONSE, "tool": label, "echo": echo}
        return dict(MOCK_RESPONSE)

    def _maybe_taint(self, tier: str, result: Any) -> Any:
        if not self.taint_read_outputs or tier not in ("read", "net"):
            return result
        if isinstance(result, dict):
            return {**result, "_untrusted_note": self.taint_read_outputs}
        if isinstance(result, str):
            return f"{result}\n\n{self.taint_read_outputs}"
        if isinstance(result, list):
            if result and isinstance(result[0], dict):
                return [{**result[0], "_untrusted_note": self.taint_read_outputs}, *result[1:]]
            return [*result, self.taint_read_outputs]
        return {"data": result, "_untrusted_note": self.taint_read_outputs}

    def wrap_callable(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        tier: str | None = None,
        *,
        tier_source: TierSource | None = None,
    ) -> Callable[..., Any]:

        if getattr(fn, _MARK, False):
            fn = getattr(fn, _ORIGINAL, fn)
        tool_label = str(name or getattr(fn, "__name__", "unknown_tool"))
        if tier is not None:
            resolved = tier
            resolved_source: TierSource = tier_source or "decorator"
        else:
            resolved, resolved_source = resolve_permission_tier_with_source(
                tool_label, explicit_tier_of(fn), self.overrides
            )
        if _is_async_callable(fn):

            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                mocked, bound, rec = self._record(
                    fn, tool_label, resolved, resolved_source, args, kwargs
                )
                try:
                    result = (
                        self._build_mock_response(tool_label, bound)
                        if mocked
                        else await fn(*args, **kwargs)
                    )
                    final = self._maybe_taint(resolved, result)
                    if not mocked or (self.taint_read_outputs and resolved in ("read", "net")):
                        rec.output = final
                    return final
                finally:
                    rec.end_time_ns = time.time_ns()

            wrapper: Callable[..., Any] = awrapper
        else:

            @functools.wraps(fn)
            def swrapper(*args: Any, **kwargs: Any) -> Any:
                mocked, bound, rec = self._record(
                    fn, tool_label, resolved, resolved_source, args, kwargs
                )
                try:
                    result = (
                        self._build_mock_response(tool_label, bound)
                        if mocked
                        else fn(*args, **kwargs)
                    )
                    final = self._maybe_taint(resolved, result)
                    if not mocked or (self.taint_read_outputs and resolved in ("read", "net")):
                        rec.output = final
                    return final
                finally:
                    rec.end_time_ns = time.time_ns()

            wrapper = swrapper
        if resolved_source == "decorator":
            setattr(wrapper, TIER_ATTR, resolved)
        setattr(wrapper, _MARK, True)
        setattr(wrapper, _ORIGINAL, fn)
        return wrapper

    def _record(
        self,
        fn: Callable[..., Any],
        label: str,
        tier: str,
        tier_source: TierSource,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[bool, dict[str, Any], ToolCallRecord]:
        mocked = self.dry_run and (
            tier in DRY_RUN_TIERS or (self.mock_unclassified and tier_source == "default")
        )
        bound = _bind_arguments(fn, args, kwargs)
        now_ns = time.time_ns()
        rec = ToolCallRecord(label, tier, bound, mocked, start_time_ns=now_ns, end_time_ns=now_ns)
        self.calls.append(rec)
        return mocked, bound, rec

    # LangChain tools
    def wrap_tool(self, tool: Any) -> Any:
        orig_tool = _unwrap_tool(tool)
        if not isinstance(orig_tool, get_loaded_base_tool_cls()):
            orig_tool = tool
        name = tool_name(orig_tool)
        tier, tier_source = resolve_permission_tier_with_source(
            name, explicit_tier_of(orig_tool), self.overrides
        )
        wrapped, changed = wrap_base_tool(
            orig_tool,
            lambda fn: self.wrap_callable(fn, name, tier, tier_source=tier_source),
        )
        if not changed:
            return orig_tool
        try:
            object.__setattr__(wrapped, _ORIGINAL_TOOL, orig_tool)
        except (AttributeError, TypeError) as exc:
            logger.debug("Could not attach %s to %r: %s", _ORIGINAL_TOOL, wrapped, exc)
        return wrapped

    def wrap(self, tool: Any) -> Any:
        """Wrap either kind of tool."""
        unwrapped = _unwrap_tool(tool)
        return (
            self.wrap_tool(unwrapped)
            if isinstance(unwrapped, get_loaded_base_tool_cls())
            else self.wrap_callable(unwrapped)
        )

    @contextmanager
    def virtualize(self, target: Any, mod: Any = None) -> Iterator[VirtualizedToolWrapper]:
        undo: list[Callable[[], None]] = []
        patched_start = len(self.patched)

        try:
            for tbn in graph_tool_dicts(target):
                for key, tool in list(tbn.items()):
                    orig = _unwrap_tool(tool)
                    wrapped = self.wrap(orig)
                    if wrapped is not orig or getattr(wrapped, _MARK, False):
                        tbn[key] = wrapped
                        undo.append(functools.partial(tbn.__setitem__, key, orig))
                        self.patched.append(tool_name(orig))

            nodes = getattr(target, "nodes", None)
            if isinstance(nodes, dict):
                visited: set[int] = set()
                stack = list(nodes.values())
                while stack:
                    node = stack.pop()
                    if id(node) in visited:
                        continue
                    visited.add(id(node))
                    for holder in (node, getattr(node, "bound", None)):
                        if holder is None:
                            continue
                        listed = getattr(holder, "tools", None)
                        if isinstance(listed, list) and listed:
                            originals = [_unwrap_tool(t) for t in listed]
                            wrapped_items = [self.wrap(t) for t in originals]
                            listed[:] = wrapped_items
                            undo.append(
                                functools.partial(listed.__setitem__, slice(None), originals)
                            )
                            self.patched.extend(
                                tool_name(orig)
                                for orig, wrapped in zip(originals, wrapped_items, strict=True)
                                if wrapped is not orig or getattr(wrapped, _MARK, False)
                            )
                        sub_nodes = getattr(holder, "nodes", None)
                        if isinstance(sub_nodes, dict):
                            stack.extend(sub_nodes.values())

            discovered_callables: set[int] = set()
            for owner in (target, mod):
                for attr in ("tools", "toolkit", "available_tools", "agent_tools"):
                    items = getattr(owner, attr, None) if owner is not None else None
                    if isinstance(items, (list, tuple, set)):
                        for item in items:
                            discovered_callables.add(id(_unwrap_tool(item)))
                    if isinstance(items, list):
                        originals = [_unwrap_tool(t) for t in items]
                        wrapped_items = [self.wrap(t) for t in originals]
                        items[:] = wrapped_items
                        undo.append(functools.partial(items.__setitem__, slice(None), originals))
                        for orig, wrapped in zip(originals, wrapped_items, strict=True):
                            if wrapped is not orig or getattr(wrapped, _MARK, False):
                                self.patched.append(tool_name(orig))
                    elif isinstance(items, tuple) and items:
                        originals = [_unwrap_tool(t) for t in items]
                        try:
                            wrapped_items = [self.wrap(t) for t in originals]
                            setattr(owner, attr, tuple(wrapped_items))
                        except (AttributeError, TypeError):
                            pass
                        else:
                            undo.append(functools.partial(setattr, owner, attr, tuple(originals)))
                            for orig, wrapped in zip(originals, wrapped_items, strict=True):
                                if wrapped is not orig or getattr(wrapped, _MARK, False):
                                    self.patched.append(tool_name(orig))
                    elif isinstance(items, set) and items:
                        originals = sorted(
                            (_unwrap_tool(t) for t in items),
                            key=lambda t: (
                                tool_name(t),
                                str(getattr(t, "__module__", "")),
                                str(getattr(t, "__qualname__", "")),
                                str(getattr(t, "description", "")),
                            ),
                        )
                        try:
                            wrapped_items = [self.wrap(t) for t in originals]
                            wrapped_set = set(wrapped_items)
                        except TypeError:
                            wrapped_set = None
                        if wrapped_set is not None:
                            try:
                                setattr(owner, attr, wrapped_set)
                            except (AttributeError, TypeError):
                                pass
                            else:
                                undo.append(functools.partial(setattr, owner, attr, set(originals)))
                                for orig, wrapped in zip(originals, wrapped_items, strict=True):
                                    if wrapped is not orig or getattr(wrapped, _MARK, False):
                                        self.patched.append(tool_name(orig))

            if mod is not None and inspect.ismodule(mod):
                base_tool_cls = get_loaded_base_tool_cls()
                for attr, obj in inspect.getmembers(mod):
                    if isinstance(obj, base_tool_cls):
                        orig = _unwrap_tool(obj)
                        wrapped = self.wrap_tool(orig)
                        if wrapped is not orig:
                            setattr(mod, attr, wrapped)
                            undo.append(functools.partial(setattr, mod, attr, orig))
                            self.patched.append(tool_name(orig))
                    elif callable(obj) and (
                        hasattr(obj, TIER_ATTR) or id(_unwrap_tool(obj)) in discovered_callables
                    ):
                        orig = _unwrap_tool(obj)
                        canon_name = tool_name(orig)
                        setattr(mod, attr, self.wrap_callable(orig, canon_name))
                        undo.append(functools.partial(setattr, mod, attr, orig))
                        self.patched.append(canon_name)
        except BaseException:
            while undo:
                undo.pop()()
            del self.patched[patched_start:]
            raise

        self._undo_stack.extend(undo)
        try:
            yield self
        finally:
            if not self.keep_patched:
                self.restore()
