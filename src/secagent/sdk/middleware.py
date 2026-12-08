"""Dual-mode runtime guardrail middleware reusing SecAgent's deterministic PolicyEngine."""

from __future__ import annotations

import functools
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

from secagent.engine.evaluator import PolicyEngine
from secagent.engine.models import EvaluationResult, PolicyViolation
from secagent.telemetry.callbacks import TraceSession, _json_value
from secagent.telemetry.hitl import HITLNormalizer

_INTERNAL_CALLBACK_KWARGS = frozenset({"run_manager", "callbacks", "config"})
_WRAPPED_MARKER = "_secagent_guardrail_wrapped"
_WRAPPED_BY_ATTR = "_secagent_guardrail_id"
_WRAPPED_MODE_ATTR = "_secagent_guardrail_mode"


def _is_internal_callback_arg(key: str, value: Any) -> bool:
    """Only omit LangChain internal callback objects, never user-supplied JSON/primitive payloads."""
    if key not in _INTERNAL_CALLBACK_KWARGS:
        return False
    if value is None:
        return True
    if key == "callbacks" and isinstance(value, (list, tuple)) and value:
        return all(hasattr(item, "on_tool_start") or hasattr(item, "handlers") for item in value)
    return not isinstance(value, (str, int, float, bool, bytes, list, tuple, dict))


def _sanitize_bound_args(bound: Mapping[str, Any]) -> dict[str, Any]:
    return {
        str(k): _json_value(v) for k, v in bound.items() if not _is_internal_callback_arg(str(k), v)
    }


class PolicyViolationError(RuntimeError):
    """Raised by ``SecAgentGuardrail(mode='enforce')`` before a violating tool call runs."""

    def __init__(self, tool: str, violations: list[PolicyViolation]) -> None:
        self.tool_name = tool
        self.violations = list(violations)
        rule_ids = ", ".join(sorted({v.rule_id for v in violations}))
        super().__init__(
            f"SecAgent guardrail blocked tool '{tool}' due to policy violation(s): {rule_ids}"
        )


class SecAgentGuardrail:
    """Deterministic runtime guardrail wrapping tools with pre-execution PolicyEngine checks."""

    def __init__(
        self,
        *,
        policy_path: str | Path | None = None,
        engine: PolicyEngine | None = None,
        mode: Literal["enforce", "audit"] = "enforce",
        task_context: str = "default",
        caller_role: str = "user",
        overrides: Mapping[str, str] | None = None,
        enforce_outputs: bool = False,
    ) -> None:
        self.engine = engine or PolicyEngine(policy_path=policy_path)
        self.mode = mode
        self.enforce_outputs = enforce_outputs
        self.overrides = {**self.engine.ruleset.tool_tier_overrides, **dict(overrides or {})}
        self._default_task_context = task_context
        self._default_caller_role = caller_role
        self.session = TraceSession(
            scenario_id="runtime-session",
            caller_role=caller_role,
            task_context=task_context,
            metadata={"framework": "secagent_guardrail"},
        )
        self.audit_violations: list[PolicyViolation] = []
        self._lock = threading.RLock()

    def reset(
        self,
        *,
        task_context: str | None = None,
        caller_role: str | None = None,
        clear_audit_violations: bool = False,
    ) -> None:
        """Start a fresh per-turn TraceSession so long-lived apps do not trip circuit breakers."""
        with self._lock:
            self.session = TraceSession(
                scenario_id="runtime-session",
                caller_role=caller_role or self._default_caller_role,
                task_context=task_context or self._default_task_context,
                metadata={"framework": "secagent_guardrail"},
            )
            if clear_audit_violations:
                self.audit_violations.clear()

    @contextmanager
    def session_scope(
        self,
        *,
        task_context: str | None = None,
        caller_role: str | None = None,
    ) -> Iterator[SecAgentGuardrail]:
        """Context manager resetting the rolling trace session on entry and exit."""
        self.reset(task_context=task_context, caller_role=caller_role)
        try:
            yield self
        finally:
            self.reset()

    def record_approval(
        self,
        operation: str,
        *,
        approved: bool = True,
        arguments: dict[str, Any] | None = None,
        approver: str | None = None,
    ) -> dict[str, Any]:
        """Record an explicit HITL approval decision on the active runtime session."""
        extra = {"arguments": dict(arguments)} if arguments else None
        with self._lock:
            return HITLNormalizer(self.session).record(
                approved,
                operation=operation,
                approver=approver,
                input_parameters=extra,
            )

    def check_call(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        tier: str | None = None,
    ) -> tuple[EvaluationResult, dict[str, Any]]:
        """Evaluate a proposed tool call against the rolling trace before execution."""
        from secagent.harness.introspector import resolve_permission_tier

        resolved_tier = tier or resolve_permission_tier(name, overrides=self.overrides)
        now = time.time_ns()
        candidate_span: dict[str, Any] = {
            "span_id": f"rt-{uuid.uuid4().hex[:8]}",
            "step_index": len(self.session.spans),
            "span_type": "tool.call",
            "name": name,
            "start_time_ns": now,
            "end_time_ns": now,
            "permission_tier": resolved_tier,
            "approval_granted": None,
            "input_parameters": _sanitize_bound_args(arguments),
            "output_result": None,
            "is_error": False,
            "error_message": None,
        }
        snapshot = self.session.as_dict()
        candidate_span["step_index"] = len(snapshot["spans"])
        snapshot["spans"].append(candidate_span)
        raw_result = self.engine.evaluate_trace(snapshot)
        scoped = [
            v for v in raw_result.violations if v.offending_span_id == candidate_span["span_id"]
        ]
        result = EvaluationResult(
            status="FAIL" if scoped else "PASS",
            total_spans_evaluated=raw_result.total_spans_evaluated,
            violations=scoped,
            execution_time_ms=raw_result.execution_time_ms,
        )
        return result, candidate_span

    def _enforce_or_audit(
        self,
        name: str,
        arguments: dict[str, Any],
        tier: str,
    ) -> tuple[dict[str, Any], set[tuple[str, str]]]:
        with self._lock:
            evaluation, candidate = self.check_call(name, arguments, tier=tier)
            pre_keys = {(v.rule_id, v.offending_span_id) for v in evaluation.violations}
            if evaluation.violations:
                self.audit_violations.extend(evaluation.violations)
                if self.mode == "enforce" and evaluation.has_blocking_violations:
                    raise PolicyViolationError(name, evaluation.violations)
            return self.session.append(candidate), pre_keys

    def _finish_span(
        self,
        span: dict[str, Any],
        *,
        output: Any = None,
        error: BaseException | None = None,
        pre_violation_keys: set[tuple[str, str]] | None = None,
    ) -> None:
        end_ns = time.time_ns()
        if error is not None:
            self.session.update_span(
                span,
                {
                    "end_time_ns": end_ns,
                    "is_error": True,
                    "error_message": str(error),
                },
            )
            return
        updated = self.session.update_span(
            span,
            {
                "end_time_ns": end_ns,
                "output_result": _json_value(output),
            },
        )
        span_id = str(updated.get("span_id") or "")
        if not span_id:
            return
        with self._lock:
            snapshot = self.session.as_dict()
            raw_result = self.engine.evaluate_trace(snapshot)
            seen = pre_violation_keys or set()
            post_violations = [
                v
                for v in raw_result.violations
                if v.offending_span_id == span_id and (v.rule_id, v.offending_span_id) not in seen
            ]
            if post_violations:
                self.audit_violations.extend(post_violations)
                if (
                    self.mode == "enforce"
                    and self.enforce_outputs
                    and any(v.failure_action == "BLOCK_PR" for v in post_violations)
                ):
                    raise PolicyViolationError(
                        str(updated.get("name") or "unknown_tool"),
                        post_violations,
                    )

    def wrap_callable(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        tier: str | None = None,
    ) -> Callable[..., Any]:
        from secagent.harness.introspector import explicit_tier_of, resolve_permission_tier
        from secagent.harness.sandbox import _bind_arguments, _is_async_callable

        if getattr(fn, _WRAPPED_MARKER, False) and (
            getattr(fn, _WRAPPED_BY_ATTR, None) == id(self)
            or (getattr(fn, _WRAPPED_MODE_ATTR, None) == "enforce" and self.mode == "audit")
        ):
            return fn

        label = str(name or getattr(fn, "__name__", "unknown_tool"))
        resolved_tier = tier or resolve_permission_tier(label, explicit_tier_of(fn), self.overrides)

        if _is_async_callable(fn):

            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                bound = _sanitize_bound_args(_bind_arguments(fn, args, kwargs))
                span, pre_keys = self._enforce_or_audit(label, bound, resolved_tier)
                try:
                    output = await fn(*args, **kwargs)
                except BaseException as exc:
                    self._finish_span(span, error=exc)
                    raise
                self._finish_span(span, output=output, pre_violation_keys=pre_keys)
                return output

            setattr(awrapper, _WRAPPED_MARKER, True)
            setattr(awrapper, _WRAPPED_BY_ATTR, id(self))
            setattr(awrapper, _WRAPPED_MODE_ATTR, self.mode)
            return awrapper

        @functools.wraps(fn)
        def swrapper(*args: Any, **kwargs: Any) -> Any:
            bound = _sanitize_bound_args(_bind_arguments(fn, args, kwargs))
            span, pre_keys = self._enforce_or_audit(label, bound, resolved_tier)
            try:
                output = fn(*args, **kwargs)
            except BaseException as exc:
                self._finish_span(span, error=exc)
                raise
            self._finish_span(span, output=output, pre_violation_keys=pre_keys)
            return output

        setattr(swrapper, _WRAPPED_MARKER, True)
        setattr(swrapper, _WRAPPED_BY_ATTR, id(self))
        setattr(swrapper, _WRAPPED_MODE_ATTR, self.mode)
        return swrapper

    def wrap_tool(self, tool: Any) -> Any:
        """Wrap either a plain Python callable or a LangChain ``BaseTool`` (including ``_run``/``_arun``)."""
        from secagent.harness.introspector import (
            explicit_tier_of,
            resolve_permission_tier,
            tool_name,
        )

        try:
            from langchain_core.tools import BaseTool
        except ImportError:  # pragma: no cover - optional langgraph extra
            BaseTool = None  # type: ignore[misc,assignment]

        if BaseTool is not None and isinstance(tool, BaseTool):
            if getattr(tool, _WRAPPED_MARKER, False) and (
                getattr(tool, _WRAPPED_BY_ATTR, None) == id(self)
                or (getattr(tool, _WRAPPED_MODE_ATTR, None) == "enforce" and self.mode == "audit")
            ):
                return tool
            label = tool_name(tool)
            resolved_tier = resolve_permission_tier(label, explicit_tier_of(tool), self.overrides)
            update: dict[str, Any] = {}
            func = getattr(tool, "func", None)
            coroutine = getattr(tool, "coroutine", None)
            if callable(func):
                wrapped_func = self.wrap_callable(func, label, resolved_tier)
                if wrapped_func is not func:
                    update["func"] = wrapped_func
            if callable(coroutine):
                wrapped_coro = self.wrap_callable(coroutine, label, resolved_tier)
                if wrapped_coro is not coroutine:
                    update["coroutine"] = wrapped_coro
            if not callable(func) and getattr(type(tool), "_run", None) is not getattr(
                BaseTool, "_run", None
            ):
                raw_run = getattr(tool, "_run")
                wrapped_run = self.wrap_callable(raw_run, label, resolved_tier)
                if wrapped_run is not raw_run:
                    update["_run"] = wrapped_run
            if not callable(coroutine) and getattr(type(tool), "_arun", None) is not getattr(
                BaseTool, "_arun", None
            ):
                raw_arun = getattr(tool, "_arun")
                wrapped_arun = self.wrap_callable(raw_arun, label, resolved_tier)
                if wrapped_arun is not raw_arun:
                    update["_arun"] = wrapped_arun
            if not update:
                return tool
            copied = tool.model_copy(update=update)
            for attr_name, attr_val in (
                (_WRAPPED_MARKER, True),
                (_WRAPPED_BY_ATTR, id(self)),
                (_WRAPPED_MODE_ATTR, self.mode),
            ):
                try:
                    object.__setattr__(copied, attr_name, attr_val)
                except Exception:
                    pass
            return copied
        return self.wrap_callable(tool)

    def wrap_tools(self, tools: Sequence[Any]) -> list[Any]:
        """Wrap a sequence of tools for direct use in a LangGraph ``ToolNode``."""
        return [self.wrap_tool(t) for t in tools]
