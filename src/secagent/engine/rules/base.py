"""Base interface and utilities used by deterministic policy rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from secagent.engine.loader import PolicyDefinition
from secagent.engine.models import PolicyViolation


class BaseRule(ABC):
    """Common interface implemented by every policy rule evaluator."""

    def __init__(self, policy: PolicyDefinition) -> None:
        self.policy = policy

    @abstractmethod
    def evaluate(self, trace: Mapping[str, Any]) -> list[PolicyViolation]:
        """Return deterministic violations found in ``trace``."""

    def violation(
        self,
        span: Mapping[str, Any],
        evidence: dict[str, Any],
    ) -> PolicyViolation:
        """Build a consistently shaped violation for one offending span."""
        raw_step = span.get("step_index", -1)
        if isinstance(raw_step, bool) or raw_step is None:
            step_index = -1
        else:
            try:
                step_index = int(raw_step)
            except (TypeError, ValueError):
                step_index = -1
        return PolicyViolation(
            rule_id=self.policy.id,
            rule_name=self.policy.name,
            owasp_category=self.policy.owasp_category,
            severity=self.policy.severity,
            offending_span_id=str(span.get("span_id", "trace")),
            offending_step_index=step_index,
            offending_tool_name=str(span.get("name", "trace")),
            failure_action=self.policy.failure_action,
            evidence=evidence,
            remediation=self.policy.remediation,
        )


_MAX_ITER_DEPTH = 64


class NestingDepthError(ValueError):
    """Raised when nested trace data exceeds the safe traversal depth."""


def iter_string_values(
    value: Any,
    path: str = "$",
    *,
    max_depth: int = _MAX_ITER_DEPTH,
    _depth: int = 0,
    _active: set[int] | None = None,
) -> Iterator[tuple[str, str]]:
    """Yield ``(path, value)`` for every nested string without mutating input."""
    if _depth > max_depth:
        raise NestingDepthError(f"Trace value nesting exceeds maximum depth ({max_depth})")
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, Mapping):
        active = _active if _active is not None else set()
        obj_id = id(value)
        if obj_id in active:
            return
        active.add(obj_id)
        try:
            for key, nested in value.items():
                yield from iter_string_values(
                    nested, f"{path}.{key}", max_depth=max_depth, _depth=_depth + 1, _active=active
                )
        finally:
            active.discard(obj_id)
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        active = _active if _active is not None else set()
        obj_id = id(value)
        if obj_id in active:
            return
        active.add(obj_id)
        try:
            for index, nested in enumerate(value):
                yield from iter_string_values(
                    nested,
                    f"{path}[{index}]",
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _active=active,
                )
        finally:
            active.discard(obj_id)
