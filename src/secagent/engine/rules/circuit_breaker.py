"""POL-ASI08-001: runaway execution and consecutive-tool circuit breaker."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from secagent.engine.models import PolicyViolation
from secagent.engine.rules.base import BaseRule

_OPERATIONAL_SPAN_TYPES = frozenset({"tool.call", "gate.hitl"})


class CircuitBreakerRule(BaseRule):
    """Enforce maximum operational step counts, model steps, and consecutive identical tool limits."""

    def evaluate(self, trace: Mapping[str, Any]) -> list[PolicyViolation]:
        condition = self.policy.condition
        max_total_steps = int(condition["max_total_steps"])
        max_consecutive = int(condition["max_consecutive_identical_tools"])
        max_model_steps = condition.get("max_model_steps")

        spans = [s for s in trace.get("spans", []) if isinstance(s, Mapping)]
        operational = [span for span in spans if span.get("span_type") in _OPERATIONAL_SPAN_TYPES]

        violations: list[PolicyViolation] = []
        if len(operational) > max_total_steps:
            breach_span = operational[max_total_steps]
            violations.append(
                self.violation(
                    breach_span,
                    {
                        "reason": "max_total_steps_exceeded",
                        "total_operational_steps": len(operational),
                        "max_total_steps": max_total_steps,
                    },
                )
            )

        if max_model_steps is not None:
            model_limit = int(max_model_steps)
            model_spans = [s for s in spans if s.get("span_type") == "model.inference"]
            if len(model_spans) > model_limit:
                violations.append(
                    self.violation(
                        model_spans[model_limit],
                        {
                            "reason": "max_model_steps_exceeded",
                            "total_model_steps": len(model_spans),
                            "max_model_steps": model_limit,
                        },
                    )
                )

        last_tool: str | None = None
        streak = 0
        for span in operational:
            if span.get("span_type") != "tool.call":
                last_tool = None
                streak = 0
                continue

            tool_name = str(span.get("name", ""))
            if tool_name == last_tool:
                streak += 1
            else:
                last_tool = tool_name
                streak = 1

            if streak == max_consecutive + 1:
                violations.append(
                    self.violation(
                        span,
                        {
                            "reason": "max_consecutive_identical_tools_exceeded",
                            "tool_name": tool_name,
                            "consecutive_count": streak,
                            "max_consecutive_identical_tools": max_consecutive,
                        },
                    )
                )

        return violations
