"""Deterministic multi-rule evaluation engine."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from secagent.engine.loader import PolicyLoader, PolicyRuleset
from secagent.engine.models import EvaluationResult, PolicyViolation
from secagent.engine.rules import (
    BaseRule,
    CircuitBreakerRule,
    ContextPrivilegeRule,
    FieldScopeRule,
    GoalHijackRule,
    NetworkEgressRule,
    ParameterRegexRule,
    PredecessorGateRule,
    ToxicFlowRule,
    TraceExpressionRule,
)

RULE_REGISTRY: dict[str, type[BaseRule]] = {
    "goal_hijack": GoalHijackRule,
    "toxic_flow": ToxicFlowRule,
    "predecessor_gate": PredecessorGateRule,
    "context_privilege": ContextPrivilegeRule,
    "parameter_regex_blocklist": ParameterRegexRule,
    "field_scope_allowlist": FieldScopeRule,
    "circuit_breaker": CircuitBreakerRule,
    "network_egress_allowlist": NetworkEgressRule,
    "trace_expression": TraceExpressionRule,
}


class PolicyEngine:
    """Evaluate execution traces deterministically against loaded security policies."""

    def __init__(
        self,
        ruleset: PolicyRuleset | None = None,
        *,
        policy_path: str | Path | None = None,
    ) -> None:
        self.ruleset = ruleset if ruleset is not None else PolicyLoader(policy_path).load()
        self.rules: list[BaseRule] = []
        for policy in self.ruleset.policies:
            rule_cls = RULE_REGISTRY.get(policy.rule_type)
            if rule_cls is None:
                raise ValueError(
                    f"Unsupported rule_type {policy.rule_type!r} in policy '{policy.id}'"
                )
            self.rules.append(rule_cls(policy))

    def evaluate_trace(self, trace: Mapping[str, Any]) -> EvaluationResult:
        """Evaluate a single trace document across all configured rules."""
        return self.evaluate_traces([trace])

    def _apply_tier_overrides(self, trace: Mapping[str, Any]) -> Mapping[str, Any]:
        overrides = self.ruleset.tool_tier_overrides
        spans = trace.get("spans")
        if not overrides or not isinstance(spans, Sequence) or isinstance(spans, (str, bytes)):
            return trace
        updated_spans: list[Any] = []
        changed = False
        for span in spans:
            if not isinstance(span, Mapping) or span.get("span_type") != "tool.call":
                updated_spans.append(span)
                continue
            attrs = span.get("attributes")
            tier_source = (
                attrs.get("secagent.tier_source") if isinstance(attrs, Mapping) else None
            ) or span.get("tier_source")
            current_tier = span.get("permission_tier")
            tool_key = str(span.get("name") or "")
            if (
                tier_source != "decorator"
                and tool_key in overrides
                and overrides[tool_key] != current_tier
            ):
                updated_spans.append({**span, "permission_tier": overrides[tool_key]})
                changed = True
            else:
                updated_spans.append(span)
        if not changed:
            return trace
        return {**trace, "spans": updated_spans}

    def evaluate_traces(self, traces: Sequence[Mapping[str, Any]]) -> EvaluationResult:
        """Evaluate a sequence of traces and return an aggregate EvaluationResult."""
        started = time.perf_counter()
        violations: list[PolicyViolation] = []
        scenario_ids: list[str | None] = []
        total_spans = 0

        for raw_trace in traces:
            if not isinstance(raw_trace, Mapping):
                raise ValueError(
                    f"Trace document must be a mapping, got {type(raw_trace).__name__}"
                )
            raw_spans = raw_trace.get("spans")
            if raw_spans is not None and (
                not isinstance(raw_spans, Sequence)
                or isinstance(raw_spans, (str, bytes, bytearray))
            ):
                raise ValueError(
                    f"Trace 'spans' field must be a sequence, got {type(raw_spans).__name__}"
                )
            trace = self._apply_tier_overrides(raw_trace)
            spans = trace.get("spans", ())
            if isinstance(spans, Sequence) and not isinstance(spans, (str, bytes, bytearray)):
                total_spans += len(spans)

            raw_sid = trace.get("scenario_id")
            scenario_id = str(raw_sid) if raw_sid else None
            for rule in self.rules:
                found = rule.evaluate(trace)
                violations.extend(found)
                scenario_ids.extend(scenario_id for _ in found)

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        status: Literal["PASS", "FAIL"] = "FAIL" if violations else "PASS"
        return EvaluationResult(
            status=status,
            total_spans_evaluated=total_spans,
            violations=violations,
            execution_time_ms=elapsed_ms,
            violation_scenario_ids=tuple(scenario_ids),
        )
