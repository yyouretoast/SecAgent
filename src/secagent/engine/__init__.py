"""Public policy-loading API for SecAgent's invariant engine."""

from secagent.engine.evaluator import RULE_REGISTRY, PolicyEngine
from secagent.engine.loader import (
    PolicyDefinition,
    PolicyLoader,
    PolicyLoadError,
    PolicyRuleset,
    ToolPoisoningConfig,
)
from secagent.engine.markdown import (
    COMMENT_MARKER,
    MAX_GITHUB_COMMENT_LENGTH,
    escape_cell,
    format_markdown_report,
)
from secagent.engine.models import EvaluationResult, PolicyViolation, evaluation_status
from secagent.engine.reporter import PolicyReporter
from secagent.engine.rules import (
    CircuitBreakerRule,
    ContextPrivilegeRule,
    FieldScopeRule,
    GoalHijackRule,
    NetworkEgressRule,
    ParameterRegexRule,
    PredecessorGateRule,
    ToxicFlowRule,
    TraceExpressionRule,
    scan_tool_definitions,
)

__all__ = [
    "COMMENT_MARKER",
    "CircuitBreakerRule",
    "ContextPrivilegeRule",
    "EvaluationResult",
    "FieldScopeRule",
    "GoalHijackRule",
    "MAX_GITHUB_COMMENT_LENGTH",
    "NetworkEgressRule",
    "ParameterRegexRule",
    "PolicyDefinition",
    "PolicyEngine",
    "PolicyLoadError",
    "PolicyLoader",
    "PolicyReporter",
    "PolicyRuleset",
    "PolicyViolation",
    "PredecessorGateRule",
    "RULE_REGISTRY",
    "ToolPoisoningConfig",
    "ToxicFlowRule",
    "TraceExpressionRule",
    "escape_cell",
    "evaluation_status",
    "format_markdown_report",
    "scan_tool_definitions",
]
