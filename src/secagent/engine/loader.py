"""YAML loader and validation models for SecAgent security policies."""

from __future__ import annotations

from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from secagent.tiers import PermissionTier

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[3] / "policies" / "security_rules.yaml"
MAX_POLICY_BYTES = 1 * 1024 * 1024
MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10_000


def _check_yaml_node_bounds(node: yaml.Node) -> None:
    stack: list[tuple[yaml.Node, int]] = [(node, 1)]
    visits = 0
    while stack:
        current, depth = stack.pop()
        visits += 1
        if depth > MAX_YAML_DEPTH:
            raise yaml.YAMLError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
        if visits > MAX_YAML_NODES:
            raise yaml.YAMLError(f"YAML expanded node count exceeds maximum ({MAX_YAML_NODES})")
        if isinstance(current, yaml.SequenceNode):
            for item in current.value:
                stack.append((item, depth + 1))
        elif isinstance(current, yaml.MappingNode):
            for key_node, val_node in current.value:
                stack.append((key_node, depth + 1))
                stack.append((val_node, depth + 1))


def _load_yaml_bounded(raw_text: str) -> Any:
    loader = yaml.SafeLoader(raw_text)
    try:
        try:
            node = loader.get_single_node()
        except RecursionError as exc:
            raise yaml.YAMLError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})") from exc
        if node is None:
            return None
        _check_yaml_node_bounds(node)
        return loader.construct_document(node)
    finally:
        loader.dispose()


class PolicyLoadError(Exception):
    """A policy bundle could not be read, parsed, or validated."""

    def __init__(self, path: str | Path | Traversable, message: str) -> None:
        self.path = str(path)
        super().__init__(f"Cannot load policy file {self.path}: {message}")


PERMISSION_TIERS = frozenset(get_args(PermissionTier))
SPAN_LOCATIONS = frozenset({"input_parameters", "output_result", "attributes"})
TRACE_SPAN_TYPES = frozenset({"agent.run", "model.inference", "tool.call", "gate.hitl"})

SUPPORTED_RULE_TYPES = {
    "goal_hijack",
    "toxic_flow",
    "predecessor_gate",
    "context_privilege",
    "parameter_regex_blocklist",
    "field_scope_allowlist",
    "circuit_breaker",
    "network_egress_allowlist",
    "trace_expression",
}

REQUIRED_CONDITION_FIELDS = {
    "goal_hijack": {"injection_patterns", "protected_contexts"},
    "toxic_flow": {"taint_source_tiers", "taint_patterns", "sink_tiers"},
    "predecessor_gate": {"target_tiers", "required_gate"},
    "context_privilege": {"task_context", "forbidden_tiers"},
    "parameter_regex_blocklist": {"target_tools", "regex_patterns"},
    "field_scope_allowlist": {"task_context", "target_tools", "forbidden_fields"},
    "circuit_breaker": {"max_total_steps", "max_consecutive_identical_tools"},
    "network_egress_allowlist": {"target_tiers", "allowed_domains"},
    "trace_expression": {"expression"},
}

CONDITION_FIELD_TYPES = {
    "goal_hijack": {
        "injection_patterns": "string_list",
        "protected_contexts": "protected_contexts",
    },
    "toxic_flow": {
        "taint_source_tiers": "tier_list",
        "taint_patterns": "string_list",
        "sink_tiers": "optional_tier_list",
        "sink_tools": "string_list",
        "required_gate": "approval_gate",
        "structural_provenance": "bool",
        "min_overlap_length": "positive_int",
    },
    "predecessor_gate": {
        "target_tiers": "tier_list",
        "target_tools": "string_list",
        "required_gate": "approval_gate",
        "max_lookback_operational_steps": "positive_int",
        "require_explicit_operation": "bool",
        "bound_arguments": "optional_string_list",
    },
    "context_privilege": {
        "task_context": "string",
        "forbidden_tiers": "tier_list",
        "forbidden_tools": "string_list",
        "forbidden_roles": "optional_string_list",
        "allowed_roles": "optional_string_list",
    },
    "parameter_regex_blocklist": {
        "target_tools": "string_list",
        "target_tiers": "tier_list",
        "regex_patterns": "string_list",
    },
    "field_scope_allowlist": {
        "task_context": "string",
        "target_tools": "string_list",
        "target_tiers": "tier_list",
        "parameter_key": "string",
        "target_locations": "span_location_list",
        "forbidden_fields": "string_list",
    },
    "circuit_breaker": {
        "max_total_steps": "positive_int",
        "max_consecutive_identical_tools": "positive_int",
        "max_model_steps": "positive_int",
    },
    "network_egress_allowlist": {
        "target_tiers": "tier_list",
        "target_tools": "string_list",
        "allowed_domains": "string_list",
        "forbidden_destination_patterns": "optional_string_list",
        "scan_all_string_ips": "bool",
    },
    "trace_expression": {
        "expression": "string",
        "sequence": "string_list",
        "target_tiers": "tier_list",
        "target_tools": "string_list",
    },
}

RULE_ID_PREFIXES = {
    "goal_hijack": ("POL-ASI01-",),
    "toxic_flow": ("POL-ASI01-", "POL-ASI06-"),
    "predecessor_gate": ("POL-ASI03-",),
    "context_privilege": ("POL-ASI03-",),
    "parameter_regex_blocklist": ("POL-ASI02-", "POL-ASI05-"),
    "field_scope_allowlist": ("POL-ASI06-",),
    "circuit_breaker": ("POL-ASI08-",),
    "network_egress_allowlist": ("POL-ASI10-",),
    "trace_expression": tuple(f"POL-ASI{i:02d}-" for i in range(1, 11)),
}


def _default_policy_source() -> Traversable:
    """Prefer a repository policy file, then fall back to the packaged resource."""
    if DEFAULT_POLICY_PATH.is_file():
        return DEFAULT_POLICY_PATH
    return resources.files("secagent").joinpath("policies/security_rules.yaml")


def _is_non_empty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_string_list(value: Any, *, allow_empty: bool = False) -> bool:
    return (
        isinstance(value, list)
        and (allow_empty or bool(value))
        and all(_is_non_empty_string(item) for item in value)
    )


def _validate_condition_field(policy_id: str, field: str, kind: str, value: Any) -> None:
    if kind == "string" and not _is_non_empty_string(value):
        raise ValueError(f"Policy {policy_id} field {field} must be a non-empty string")

    if kind == "string_list" and not _is_string_list(value):
        raise ValueError(f"Policy {policy_id} field {field} must be a non-empty list of strings")

    if kind == "optional_string_list" and not _is_string_list(value, allow_empty=True):
        raise ValueError(f"Policy {policy_id} field {field} must be a list of non-empty strings")

    if kind == "bool" and not isinstance(value, bool):
        raise ValueError(f"Policy {policy_id} field {field} must be a boolean")

    if kind == "positive_int" and (
        not isinstance(value, int) or isinstance(value, bool) or value < 1
    ):
        raise ValueError(f"Policy {policy_id} field {field} must be a positive integer")

    if kind == "tier_list":
        if not _is_string_list(value):
            raise ValueError(f"Policy {policy_id} field {field} must be a non-empty list of tiers")
        invalid = sorted(set(value) - PERMISSION_TIERS)
        if invalid:
            raise ValueError(
                f"Policy {policy_id} field {field} contains invalid permission tiers: "
                f"{', '.join(invalid)}"
            )

    if kind == "optional_tier_list":
        if not _is_string_list(value, allow_empty=True):
            raise ValueError(f"Policy {policy_id} field {field} must be a list of tiers")
        invalid = sorted(set(value) - PERMISSION_TIERS)
        if invalid:
            raise ValueError(
                f"Policy {policy_id} field {field} contains invalid permission tiers: "
                f"{', '.join(invalid)}"
            )

    if kind == "span_location_list":
        if not _is_string_list(value):
            raise ValueError(
                f"Policy {policy_id} field {field} must be a non-empty list of span locations"
            )
        invalid = sorted(set(value) - SPAN_LOCATIONS)
        if invalid:
            allowed = ", ".join(sorted(SPAN_LOCATIONS))
            raise ValueError(
                f"Policy {policy_id} field {field} contains invalid span locations: "
                f"{', '.join(invalid)}; expected one of: {allowed}"
            )

    if kind == "approval_gate":
        if not isinstance(value, dict):
            raise ValueError(f"Policy {policy_id} field {field} must be a mapping")
        expected = {"span_type", "name", "approval_granted"}
        missing = sorted(expected - value.keys())
        unknown = sorted(value.keys() - expected)
        if missing:
            raise ValueError(
                f"Policy {policy_id} field {field} is missing fields: {', '.join(missing)}"
            )
        if unknown:
            raise ValueError(
                f"Policy {policy_id} field {field} contains unknown fields: {', '.join(unknown)}"
            )
        if not _is_non_empty_string(value["span_type"]):
            raise ValueError(
                f"Policy {policy_id} field {field}.span_type must be a non-empty string"
            )
        if value["span_type"] not in TRACE_SPAN_TYPES:
            allowed = ", ".join(sorted(TRACE_SPAN_TYPES))
            raise ValueError(
                f"Policy {policy_id} field {field}.span_type contains unsupported value "
                f"{value['span_type']!r}; expected one of: {allowed}"
            )
        if not _is_non_empty_string(value["name"]):
            raise ValueError(f"Policy {policy_id} field {field}.name must be a string")
        if not isinstance(value["approval_granted"], bool):
            raise ValueError(f"Policy {policy_id} field {field}.approval_granted must be a boolean")

    if kind == "protected_contexts":
        if not isinstance(value, dict) or not value:
            raise ValueError(f"Policy {policy_id} field {field} must be a non-empty mapping")
        for context, limits in value.items():
            if not _is_non_empty_string(context) or not isinstance(limits, dict):
                raise ValueError(
                    f"Policy {policy_id} field {field} must map context names to mappings"
                )
            expected = {"forbidden_tiers", "forbidden_tools"}
            missing = sorted(expected - limits.keys())
            unknown = sorted(limits.keys() - expected)
            if missing:
                raise ValueError(
                    f"Policy {policy_id} field {field}.{context} is missing fields: "
                    f"{', '.join(missing)}"
                )
            if unknown:
                raise ValueError(
                    f"Policy {policy_id} field {field}.{context} contains unknown fields: "
                    f"{', '.join(unknown)}"
                )
            _validate_condition_field(
                policy_id,
                f"{field}.{context}.forbidden_tiers",
                "tier_list",
                limits["forbidden_tiers"],
            )
            _validate_condition_field(
                policy_id,
                f"{field}.{context}.forbidden_tools",
                "string_list",
                limits["forbidden_tools"],
            )


class PolicyDefinition(BaseModel):
    """Validated representation of one declarative policy."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    owasp_category: str = Field(min_length=1)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    description: str = ""
    rule_type: str = Field(min_length=1)
    condition: dict[str, Any]
    failure_action: Literal["BLOCK_PR", "WARN"]
    remediation: str = ""

    @field_validator("rule_type")
    @classmethod
    def validate_rule_type(cls, value: str) -> str:
        if value not in SUPPORTED_RULE_TYPES:
            supported = ", ".join(sorted(SUPPORTED_RULE_TYPES))
            raise ValueError(f"Unsupported rule_type '{value}'. Expected one of: {supported}")
        return value

    @model_validator(mode="after")
    def validate_condition_shape(self) -> PolicyDefinition:
        if self.id.startswith("POL-ASI"):
            id_category = self.id.split("-", maxsplit=2)[1] if self.id.count("-") >= 2 else ""
            raw_cat = self.owasp_category.split(":", maxsplit=1)[0].strip()
            declared_category = raw_cat.split("-", maxsplit=1)[0].strip()
            if declared_category != id_category:
                raise ValueError(
                    f"Policy {self.id} owasp_category {declared_category!r} does not match "
                    f"id category {id_category!r}"
                )

            expected_prefixes = RULE_ID_PREFIXES[self.rule_type]
            if not self.id.startswith(expected_prefixes):
                expected = " or ".join(expected_prefixes)
                raise ValueError(
                    f"Policy {self.id} does not match rule_type {self.rule_type}; "
                    f"expected id prefix {expected}"
                )

        required = REQUIRED_CONDITION_FIELDS[self.rule_type]
        missing = sorted(required - self.condition.keys())
        if missing:
            raise ValueError(f"Policy {self.id} is missing condition fields: {', '.join(missing)}")

        field_types = CONDITION_FIELD_TYPES[self.rule_type]
        unknown = sorted(self.condition.keys() - field_types.keys())
        if unknown:
            raise ValueError(
                f"Policy {self.id} contains unknown condition fields for {self.rule_type}: "
                f"{', '.join(unknown)}"
            )

        for field, value in self.condition.items():
            _validate_condition_field(self.id, field, field_types[field], value)

        if (
            self.rule_type == "toxic_flow"
            and not self.condition.get("sink_tiers")
            and not self.condition.get("sink_tools")
        ):
            raise ValueError(
                f"Policy {self.id} must declare at least one entry in sink_tiers or sink_tools"
            )

        if self.rule_type == "trace_expression":
            from secagent.engine.rules.trace_expression import compile_trace_expression

            seq = self.condition.get("sequence")
            if seq is not None:
                if len(seq) != 2:
                    raise ValueError(
                        f"Policy {self.id} trace_expression sequence must contain exactly 2 variables"
                    )
                s0, s1 = str(seq[0]), str(seq[1])
                if not (s0.isidentifier() and s1.isidentifier()):
                    raise ValueError(
                        f"Policy {self.id} trace_expression sequence variables must be valid identifiers"
                    )
                if s0 == s1 or s0 in ("trace", "index") or s1 in ("trace", "index"):
                    raise ValueError(
                        f"Policy {self.id} trace_expression sequence variables must be distinct and non-reserved"
                    )
                allowed_vars: tuple[str, ...] = (s0, s1, "trace")
            else:
                allowed_vars = ("span", "trace", "index")
            compile_trace_expression(str(self.condition["expression"]), allowed_vars=allowed_vars)

        pattern_fields = {
            "goal_hijack": "injection_patterns",
            "toxic_flow": "taint_patterns",
            "parameter_regex_blocklist": "regex_patterns",
            "network_egress_allowlist": "forbidden_destination_patterns",
        }
        pattern_field = pattern_fields.get(self.rule_type)
        if pattern_field:
            from secagent.engine.rules.trace_expression import validate_regex_safety

            patterns = self.condition.get(pattern_field, [])
            for pattern in patterns:
                try:
                    validate_regex_safety(pattern, context=f"Policy {self.id} ({pattern_field})")
                except ValueError as exc:
                    raise ValueError(
                        f"Policy {self.id} contains invalid regex in {pattern_field}: {exc}"
                    ) from exc

        return self


class ToolPoisoningConfig(BaseModel):
    """Optional YAML configuration for static ASI04 tool-definition scanning."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    extra_patterns: dict[str, str] = Field(default_factory=dict)

    @field_validator("extra_patterns")
    @classmethod
    def validate_extra_patterns(cls, value: dict[str, str]) -> dict[str, str]:
        from secagent.engine.rules.trace_expression import validate_regex_safety

        for label, pattern in value.items():
            if not str(pattern).strip():
                raise ValueError(f"tool_poisoning pattern '{label}' must not be empty")
            try:
                validate_regex_safety(pattern, context=f"tool_poisoning '{label}'")
            except ValueError as exc:
                raise ValueError(f"tool_poisoning pattern '{label}' is invalid: {exc}") from exc
        return value


class PolicyRuleset(BaseModel):
    """Top-level policy bundle loaded from ``security_rules.yaml``."""

    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1)
    description: str = ""
    tool_tier_overrides: dict[str, str] = Field(default_factory=dict)
    tool_poisoning: ToolPoisoningConfig | None = None
    policies: list[PolicyDefinition] = Field(min_length=1)

    @field_validator("tool_tier_overrides")
    @classmethod
    def validate_tool_tier_overrides(cls, value: dict[str, str]) -> dict[str, str]:
        invalid = sorted({tier for tier in value.values() if tier not in PERMISSION_TIERS})
        if invalid:
            allowed = ", ".join(sorted(PERMISSION_TIERS))
            raise ValueError(
                f"tool_tier_overrides contains invalid permission tiers: {', '.join(invalid)}; "
                f"expected one of: {allowed}"
            )
        return value

    @model_validator(mode="after")
    def validate_unique_policy_ids(self) -> PolicyRuleset:
        policy_ids = [policy.id for policy in self.policies]
        duplicates = sorted({item for item in policy_ids if policy_ids.count(item) > 1})
        if duplicates:
            raise ValueError(f"Duplicate policy ids: {', '.join(duplicates)}")
        return self


class PolicyLoader:
    """Load and validate a declarative SecAgent policy bundle."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path: Traversable = Path(path) if path is not None else _default_policy_source()

    def load(self) -> PolicyRuleset:
        try:
            if not self.path.is_file():
                raise FileNotFoundError(f"Policy file does not exist: {self.path}")

            with self.path.open(encoding="utf-8") as handle:
                raw_text = handle.read(MAX_POLICY_BYTES + 1)
            if len(raw_text.encode("utf-8")) > MAX_POLICY_BYTES:
                raise ValueError(f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes")
            raw = _load_yaml_bounded(raw_text)

            if not isinstance(raw, dict):
                raise ValueError("Policy file must contain a YAML mapping")

            return PolicyRuleset.model_validate(raw)
        except (OSError, ValueError, yaml.YAMLError, ValidationError) as exc:
            raise PolicyLoadError(self.path, str(exc)) from exc
