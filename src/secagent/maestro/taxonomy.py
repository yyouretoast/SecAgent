"""CSA MAESTRO's seven architectural layers.

Layer identifiers are kept as a closed type because they are part of the
serialized threat-model contract.  The human-readable names are from the CSA
MAESTRO taxonomy; this package is a native Python adaptation, not a fork.
"""

from __future__ import annotations

from typing import Literal, cast

MaestroLayer = Literal["L1", "L2", "L3", "L4", "L5", "L6", "L7"]
MaestroAgenticFactor = Literal[
    "non_determinism",
    "autonomy",
    "agent_identity_management",
    "agent_to_agent_communication",
    "no_trust_boundary",
]

MAESTRO_LAYERS: tuple[MaestroLayer, ...] = ("L1", "L2", "L3", "L4", "L5", "L6", "L7")
MAESTRO_LAYER_NAMES: dict[MaestroLayer, str] = {
    "L1": "Foundation Models",
    "L2": "Data Operations",
    "L3": "Agent Frameworks",
    "L4": "Deployment and Infrastructure",
    "L5": "Evaluation and Observability",
    "L6": "Security and Compliance",
    "L7": "Agent Ecosystem",
}

# The published playbook names four agentic risk factors.  SecAgent also
# freezes implicit/absent trust boundaries as a fifth analysis lens because
# the MAESTRO analyzer treats them as a distinct source of agentic risk.
MAESTRO_AGENTIC_FACTORS: tuple[MaestroAgenticFactor, ...] = (
    "non_determinism",
    "autonomy",
    "agent_identity_management",
    "agent_to_agent_communication",
    "no_trust_boundary",
)


def validate_layer(value: str) -> MaestroLayer:
    """Validate and return one of the official ``L1``-``L7`` identifiers."""

    if value not in MAESTRO_LAYERS:
        allowed = ", ".join(MAESTRO_LAYERS)
        raise ValueError(f"Invalid MAESTRO layer {value!r}; expected one of: {allowed}")
    return cast(MaestroLayer, value)


def layer_name(value: str) -> str:
    """Return the official human-readable name for a MAESTRO layer."""

    return MAESTRO_LAYER_NAMES[validate_layer(value)]


__all__ = [
    "MAESTRO_AGENTIC_FACTORS",
    "MAESTRO_LAYERS",
    "MAESTRO_LAYER_NAMES",
    "MaestroAgenticFactor",
    "MaestroLayer",
    "layer_name",
    "validate_layer",
]
