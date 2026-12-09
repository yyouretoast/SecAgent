"""Pure conversion from Student 1 topology/tool metadata to MAESTRO input."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from secagent.harness.topology import BOUNDARY_NODES, TopologyProfile
from secagent.maestro.models import MaestroAgent, MaestroEdge, MaestroRequest, MaestroTool


def _value(tool: Any, key: str, default: Any = None) -> Any:
    if isinstance(tool, Mapping):
        return tool.get(key, default)
    return getattr(tool, key, default)


def _tool_model(tool: Any) -> MaestroTool:
    name = str(_value(tool, "name", "unknown_tool"))
    parameters = _value(tool, "parameters", {})
    parameter_metadata = _value(tool, "parameter_metadata", {})
    return MaestroTool(
        name=name,
        description=str(_value(tool, "description", "") or ""),
        permission_tier=str(_value(tool, "permission_tier", "read") or "read"),
        parameters=dict(parameters) if isinstance(parameters, Mapping) else {},
        parameter_metadata=(
            {str(key): dict(value) for key, value in parameter_metadata.items()}
            if isinstance(parameter_metadata, Mapping)
            and all(isinstance(value, Mapping) for value in parameter_metadata.values())
            else {}
        ),
    )


def build_maestro_request(
    profile: TopologyProfile,
    tools: Iterable[Any] = (),
) -> MaestroRequest:
    """Build a deterministic MAESTRO request without model or network access.

    ``tools`` accepts the existing ``ToolMetadata`` objects, dictionaries, or
    compatible objects exposed by the harness.  The adapter intentionally
    consumes ``TopologyProfile`` rather than inspecting a graph again, keeping
    topology ownership in Student 1's harness subsystem.
    """

    agent_names = tuple(dict.fromkeys((*profile.agent_nodes, *profile.supervisors)))
    agents = tuple(
        MaestroAgent(
            name=name,
            role=(
                "supervisor"
                if name in profile.supervisors
                else "worker"
                if profile.is_multi_agent
                else "agent"
            ),
        )
        for name in agent_names
    )
    edges = tuple(
        [
            *(
                MaestroEdge(source=source, target=target, kind="delegation")
                for source, target in profile.delegations
            ),
            *(
                MaestroEdge(source=source, target=target, kind="handoff")
                for source, target in profile.handoffs
            ),
        ]
    )
    tool_models = tuple(_tool_model(tool) for tool in tools)

    return MaestroRequest(
        topology_kind=profile.kind,
        inspectable=profile.inspectable,
        signals=profile.signals,
        agents=agents,
        edges=edges,
        boundaries=BOUNDARY_NODES,
        tools=tool_models,
        shared_tools=profile.shared_tools,
        shared_memory="shared_memory" in profile.signals,
    )


__all__ = ["build_maestro_request"]
