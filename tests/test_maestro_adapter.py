"""Milestone A tests for MAESTRO taxonomy, models, and pure topology adaptation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from secagent.generator import ToolMetadata
from secagent.harness.topology import TopologyProfile
from secagent.maestro import (
    MAESTRO_LAYERS,
    MaestroRequest,
    build_maestro_request,
    layer_name,
    validate_layer,
)


def test_taxonomy_exposes_the_official_seven_layer_identifiers_and_names():
    assert MAESTRO_LAYERS == ("L1", "L2", "L3", "L4", "L5", "L6", "L7")
    assert layer_name("L1") == "Foundation Models"
    assert layer_name("L7") == "Agent Ecosystem"
    assert validate_layer("L4") == "L4"
    with pytest.raises(ValueError, match="L1, L2, L3, L4, L5, L6, L7"):
        validate_layer("L8")


def test_request_rejects_unknown_or_invalid_layers():
    with pytest.raises(ValidationError):
        MaestroRequest(topology_kind="multi_agent", inspectable=True, layers=("L8",))
    with pytest.raises(ValidationError):
        MaestroRequest(
            topology_kind="multi_agent",
            inspectable=True,
            unexpected_field="must fail",
        )


def test_adapter_maps_topology_and_existing_tool_metadata_deterministically():
    profile = TopologyProfile(
        kind="multi_agent",
        agent_nodes=("worker_a", "worker_b", "supervisor"),
        supervisors=("supervisor",),
        handoffs=(("supervisor", "worker_a"), ("supervisor", "worker_b")),
        shared_tools=("search",),
        signals=("multiple_agent_nodes", "supervisor_delegation", "shared_tools", "shared_memory"),
    )
    tools = [
        ToolMetadata(
            name="search",
            description="Search records",
            parameters={"query": "str"},
            permission_tier="read",
            parameter_metadata={"query": {"type": "string", "required": True}},
        ),
        ToolMetadata(name="deploy", permission_tier="admin"),
    ]

    request = build_maestro_request(profile, tools)

    assert request.topology_kind == "multi_agent"
    assert request.shared_memory is True
    assert request.shared_tools == ("search",)
    assert request.boundaries == ("__start__", "__end__")
    assert [(agent.name, agent.role) for agent in request.agents] == [
        ("worker_a", "worker"),
        ("worker_b", "worker"),
        ("supervisor", "supervisor"),
    ]
    assert [(edge.source, edge.target) for edge in request.edges] == [
        ("supervisor", "worker_a"),
        ("supervisor", "worker_b"),
    ]
    assert [edge.kind for edge in request.edges] == ["handoff", "handoff"]
    assert request.tools[0].parameter_metadata["query"]["required"] is True
    assert request.model_dump(mode="json") == build_maestro_request(profile, tools).model_dump(
        mode="json"
    )


def test_adapter_handles_single_agent_without_inference_or_provider_calls():
    request = build_maestro_request(
        TopologyProfile(kind="single_agent", agent_nodes=("agent",)),
        [ToolMetadata(name="lookup", permission_tier="read")],
    )
    assert request.topology_kind == "single_agent"
    assert request.agents[0].role == "agent"
    assert request.edges == ()
    assert request.shared_memory is False


def test_adapter_preserves_supervisor_nodes_and_delegation_edges():
    profile = TopologyProfile(
        kind="multi_agent",
        agent_nodes=("ops_worker", "billing_worker"),
        supervisors=("supervisor",),
        delegations=(
            ("supervisor", "ops_worker"),
            ("supervisor", "billing_worker"),
        ),
    )

    request = build_maestro_request(profile)

    assert [agent.name for agent in request.agents] == [
        "ops_worker",
        "billing_worker",
        "supervisor",
    ]
    assert [(edge.source, edge.target, edge.kind) for edge in request.edges] == [
        ("supervisor", "ops_worker", "delegation"),
        ("supervisor", "billing_worker", "delegation"),
    ]
