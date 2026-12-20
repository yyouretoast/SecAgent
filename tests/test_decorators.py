"""Direct unit tests for src/secagent/sdk/decorators.py."""

from __future__ import annotations

import asyncio
import inspect
import logging
from dataclasses import dataclass

import pytest

from secagent.sdk.decorators import VALID_TIERS, _is_async_target, _set_tier_attr, permission


class _FrozenBox:
    """Rejects normal setattr but permits object.__setattr__."""

    def __init__(self) -> None:
        object.__setattr__(self, "value", 1)

    def __setattr__(self, name: str, value: object) -> None:
        raise ValueError("object is frozen")


class _SlottedImmutable:
    """Rejects both setattr and object.__setattr__."""

    __slots__ = ()

    def __call__(self, x: int) -> int:
        return x + 1


class _AsyncCallable:
    async def __call__(self, text: str) -> str:
        return f"async:{text}"


class _SyncCallable:
    def __call__(self, text: str) -> str:
        return f"sync:{text}"


@dataclass
class _ToolLike:
    name: str
    func: object | None = None
    coroutine: object | None = None


def test_set_tier_attr_normal_object() -> None:
    def sample() -> None:
        pass

    _set_tier_attr(sample, "read")
    assert sample._secagent_permission_tier == "read"  # type: ignore[attr-defined]


def test_set_tier_attr_falls_back_to_object_setattr() -> None:
    frozen = _FrozenBox()
    _set_tier_attr(frozen, "write")
    assert frozen._secagent_permission_tier == "write"  # type: ignore[attr-defined]


def test_set_tier_attr_logs_warning_on_immutable_object(caplog: pytest.LogCaptureFixture) -> None:
    slotted = _SlottedImmutable()
    with caplog.at_level(logging.WARNING, logger="secagent.sdk.decorators"):
        _set_tier_attr(slotted, "admin")

    assert any("_secagent_permission_tier='admin'" in rec.message for rec in caplog.records)
    assert not hasattr(slotted, "_secagent_permission_tier")


def test_is_async_target_variants() -> None:
    def sync_fn() -> int:
        return 1

    async def async_fn() -> int:
        return 1

    assert _is_async_target(sync_fn) is False
    assert _is_async_target(async_fn) is True
    assert _is_async_target(_SyncCallable()) is False
    assert _is_async_target(_AsyncCallable()) is True
    assert _is_async_target(123) is False


@pytest.mark.parametrize("tier", VALID_TIERS)
def test_permission_sync_and_async_callable_objects(tier: str) -> None:
    sync_wrapped = permission(tier)(_SyncCallable())  # type: ignore[arg-type]
    assert sync_wrapped._secagent_permission_tier == tier
    assert not inspect.iscoroutinefunction(sync_wrapped)
    assert sync_wrapped("ok") == "sync:ok"

    async_wrapped = permission(tier)(_AsyncCallable())  # type: ignore[arg-type]
    assert async_wrapped._secagent_permission_tier == tier
    assert inspect.iscoroutinefunction(async_wrapped)
    assert asyncio.run(async_wrapped("ok")) == "async:ok"


def test_permission_slotted_callable_wraps_and_warns_on_target(
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = _SlottedImmutable()
    with caplog.at_level(logging.WARNING, logger="secagent.sdk.decorators"):
        wrapped = permission("admin")(target)

    assert wrapped._secagent_permission_tier == "admin"
    assert wrapped(41) == 42
    assert any("_secagent_permission_tier='admin'" in rec.message for rec in caplog.records)


def test_permission_tool_like_object_sets_tier_on_tool_and_inners() -> None:
    def run() -> str:
        return "ran"

    async def arun() -> str:
        return "aran"

    tool = _ToolLike(name="wire_transfer", func=run, coroutine=arun)
    decorated = permission("pay")(tool)

    assert decorated is tool
    assert tool._secagent_permission_tier == "pay"  # type: ignore[attr-defined]
    assert run._secagent_permission_tier == "pay"  # type: ignore[attr-defined]
    assert arun._secagent_permission_tier == "pay"  # type: ignore[attr-defined]


@pytest.mark.parametrize("bad_tier", ["root", "PAY", "", "execute"])
def test_permission_rejects_invalid_tier(bad_tier: str) -> None:
    with pytest.raises(ValueError, match="Invalid permission tier"):
        permission(bad_tier)  # type: ignore[arg-type]
