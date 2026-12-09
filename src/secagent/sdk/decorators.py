import functools
import inspect
from collections.abc import Callable
from typing import Any, Literal, ParamSpec, TypeVar, get_args, overload

PermissionTier = Literal["pure", "read", "write", "pay", "admin", "net"]
VALID_TIERS: tuple[str, ...] = get_args(PermissionTier)

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _set_tier_attr(obj: Any, tier: str) -> None:
    try:
        setattr(obj, "_secagent_permission_tier", tier)
    except Exception:
        try:
            object.__setattr__(obj, "_secagent_permission_tier", tier)
        except Exception:
            pass


def _is_async_target(func: Any) -> bool:
    if inspect.iscoroutinefunction(func):
        return True
    call_attr = getattr(func, "__call__", None)
    return bool(callable(call_attr) and inspect.iscoroutinefunction(call_attr))


def permission(tier: PermissionTier) -> Callable[[Callable[_P, _R]], Callable[_P, _R]]:
    """Universal SecAgent tool decorator specifying execution privilege tier.

    Applied to any tool in any LangGraph agent (DevOps, Finance, Support, Data).
    Works on regular functions, async functions, callable objects, and LangChain tools.

    Args:
        tier: One of 'pure', 'read', 'write', 'pay', 'admin', 'net'.
    """
    if tier not in VALID_TIERS:
        raise ValueError(
            f"Invalid permission tier {tier!r}. Expected one of: {', '.join(VALID_TIERS)}"
        )

    @overload
    def decorator(func: Callable[_P, _R]) -> Callable[_P, _R]: ...

    @overload
    def decorator(func: Any) -> Any: ...

    def decorator(func: Any) -> Any:
        # Preserve LangChain StructuredTool / BaseTool objects and their metadata.
        if hasattr(func, "name") and not inspect.isfunction(func):
            _set_tier_attr(func, tier)

            inner_func = getattr(func, "func", None)
            if inner_func is not None:
                _set_tier_attr(inner_func, tier)

            inner_coro = getattr(func, "coroutine", None)
            if inner_coro is not None:
                _set_tier_attr(inner_coro, tier)

            return func

        _set_tier_attr(func, tier)

        if _is_async_target(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                return await func(*args, **kwargs)

            wrapper: Any = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        _set_tier_attr(wrapper, tier)
        return wrapper

    return decorator
