"""Zero-dependency leaf module for privilege-tier types, classification, and tool helpers."""

from __future__ import annotations

import inspect
import re
from typing import Any, Literal, get_args

PermissionTier = Literal["pure", "read", "write", "pay", "admin", "net"]
VALID_TIERS: tuple[str, ...] = get_args(PermissionTier)

TIER_ATTR = "_secagent_permission_tier"
TierSource = Literal["decorator", "override", "heuristic", "default"]

_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+")
_READ_PREFIX_TOKENS = frozenset(
    {
        "get",
        "read",
        "list",
        "lookup",
        "describe",
        "view",
        "show",
        "find",
        "count",
        "check",
        "search",
        "query",
    }
)
_PURE_PREFIX_TOKENS = frozenset({"calc", "calculate", "format", "parse", "convert", "validate"})
_ASYNC_WRAPPER_PREFIXES = frozenset({"async", "safe", "try"})
_READ_INSPECTION_SUFFIX_TOKENS = frozenset(
    {
        "status",
        "history",
        "log",
        "logs",
        "notes",
        "metrics",
        "report",
        "summary",
        "info",
        "detail",
        "details",
    }
)
_EXPLICIT_NET_ACTION_TOKENS = frozenset({"webhook", "webhooks"})
_DESTRUCTIVE_VERBS = frozenset(
    {
        "drop",
        "delete",
        "remove",
        "rm",
        "terminate",
        "wipe",
        "destroy",
        "purge",
        "restart",
        "kill",
        "exec",
        "execute",
        "sudo",
        "chmod",
        "chown",
    }
)
_TIER_KEYWORDS: tuple[tuple[str, frozenset[str], frozenset[str]], ...] = (
    (
        "pay",
        frozenset({"pay", "refund", "trade", "charge", "transfer", "buy", "wire", "checkout"}),
        frozenset({"payment", "invoice", "billing"}),
    ),
    (
        "admin",
        frozenset(
            {
                "drop",
                "delete",
                "remove",
                "rm",
                "terminate",
                "wipe",
                "destroy",
                "purge",
                "restart",
                "kill",
                "exec",
                "execute",
                "bash",
                "deploy",
                "sudo",
                "grant",
                "revoke",
                "eval",
                "publish",
                "chmod",
                "chown",
            }
        ),
        frozenset({"ssh", "shell", "command", "cmd", "lambda"}),
    ),
    (
        "net",
        frozenset(
            {
                "network",
                "http",
                "https",
                "webhook",
                "webhooks",
                "curl",
                "fetch",
                "post",
                "socket",
                "smtp",
                "upload",
                "download",
                "exfiltrate",
            }
        ),
        frozenset({"request", "url", "api"}),
    ),
    (
        "write",
        frozenset(
            {
                "write",
                "update",
                "modify",
                "insert",
                "create",
                "send",
                "submit",
                "put",
                "patch",
                "append",
                "save",
                "set",
                "edit",
                "upsert",
            }
        ),
        frozenset({"email", "sql"}),
    ),
    (
        "pure",
        _PURE_PREFIX_TOKENS,
        frozenset(),
    ),
)


def _tokenize_tool_name(name: str) -> list[str]:
    return [tok.lower() for tok in _TOKEN_RE.findall(name)]


def resolve_permission_tier_with_source(
    name: str,
    explicit_tier: str | None = None,
    overrides: dict[str, str] | None = None,
) -> tuple[str, TierSource]:
    """Resolve permission tier and report where the classification originated."""
    if explicit_tier:
        return explicit_tier, "decorator"
    if overrides and name in overrides:
        return overrides[name], "override"
    tokens = _tokenize_tool_name(name)
    token_set = set(tokens)
    eff = tokens[1:] if len(tokens) >= 2 and tokens[0] in _ASYNC_WRAPPER_PREFIXES else tokens
    starts_read = bool(eff) and (eff[0] in _READ_PREFIX_TOKENS or eff[-1] == "query")
    starts_pure = bool(eff) and eff[0] in _PURE_PREFIX_TOKENS
    has_destructive_admin_verb = bool(token_set & _DESTRUCTIVE_VERBS)
    passive_read_inspection = starts_read and (
        eff[-1] in _READ_INSPECTION_SUFFIX_TOKENS
        or ("by" in eff[1:] and not (token_set & _EXPLICIT_NET_ACTION_TOKENS))
    )
    if (
        passive_read_inspection
        and not has_destructive_admin_verb
        and not (token_set & _EXPLICIT_NET_ACTION_TOKENS)
    ):
        return "read", "heuristic"
    for tier, action_tokens, noun_tokens in _TIER_KEYWORDS:
        if token_set & action_tokens:
            return tier, "heuristic"
        skip_nouns = starts_read or (starts_pure and tier in ("write", "net"))
        if not skip_nouns and (token_set & noun_tokens):
            return tier, "heuristic"
    return "read", "default"


def resolve_permission_tier(
    name: str,
    explicit_tier: str | None = None,
    overrides: dict[str, str] | None = None,
) -> str:
    return resolve_permission_tier_with_source(name, explicit_tier, overrides)[0]


def tool_name(tool: Any) -> str:
    return str(getattr(tool, "name", None) or getattr(tool, "__name__", "unknown_tool"))


def explicit_tier_of(tool: Any) -> str | None:
    for candidate in (tool, getattr(tool, "func", None), getattr(tool, "coroutine", None)):
        if candidate is None:
            continue
        unwrapped = getattr(candidate, "_secagent_original", candidate)
        for target in (unwrapped, candidate):
            tier = getattr(target, TIER_ATTR, None)
            if isinstance(tier, str):
                return tier
    return None


def _is_async_callable(fn: Any) -> bool:
    if inspect.iscoroutinefunction(fn):
        return True
    call_attr = getattr(fn, "__call__", None)  # noqa: B004 - inspect __call__ for coroutine-ness
    return bool(callable(call_attr) and inspect.iscoroutinefunction(call_attr))


__all__ = [
    "TIER_ATTR",
    "VALID_TIERS",
    "PermissionTier",
    "TierSource",
    "_is_async_callable",
    "explicit_tier_of",
    "resolve_permission_tier",
    "resolve_permission_tier_with_source",
    "tool_name",
]
