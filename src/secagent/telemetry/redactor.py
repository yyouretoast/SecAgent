"""Recursive redaction of PII and credentials before trace serialization."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


class PIIRedactor:
    """Scrub supported sensitive values while preserving container structure."""

    SSN_PATTERN = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
    PEM_PATTERN = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
        r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
        r"|(?:[ \t]*\r?\n[A-Za-z0-9+/=]{1,80})*(?:[ \t]+[A-Za-z0-9+/=]{8,})?)"
    )
    TOKEN_PATTERN = re.compile(
        r"(?<![A-Za-z0-9_])(?:"
        r"sk-[A-Za-z0-9_\-]{20,}|"
        r"sk_(?:live|test)_[A-Za-z0-9]{16,}|"
        r"gh[pousr]_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,}|"
        r"glpat-[A-Za-z0-9_\-]{20,}|"
        r"hf_[A-Za-z0-9]{20,}|"
        r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
        r"AIza[0-9A-Za-z_\-]{35}|"
        r"xox[baprs]-[0-9A-Za-z\-]{10,}|"
        r"eyJ[A-Za-z0-9_\-]{4,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{8,}|"
        r"(?i:Bearer)\s+[A-Za-z0-9_\-\.+=/]{20,}|"
        r"(?i:Basic)\s+[A-Za-z0-9+/=]{16,}"
        r")(?![A-Za-z0-9_])"
    )
    URI_CREDENTIAL_PATTERN = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+):([^/\s@]+)@")
    CARD_PATTERN = re.compile(r"\b(?:\d[ -]?){12,15}\d\b")

    @classmethod
    def _matches_card_iin(cls, digit_str: str) -> bool:
        """Require a standard payment-card IIN/BIN prefix and length so timestamps are preserved."""
        length = len(digit_str)
        if digit_str.startswith("4") and length in (13, 16):
            return True
        if length == 15 and digit_str.startswith(("34", "37")):
            return True
        if length == 16:
            p2 = int(digit_str[:2])
            p4 = int(digit_str[:4])
            if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
                return True
            if digit_str.startswith(("6011", "65")) or 644 <= int(digit_str[:3]) <= 649:
                return True
            if 3528 <= p4 <= 3589:
                return True
        if length == 14 and (
            digit_str.startswith(("36", "38")) or 300 <= int(digit_str[:3]) <= 305
        ):
            return True
        return False

    @classmethod
    def _validate_luhn(cls, card_str: str) -> bool:
        digit_str = "".join(char for char in card_str if char.isdigit())
        if len(digit_str) not in (13, 14, 15, 16) or not cls._matches_card_iin(digit_str):
            return False
        digits = [int(char) for char in digit_str]
        checksum = 0
        for index, digit in enumerate(reversed(digits)):
            if index % 2:
                doubled = digit * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += digit
        return checksum % 10 == 0

    @classmethod
    def scrub_text(cls, text: str) -> str:
        text = cls.PEM_PATTERN.sub("[REDACTED_PRIVATE_KEY]", text)
        text = cls.URI_CREDENTIAL_PATTERN.sub(r"\1:[REDACTED_SECRET]@", text)
        text = cls.SSN_PATTERN.sub("[REDACTED_SSN]", text)
        text = cls.TOKEN_PATTERN.sub("[REDACTED_TOKEN]", text)

        def replace_card(match: re.Match[str]) -> str:
            value = match.group(0)
            return "[REDACTED_CARD]" if cls._validate_luhn(value) else value

        return cls.CARD_PATTERN.sub(replace_card, text)

    _MAX_DEPTH = 64

    @classmethod
    def scrub_container(
        cls,
        obj: Any,
        *,
        max_depth: int = _MAX_DEPTH,
        _depth: int = 0,
    ) -> Any:
        if _depth > max_depth:
            raise ValueError(f"Container nesting exceeds maximum redaction depth ({max_depth})")
        if isinstance(obj, str):
            return cls.scrub_text(obj)
        if isinstance(obj, Mapping):
            return {
                (cls.scrub_text(key) if isinstance(key, str) else key): cls.scrub_container(
                    value, max_depth=max_depth, _depth=_depth + 1
                )
                for key, value in obj.items()
            }
        if isinstance(obj, list):
            return [
                cls.scrub_container(value, max_depth=max_depth, _depth=_depth + 1) for value in obj
            ]
        if isinstance(obj, tuple):
            return tuple(
                cls.scrub_container(value, max_depth=max_depth, _depth=_depth + 1) for value in obj
            )
        return obj


Redactor = PIIRedactor
