"""Redact, validate, and serialize trace documents."""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema

from secagent.telemetry.redactor import PIIRedactor

_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def _build_format_checker() -> jsonschema.FormatChecker:
    checker = jsonschema.FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_rfc3339_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _RFC3339_RE.match(value):
            raise ValueError(f"{value!r} is not a valid RFC 3339 date-time")
        datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
        return True

    return checker


class TraceExporter:
    """Validate trace documents against the repository's frozen JSON schema."""

    def __init__(self, schema_path: str | Path | None = None) -> None:
        schema_source: Any
        if schema_path:
            schema_source = Path(schema_path)
        else:
            repository_schema = (
                Path(__file__).resolve().parents[3] / "schemas" / "trace_event.schema.json"
            )
            schema_source = (
                repository_schema
                if repository_schema.exists()
                else resources.files("secagent").joinpath("schemas/trace_event.schema.json")
            )
        self.schema_path = schema_source
        with schema_source.open("r", encoding="utf-8") as handle:
            self.schema = json.load(handle)
        jsonschema.Draft202012Validator.check_schema(self.schema)

    @staticmethod
    def redact(trace: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(trace, dict):
            return trace
        document = copy.deepcopy(trace)
        if "metadata" in document:
            document["metadata"] = PIIRedactor.scrub_container(document["metadata"])
        spans = document.get("spans")
        if isinstance(spans, list):
            for span in spans:
                if not isinstance(span, dict):
                    continue
                for field in ("input_parameters", "output_result", "error_message", "attributes"):
                    if field in span:
                        span[field] = PIIRedactor.scrub_container(span[field])
        return document

    def validate(self, trace: dict[str, Any]) -> dict[str, Any]:
        document = self.redact(trace)
        validator = jsonschema.Draft202012Validator(
            self.schema,
            format_checker=_build_format_checker(),
        )
        errors = sorted(validator.iter_errors(document), key=lambda error: str(list(error.path)))
        if errors:
            messages = "; ".join(error.message for error in errors)
            raise jsonschema.ValidationError(messages)
        return document

    def export(self, trace: dict[str, Any], output_path: str | Path) -> dict[str, Any]:
        document = self.validate(trace)
        destination = Path(output_path)
        destination.write_text(json.dumps(document, indent=2), encoding="utf-8")
        return document
