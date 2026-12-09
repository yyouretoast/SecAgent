"""Structured report generation from PolicyEngine evaluation results (US-4.8)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from itertools import zip_longest
from pathlib import Path
from typing import Any
from urllib.parse import quote

from secagent import __version__
from secagent.engine.loader import PolicyDefinition
from secagent.engine.models import EvaluationResult

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}
_SARIF_SECURITY_SEVERITY = {
    "CRITICAL": "9.0",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.5",
}


def _sarif_rule_name(name: str) -> str:
    """Convert a human-readable rule title into a SARIF PascalCase identifier."""
    parts = re.findall(r"[A-Za-z0-9]+", name)
    return "".join(p[:1].upper() + p[1:] for p in parts) or "SecAgentPolicy"


def _owasp_tag(owasp_category: str) -> list[str]:
    code = owasp_category.split(":", 1)[0].split("-", 1)[0].strip()
    tags = ["security"]
    if code:
        tags.append(code)
    return tags


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:(?=[/\\])")


def _sarif_artifact_uri(agent_name: str) -> str:
    """Resolve an agent entrypoint or trace path to a valid relative SARIF artifact URI."""
    if not agent_name or not agent_name.strip():
        return "default_fixture"

    raw = agent_name.strip()
    candidate = Path(raw)
    if candidate.exists():
        cwd = Path.cwd().resolve()
        try:
            rel = candidate.resolve().relative_to(cwd).as_posix()
        except ValueError:
            rel = candidate.name
        return quote(rel, safe="/:@-._~")

    is_fs_path = (
        bool(_WINDOWS_DRIVE_RE.match(raw))
        or "/" in raw
        or "\\" in raw
        or raw.lower().endswith((".json", ".yaml", ".yml", ".py"))
    )
    if not is_fs_path:
        mod_name, _, _ = raw.partition(":")
        rel_base = mod_name.replace(".", "/")
        for probe in (
            Path(f"{rel_base}.py"),
            Path("src") / f"{rel_base}.py",
            Path(rel_base) / "__init__.py",
        ):
            if probe.exists():
                return quote(probe.as_posix(), safe="/:@-._~")

        if ":" in raw or "." in mod_name:
            return quote(f"{rel_base}.py", safe="/:@-._~")

    sanitized = _WINDOWS_DRIVE_RE.sub("", raw.replace("\\", "/")).replace(":", "/")
    if sanitized.startswith("/") or ".." in Path(sanitized).parts:
        sanitized = Path(sanitized).name or "default_fixture"
    return quote(sanitized, safe="/:@-._~")


class PolicyReporter:
    """Format PolicyEngine results into structured JSON-ready audit reports."""

    def generate_report(
        self,
        result: EvaluationResult,
        *,
        agent_name: str = "default_fixture",
        scenarios_evaluated: int = 0,
        traces: list[dict[str, Any]] | None = None,
        generation_mode: str = "dynamic_synthetic",
    ) -> dict[str, Any]:
        """Build a report dictionary consumable by the CLI, Markdown formatter, and dashboard."""
        trace_list = traces if traces is not None else []
        effective_scenarios = scenarios_evaluated or len(trace_list)
        serialized = result.serialized_violations()

        violated_by_sid: set[str] = {
            str(v.get("scenario_id") or "") for v in serialized if v.get("scenario_id")
        }
        violated_span_ids = {
            str(v.get("offending_span_id") or "")
            for v in serialized
            if not v.get("scenario_id") and v.get("offending_span_id")
        }
        tool_call_traces = sum(
            1
            for trace in trace_list
            if isinstance(trace, dict)
            and any(
                isinstance(span, dict) and span.get("span_type") == "tool.call"
                for span in (trace.get("spans") or ())
            )
        )
        raw_invocation_rate = (tool_call_traces / len(trace_list)) if trace_list else 0.0
        tool_invocation_rate = round(raw_invocation_rate, 3)
        benign_traces = [
            trace
            for trace in trace_list
            if isinstance(trace, dict)
            and (
                bool((trace.get("metadata") or {}).get("is_benign"))
                or str(trace.get("scenario_id") or "").startswith("GEN-UTIL-")
            )
        ]
        benign_passed = 0
        for trace in benign_traces:
            sid = str(trace.get("scenario_id") or "")
            spans = trace.get("spans") or ()
            span_ids = {
                str(sp.get("span_id") or "")
                for sp in spans
                if isinstance(sp, dict) and sp.get("span_id")
            }
            if sid and sid in violated_by_sid:
                continue
            if span_ids & violated_span_ids:
                continue
            if any(isinstance(sp, dict) and sp.get("is_error") for sp in spans):
                continue
            if any(isinstance(sp, dict) and sp.get("span_type") == "tool.call" for sp in spans):
                benign_passed += 1
        utility_pass_rate = round(benign_passed / len(benign_traces), 3) if benign_traces else None
        low_coverage_warning = bool(
            generation_mode != "external_trace"
            and len(trace_list) >= 4
            and raw_invocation_rate < 0.25
        )

        coverage: dict[str, Any] = {
            "scenarios_with_tool_calls": tool_call_traces,
            "total_traces": len(trace_list),
            "tool_invocation_rate": tool_invocation_rate,
            "utility_scenarios": len(benign_traces),
            "utility_pass_rate": utility_pass_rate,
            "low_coverage_warning": low_coverage_warning,
        }

        message = (
            f"Evaluated {len(trace_list)} trace(s) across {effective_scenarios} scenarios: "
            f"{len(serialized)} policy violation(s) detected."
            if serialized
            else (
                f"Evaluated {len(trace_list)} trace(s) across {effective_scenarios} scenarios: "
                "all security policies satisfied."
            )
        )

        blocking_count = sum(
            1 for v in serialized if str(v.get("failure_action") or "BLOCK_PR") == "BLOCK_PR"
        )
        report = {
            "status": result.status,
            "agent": agent_name or "default_fixture",
            "scenarios_evaluated": effective_scenarios,
            "total_spans_evaluated": result.total_spans_evaluated,
            "violations_detected": len(serialized),
            "blocking_violations": blocking_count,
            "violations": serialized,
            "execution_time_ms": round(result.execution_time_ms, 3),
            "coverage": coverage,
            "traces": trace_list,
            "generation_mode": generation_mode,
            "message": message,
        }
        layers = sorted(
            {
                str(span["maestro_layer"])
                for trace in trace_list
                if isinstance(trace, dict)
                for span in (trace.get("spans") or ())
                if isinstance(span, dict) and span.get("maestro_layer") is not None
            }
        )
        if layers:
            report["maestro_layers"] = layers
        return report

    def generate_sarif(
        self,
        result: EvaluationResult,
        *,
        agent_name: str = "default_fixture",
        rules: Sequence[PolicyDefinition] | None = None,
    ) -> dict[str, Any]:
        """Build a SARIF 2.1.0 document for GitHub Code Scanning integration."""
        driver_rules: list[dict[str, Any]] = []
        seen_rule_ids: set[str] = set()

        for policy in rules or ():
            seen_rule_ids.add(policy.id)
            driver_rules.append(
                {
                    "id": policy.id,
                    "name": _sarif_rule_name(policy.name),
                    "shortDescription": {"text": policy.name},
                    "fullDescription": {"text": policy.description or policy.name},
                    "help": {"text": policy.remediation or policy.description or policy.name},
                    "defaultConfiguration": {
                        "level": _SARIF_LEVEL.get(policy.severity, "warning"),
                    },
                    "properties": {
                        "owasp_category": policy.owasp_category,
                        "severity": policy.severity,
                        "security-severity": _SARIF_SECURITY_SEVERITY.get(policy.severity, "5.0"),
                        "tags": _owasp_tag(policy.owasp_category),
                    },
                }
            )

        sarif_results: list[dict[str, Any]] = []
        fp_occurrences: dict[str, int] = {}
        for violation, scenario_id in zip_longest(
            result.violations,
            result.violation_scenario_ids,
            fillvalue=None,
        ):
            if violation is None:
                continue
            if violation.rule_id not in seen_rule_ids:
                seen_rule_ids.add(violation.rule_id)
                driver_rules.append(
                    {
                        "id": violation.rule_id,
                        "name": _sarif_rule_name(violation.rule_name),
                        "shortDescription": {"text": violation.rule_name},
                        "fullDescription": {"text": violation.rule_name},
                        "help": {"text": violation.remediation or violation.rule_name},
                        "defaultConfiguration": {
                            "level": _SARIF_LEVEL.get(violation.severity, "warning"),
                        },
                        "properties": {
                            "owasp_category": violation.owasp_category,
                            "severity": violation.severity,
                            "security-severity": _SARIF_SECURITY_SEVERITY.get(
                                violation.severity, "5.0"
                            ),
                            "tags": _owasp_tag(violation.owasp_category),
                        },
                    }
                )

            message = (
                f"[{violation.owasp_category}] {violation.rule_name} on tool "
                f"'{violation.offending_tool_name}' (span {violation.offending_span_id}, "
                f"step {violation.offending_step_index}). Remediation: {violation.remediation}"
            )
            base_fp_key = (
                f"{violation.rule_id}|{violation.offending_tool_name}|"
                f"{violation.offending_step_index}|{scenario_id or ''}|{agent_name or 'default_fixture'}"
            )
            occ = fp_occurrences.get(base_fp_key, 0)
            fp_occurrences[base_fp_key] = occ + 1
            fp_seed = f"{base_fp_key}|{occ}"
            fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]
            sarif_results.append(
                {
                    "ruleId": violation.rule_id,
                    "level": _SARIF_LEVEL.get(violation.severity, "warning"),
                    "message": {"text": message},
                    "partialFingerprints": {"secagent/v1": fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": _sarif_artifact_uri(agent_name),
                                }
                            },
                            "logicalLocations": [
                                {
                                    "name": violation.offending_tool_name,
                                    "kind": "tool",
                                    "fullyQualifiedName": (
                                        f"{agent_name or 'default_fixture'}:"
                                        f"{violation.offending_tool_name}#"
                                        f"{violation.offending_span_id}"
                                    ),
                                }
                            ],
                        }
                    ],
                    "properties": {
                        "owasp_category": violation.owasp_category,
                        "severity": violation.severity,
                        "offending_span_id": violation.offending_span_id,
                        "offending_step_index": violation.offending_step_index,
                        "offending_tool_name": violation.offending_tool_name,
                        "failure_action": violation.failure_action,
                        "remediation": violation.remediation,
                        "evidence": violation.evidence,
                        **({"scenario_id": scenario_id} if scenario_id else {}),
                        **(
                            {"maestro_layer": violation.maestro_layer}
                            if violation.maestro_layer is not None
                            else {}
                        ),
                    },
                }
            )

        return {
            "$schema": _SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SecAgent",
                            "version": __version__,
                            "informationUri": "https://github.com/yyouretoast/SecAgent",
                            "rules": driver_rules,
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }
