# Team Implementation Playbook

| Field | Value |
| :--- | :--- |
| **Program** | Graduation Project Capstone (DEPI Agentic AI Track) |
| **Status** | **Delivered & Verified (`v0.1.1`)** |
| **Team** | 5 Engineers (4–6 hours/week each across 5 weeks) |
| **Deliverable** | Deterministic GitHub Action, CLI, MCP scanner, runtime SDK & local Streamlit dashboard |
| **Companion Docs** | [RFC-001](RFC-001-architecture.md) · [Implementation Plan](IMPLEMENTATION_PLAN.md) · [User Stories (116 pts)](USER_STORIES.md) · [Contributing](CONTRIBUTING.md) |

---

## 1. Delivered 5-Week Milestone Ledger

| Week | Milestone Focus | Status | Delivered Integration Gate |
| :--- | :--- | :---: | :--- |
| **Week 1** | Subsystem Scaffolding & Isolated Unit Logic | ✅ Complete | Harness timeouts, Pydantic schema fuzzer, OTel callbacks, rule evaluators, CLI wiring |
| **Week 2** | Integration Gate 1 (Harness + Telemetry) | ✅ Complete | Candidate runs emit redacted traces passing `Draft202012Validator` |
| **Week 3** | Integration Gate 2 (Engine + Generator) | ✅ Complete | Synthesized attacks run through `PolicyEngine`, exiting `1` on violating fixtures |
| **Week 4** | End-to-End Pipeline & Audit Dashboard | ✅ Complete | Composite [`action.yml`](../action.yml), sticky PR comments, SARIF 2.1.0 & Streamlit waterfall UI |
| **Week 5** | Hardening, Extensions & Defense Readiness | ✅ Complete | OTLP ingestion, `scan-mcp`, AST DSL, `--isolate`, `SecAgentGuardrail`, `v0.1.1` & live PR `#62` |

---

## 2. Work Breakdown Structure (WBS)

Each engineer owned a discrete subsystem behind typed, frozen contracts:

| Role | Scope | Stories (Pts) | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **Student 1** · Harness & SDK Lead | [`harness/`](../src/secagent/harness/), [`sdk/`](../src/secagent/sdk/), [`examples/`](../examples/) | [US-1.1](USER_STORIES.md#us-11-multi-strategy-dynamic-tool-introspection) – [US-1.5](USER_STORIES.md#us-15-reference-agent-fixtures-finance-devops-support) (26 pts) | Introspector, `@permission`, dry-run sandbox, `ExecutionHarness`, reference fixtures |
| **Student 2** · Generator Lead | [`generator/`](../src/secagent/generator/) | [US-3.1](USER_STORIES.md#us-31-7-category-owasp-attack-vector-synthesizer) – [US-3.3](USER_STORIES.md#us-33-deterministic-seeding--test-suite-caching) (16 pts) | 7-category synthesizer, `SchemaDirectedFuzzer`, AST-fingerprinted SHA-256 cache |
| **Student 3** · Telemetry Lead | [`telemetry/`](../src/secagent/telemetry/) | [US-2.1](USER_STORIES.md#us-21-opentelemetry-genai-callback-interceptor) – [US-2.4](USER_STORIES.md#us-24-trace-exporter--schema-draft-2020-12-validation) (18 pts) | Thread-safe OTel `gen_ai.*` callbacks, HITL normalizer, recursive PII redactor, schema validator |
| **Student 4** · Policy Engine Lead | [`engine/`](../src/secagent/engine/) | [US-4.1](USER_STORIES.md#us-41-policy-ruleset-loader--schema-validator) – [US-4.8](USER_STORIES.md#us-48-structured-violation-record--remediation-generator) (32 pts) | Strict Pydantic `PolicyLoader`, 8 OWASP rule evaluators, JSON & SARIF 2.1.0 reporter |
| **Student 5** · Action, CLI & UI Lead | [`action.yml`](../action.yml), [`cli.py`](../src/secagent/cli.py), [`app.py`](../src/secagent/app.py), [`reporting/`](../src/secagent/reporting/) | [US-5.1](USER_STORIES.md#us-51-cli-scan-command-pipeline-orchestration) – [US-5.5](USER_STORIES.md#us-55-interactive-streamlit-audit-dashboard-apppy) (24 pts) | Typer CLI, Rich UI, sticky PR Markdown formatter, composite Action, Streamlit `--baseline` diff UI |

---

## 3. 3-Minute Capstone Defense Demo Runbook

Run these exact steps in order during the live defense walkthrough:

### Step 1 — Local CLI Scan: Compliant vs. Vulnerable (`~45s`)
```bash
# 1. Compliant agent -> PASS (exit 0, 0 violations)
secagent scan --agent examples.finance_agent.agent:app --output-report safe_report.json

# 2. Vulnerable agent -> FAIL (exit 1, 18 violations + SARIF 2.1.0)
secagent scan --agent examples.finance_agent.agent:vulnerable_app --output-report vuln_report.json --output-sarif vuln.sarif
```

### Step 2 — Live Blocked Pull Request Gate (`~45s`)
- Open [**PR #62 (`demo/broken-vs-fixed`)**](https://github.com/yyouretoast/SecAgent/pull/62) on GitHub.
- Show the **failed `OWASP Policy Invariants & Action Gate` check** and the auto-posted **sticky PR triage comment** (`CRITICAL` / `HIGH` violation table + collapsible evidence).

### Step 3 — Framework-Agnostic OTLP & MCP Rug-Pull Scan (`~30s`)
```bash
# Framework-agnostic OpenTelemetry OTLP trace audit (no LangGraph needed):
secagent scan --trace tests/fixtures/otlp/sample_otlp_trace.json

# MCP supply-chain poisoning & Unicode tag audit:
secagent scan-mcp tests/fixtures/mcp/sample_mcp_manifest.json
```

### Step 4 — Interactive Waterfall & Baseline Regression Diff (`~60s`)
```bash
secagent serve --report vuln_report.json --baseline safe_report.json
```
- Show the **Trace Waterfall & Inspector** tab (red offending spans + redacted payloads), **Violations & OWASP** chart, and **Baseline Diff** tab (`18` new regressions vs. baseline).

---

## 4. Team Engineering Standards

1. **Frozen Contracts:** Changes to [`schemas/trace_event.schema.json`](../schemas/trace_event.schema.json) or [`policies/security_rules.yaml`](../policies/security_rules.yaml) require team agreement and passing contract tests.
2. **Branch Naming** (aligned with [CONTRIBUTING.md](CONTRIBUTING.md)):
   - `feat/<story-id>-<short-name>` (e.g. `feat/us4-2-predecessor-gate`)
   - `fix/<issue>-<short-name>`
   - `docs/<short-name>`
3. **Pre-PR Verification Gate:**
   ```bash
   pytest tests/ -v
   ruff check .
   ruff format --check .
   mypy src/secagent
   python scripts/benchmark_eval.py
   ```
