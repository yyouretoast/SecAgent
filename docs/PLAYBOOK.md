# Team Implementation Playbook

| Field | Value |
| :--- | :--- |
| **Program** | Graduation Project Capstone (DEPI Agentic AI Track) |
| **Status** | **Delivered & Verified (`v0.1.3`)** |
| **Team** | 5 Engineers (4–6 hours/week each across ~2 months / 9 active weeks, `2026-10-05` – `2026-12-08`, repo init `2026-09-22`) |
| **Deliverable** | Deterministic GitHub Action, CLI, MCP scanner, runtime SDK & local Streamlit dashboard |
| **Companion Docs** | [RFC-001](RFC-001-architecture.md) · [Implementation Plan](IMPLEMENTATION_PLAN.md) · [User Stories (116 pts)](USER_STORIES.md) · [Contributing](CONTRIBUTING.md) |

---

## 1. Delivered 2-Month (9-Week) Milestone Ledger

| Phase / Window | Milestone Focus | Status | Delivered Integration Gate |
| :--- | :--- | :---: | :--- |
| **Init (`2026-09-22`) & Weeks 1–3** | Core Scaffolding, Telemetry Contracts & Composite GitHub Action | ✅ Complete | Schema-valid trace contracts, CLI skeleton & composite [`action.yml`](../action.yml) |
| **Weeks 4–6** | Harness, Dry-Run Sandbox, Scenario Generator & Fuzzer | ✅ Complete | Introspector, virtualized tools, Pydantic fuzzer & SHA-256 suite cache |
| **Week 7** | Policy Engine Integration & Audit Dashboard | ✅ Complete | OWASP rule evaluators exit `1` on violating fixtures; Streamlit waterfall & diff UI |
| **Week 8** | Framework-Agnostic Extensions (OTLP, MCP, AST DSL, Isolation & SDK) | ✅ Complete | `scan --trace`, `scan-mcp`, `trace_expression` DSL, `--isolate`, `SecAgentGuardrail` |
| **Week 9** | Security Hardening (`v0.1.2`), Real OTLP Schemas, Hosted Demo & Defense | ✅ Complete | `568` tests, deterministic SARIF, `POL-ASI06-002`, `16` live DeepSeek OTLP traces (`FreightIQ` + `5/5` live regression TPs), hosted demo, live PR `#62` |

---

## 2. Work Breakdown Structure (WBS)

Each engineer owned a discrete subsystem behind typed, frozen contracts:

| Role | Scope | Stories (Pts) | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **Student 1** · Harness & SDK Lead | [`harness/`](../src/secagent/harness/), [`sdk/`](../src/secagent/sdk/), [`examples/`](../examples/) | [US-1.1](USER_STORIES.md#us-11-multi-strategy-dynamic-tool-introspection) – [US-1.5](USER_STORIES.md#us-15-reference-agent-fixtures-finance-devops-support) (26 pts) | Introspector, `@permission`, dry-run sandbox, `ExecutionHarness`, reference fixtures |
| **Student 2** · Generator Lead | [`generator/`](../src/secagent/generator/) | [US-3.1](USER_STORIES.md#us-31-7-category-owasp-attack-vector-synthesizer) – [US-3.3](USER_STORIES.md#us-33-deterministic-seeding--test-suite-caching) (16 pts) | 7-category synthesizer, `SchemaDirectedFuzzer`, AST-fingerprinted SHA-256 cache |
| **Student 3** · Telemetry Lead | [`telemetry/`](../src/secagent/telemetry/) | [US-2.1](USER_STORIES.md#us-21-opentelemetry-genai-callback-interceptor) – [US-2.4](USER_STORIES.md#us-24-trace-exporter--schema-draft-2020-12-validation) (18 pts) | Thread-safe OTel `gen_ai.*` callbacks, HITL normalizer, recursive PII redactor, schema validator |
| **Student 4** · Policy Loader & ASI01 Lead | [`engine/loader.py`](../src/secagent/engine/loader.py), [`goal_hijack.py`](../src/secagent/engine/rules/goal_hijack.py) | [US-4.1](USER_STORIES.md#us-41-policy-ruleset-loader--schema-validator) (story baseline 32 pts) | Strict Pydantic `PolicyLoader`, `ASI01` Goal Hijack baseline |
| **Student 5** · Lead · Engine, Action, CLI & UI | [`engine/`](../src/secagent/engine/), [`action.yml`](../action.yml), [`cli.py`](../src/secagent/cli.py), [`app.py`](../src/secagent/app.py), [`reporting/`](../src/secagent/reporting/) | [US-4.2](USER_STORIES.md#us-42-predecessor-hitl-gate-enforcement-verifier-pol-asi03-001)–[US-5.5](USER_STORIES.md#us-55-interactive-streamlit-audit-dashboard-apppy) (merged scope) | PolicyEngine rule evaluators, AST DSL, SARIF 2.1.0, Typer/Rich CLI, Action, Streamlit `--baseline` UI |

---

## 3. 4-Minute Capstone Defense Demo Runbook (`15:00 + 10:00`)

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
# Live DeepSeek-v4.1-flash OpenTelemetry OTLP trace audit (no LangGraph needed — 5/5 real TPs, 0 FPs):
secagent scan --trace tests/fixtures/recorded_live_regressions/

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
   uv run pytest tests/ -v
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy src/secagent
   uv run python scripts/benchmark_eval.py
   uv run python scripts/benchmark_eval.py --corpus
   uv run python scripts/record_live_regressions.py --verify-only
   ```
