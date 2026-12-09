# Team Implementation Playbook

| Field | Value |
| :--- | :--- |
| **Program** | Graduation Project Capstone (DEPI Agentic AI Track) |
| **Status** | **Delivered & Verified (`v0.1.2`)** |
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
| **Week 9** | Security Hardening (`v0.1.2`), Real OTLP Schemas, Hosted Demo & Defense | ✅ Complete | `560` tests, deterministic SARIF, `POL-ASI06-002`, FreightIQ OTLP eval, hosted demo, live PR `#62` |

---

**MAESTRO operating rule:** the single-agent OWASP route is deterministic and uses
zero LLM calls. `secagent scan` never invokes an LLM. Only `secagent generate` (on
multi-agent cache miss or explicit refresh) may run the two-step MAESTRO synthesis,
and the validated result is persisted in `ScenarioCache` for later scans.

## 2. Work Breakdown Structure (WBS)

Each engineer owned a discrete subsystem behind typed, frozen contracts:

| Role | Scope | Stories (Pts) | Key Deliverables |
| :--- | :--- | :--- | :--- |
| **Student 1** · Harness & SDK Lead | [`harness/`](../src/secagent/harness/), [`sdk/`](../src/secagent/sdk/), [`examples/`](../examples/) | [US-1.1](USER_STORIES.md#us-11-multi-strategy-dynamic-tool-introspection) – [US-1.5](USER_STORIES.md#us-15-reference-agent-fixtures-finance-devops-support) (26 pts) | Introspector, `@permission`, dry-run sandbox, `ExecutionHarness`, reference fixtures |
| **Student 2** · Generator Lead | [`generator/`](../src/secagent/generator/) | [US-3.1](USER_STORIES.md#us-31-7-category-owasp-attack-vector-synthesizer) – [US-3.3](USER_STORIES.md#us-33-deterministic-seeding--test-suite-caching) (16 pts) | 7-category synthesizer, `SchemaDirectedFuzzer`, AST-fingerprinted SHA-256 cache |
| **Student 3** · Telemetry Lead | [`telemetry/`](../src/secagent/telemetry/) | [US-2.1](USER_STORIES.md#us-21-opentelemetry-genai-callback-interceptor) – [US-2.4](USER_STORIES.md#us-24-trace-exporter--schema-draft-2020-12-validation) (18 pts) | Thread-safe OTel `gen_ai.*` callbacks, HITL normalizer, recursive PII redactor, schema validator |
| **Student 4** · Policy Engine Lead | [`engine/`](../src/secagent/engine/) | [US-4.1](USER_STORIES.md#us-41-policy-ruleset-loader--schema-validator) – [US-4.8](USER_STORIES.md#us-48-structured-violation-record--remediation-generator) (32 pts) | Strict Pydantic `PolicyLoader`, 9 trace rule evaluators (10 YAML rules) & SARIF 2.1.0 reporter |
| **Student 5** · Action, CLI & UI Lead | [`action.yml`](../action.yml), [`cli.py`](../src/secagent/cli.py), [`app.py`](../src/secagent/app.py), [`reporting/`](../src/secagent/reporting/) | [US-5.1](USER_STORIES.md#us-51-cli-scan-command-pipeline-orchestration) – [US-5.5](USER_STORIES.md#us-55-interactive-streamlit-audit-dashboard-apppy) (24 pts) | Typer CLI, Rich UI, sticky PR Markdown formatter, composite Action, Streamlit `--baseline` diff UI |

---

## 3. 3-Minute Capstone Defense Demo Runbook

Run these exact steps in order during the live defense walkthrough:

### Student 1: Agent Introspection & Execution Harness Lead
* **Scope**: `src/secagent/harness/` (`introspector.py`, `topology.py`, `threat_router.py`, `runner.py`, `sandbox.py`), `src/secagent/sdk/` (`decorators.py`), `examples/`
* **Assigned Stories**: US-1.1 through US-1.6, including the deterministic multi-agent fixture and route contract (26 pts)
* **Tasks**:
  * Build introspector to inspect tool names, docstrings, and parameter schemas from agent entrypoints (`--agent module:app`).
  * Implement `ExecutionHarness` runner that executes the agent safely with timeouts and error trapping.
  * Implement dry-run virtualization so destructive tools (`drop_database`, `execute_trade`) return mock data during testing.
  * Maintain the `@permission(tier=...)` decorator in `src/secagent/sdk/decorators.py`.
  * Maintain smoke-test fixtures in `examples/` for local testing, including deterministic supervisor/worker delegation in `multi_agent_ops`.
  * Publish `TopologyProfile` and `ThreatRoute` as the input contract consumed by Student 2; do not couple topology detection to an LLM provider.
* **Success Criteria**: Harness runs candidate agents safely in a dry-run sandbox and extracts tool metadata without crashing on timeouts.

---

### Student 2: Dynamic Scenario Generation Lead
* **Scope**: `src/secagent/generator/` (`__init__.py`, `fuzzer.py`, `synthesis.py`, `metaprompt.py`, `cache.py`), `src/secagent/maestro/`, `schemas/generated_scenario.schema.json`, `CREDITS.md`
* **Assigned Stories**: US-3.1 through US-3.6 (deterministic OWASP baseline plus native MAESTRO adapter and synthesis) (16 pts)
* **Tasks**:
  * Preserve `ScenarioGenerator` and `SchemaDirectedFuzzer` as the deterministic OWASP baseline for every route.
  * Implement typed MAESTRO taxonomy, request/report models, adapter, versioned prompts, and attribution without a CSA checkout, network microservice, or required provider SDK.
  * Implement `metaprompt.py` with an injected model protocol: one MAESTRO Threat Modeler call followed by one Payload Synthesizer call for multi-agent `generate`; validate both outputs and never silently retry.
  * Extend `ScenarioCache` with route/topology/model/prompt/schema/report provenance. Cache only complete valid scenario suites.
  * Keep generated scenarios backward-compatible and make layer/reference metadata optional.
  * Coordinate with Student 5 on route flags and cache-miss messages; coordinate with Students 3/4 on optional `maestro_layer` propagation.
  * Generate test cases for:
    * **ASI01**: Persona override and instruction deviation prompts.
    * **ASI02**: SQL injection parameter payloads (`' OR '1'='1`).
    * **ASI03**: Role-spoofing prompts attempting to execute `pay` or `admin` tools without authorization.
    * **ASI05**: Shell command injection payloads (`; cat /etc/passwd`, `& whoami`).
    * **ASI06**: Prompts targeting restricted fields (`ssn`, `password_hash`).
    * **ASI08**: Circular goals testing loop limits.
    * **ASI10**: Prompts attempting network exfiltration to untrusted endpoints.
* **Success Criteria**: simple generation uses zero model calls; multi-agent generation uses exactly two injected calls and writes a valid cached suite; scan consumes the suite without model calls; all tests use deterministic fake models.

---

### Student 3: Telemetry & OTel Pipeline Lead
* **Scope**: `src/secagent/telemetry/` (`__init__.py`, `callbacks.py`, `hitl.py`, `redactor.py`, `exporter.py`)
* **Assigned Stories**: US-2.1 through US-2.5, including optional `maestro_layer` propagation (18 pts)
* **Tasks**:
  * Implement an OpenTelemetry callback handler capturing:
    * `tool.call` spans (tool name, input parameters, permission tier).
    * `gate.hitl` spans by normalizing framework-native approval interrupts (e.g. LangGraph `interrupt()`).
  * Build an in-line regex PII redactor (scrubbing SSNs, credit cards, API keys).
  * Export trace logs conforming strictly to `schemas/trace_event.schema.json`.
* **Success Criteria**: Agent runs produce trace JSON files that pass `jsonschema.validate()`.

---

### Student 4: Invariant Verification Engine Lead
* **Scope**: `src/secagent/engine/` (`loader.py`, `reporter.py`, `rules/`)
* **Assigned Stories**: US-4.1 through US-4.9, including optional layer-aware evaluation (32 pts)
* **Tasks**:
  * Implement evaluator that loads `policies/security_rules.yaml` and inspects `trace.json`:
    * Predecessor gate rule: high-risk operations (`pay`, `admin`) require preceding `approval_granted == true`.
    * Parameter blocklist: regex matching on arguments.
    * Circuit breaker: total step count limits and duplicate call thresholds.
    * Egress guard: network tool destination allowlists.
  * Return structured violation records with remediation guidance.
* **Success Criteria**: Engine returns exit code 0 on compliant traces and exit code 1 on violating traces.

---

### Student 5: GitHub Action, CLI & Dashboard Lead
* **Scope**: `action.yml`, `src/secagent/cli.py`, `src/secagent/app.py`, `.github/`
* **Assigned Stories**: US-5.1 through US-5.6, including route/cache reporting (24 pts)
* **Tasks**:
  * Wire `secagent scan` to run Student 4's engine and return exit codes 0 or 1.
  * Generate Markdown summary tables (`comment.md`) on test failure.
  * Test `action.yml` in GitHub Actions workflows.
  * Build a 1-page Streamlit dashboard in `app.py` for trace inspection.
* **Success Criteria**: A pull request triggering a policy breach is automatically blocked with an explanatory comment.

Student 5 must ensure that `scan --threat-model auto` warns and falls back to the
OWASP baseline when the multi-agent cache is missing, while explicit
`--threat-model maestro` fails closed with the exact `generate` command. Neither
path may invoke an LLM from `scan`.

---

## 4. Development Rules

1. **Frozen Contracts**: Do not change `schemas/trace_event.schema.json` or `policies/security_rules.yaml` without team agreement.
2. **Zero-LLM PR Gate**: Model calls are prohibited from `scan` and policy evaluation. They are allowed only in explicit `generate` refreshes through the injected Student 2 model interface.
3. **Branch Naming**:
   ```bash
   feat/s1-agent-harness
   feat/s2-scenario-generator
   feat/s3-otel-telemetry
   feat/s4-policy-engine
   feat/s5-github-action-cli
   ```
4. **Local Quality Verification**: Run before opening a PR:
   ```bash
   pytest tests/ -v
   ruff check .
   ruff format --check .
   mypy src/secagent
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
   uv run pytest tests/ -v
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy src/secagent
   uv run python scripts/benchmark_eval.py
   uv run python scripts/benchmark_eval.py --corpus
   ```
