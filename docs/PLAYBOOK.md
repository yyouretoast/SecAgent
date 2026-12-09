# Team Implementation Playbook

**Target**: Graduation Project Capstone (DEPI Agentic AI Track)  
**Deadline**: Late November 2026 (~5 Weeks Remaining)  
**Budget**: 4–6 hours/week per student (5 students total)  
**Deliverable**: GitHub Action and CLI scanner that evaluates autonomous AI agents in CI/CD and blocks pull requests on invariant violations.  
**Companion Documents**:
- [Architecture RFC (RFC-001)](RFC-001-architecture.md)
- [Detailed Technical Implementation Plan](IMPLEMENTATION_PLAN.md)
- [Agile User Stories & Acceptance Criteria (116 pts)](USER_STORIES.md)

---

## 1. Project Overview

SecAgent evaluates autonomous AI agent execution traces deterministically against declarative rules in `policies/security_rules.yaml` (no LLM-as-a-judge in CI), synthesizes tool-aware attack scenarios, and blocks pull requests via `action.yml` when security invariants fail. See [README](../README.md) and [RFC-001](RFC-001-architecture.md) for full architecture details.

---

**MAESTRO operating rule:** the single-agent OWASP route is deterministic and uses
zero LLM calls. `secagent scan` never invokes an LLM. Only `secagent generate` (on
multi-agent cache miss or explicit refresh) may run the two-step MAESTRO synthesis,
and the validated result is persisted in `ScenarioCache` for later scans.

## 2. 5-Week Milestone Timeline (Target: Late November 2026)

| Week / Target Date | Milestone Focus | Deliverables & Integration Gates |
| :--- | :--- | :--- |
| **Week 1 (Oct 21 – Oct 27)** | **Subsystem Scaffolding & Isolated Unit Logic** | S1 (Harness runner & timeouts), S2 (Pydantic schema-aware mutation), S3 (OTel callback span recording), S4 (Rule evaluators logic), S5 (CLI integration wiring). |
| **Week 2 (Oct 28 – Nov 03)** | **Subsystem Integration Gate 1 (Harness + Telemetry)** | Merge S1 (`harness/`) and S3 (`telemetry/`). Verify candidate agent runs emit compliant trace JSON passing `jsonschema.validate()`. |
| **Week 3 (Nov 04 – Nov 10)** | **Subsystem Integration Gate 2 (Engine + Generator)** | Merge S2 (`generator/`) and S4 (`engine/`). Verify generated attack scenarios execute against Policy Engine, yielding exit code 1 on violating fixtures. |
| **Week 4 (Nov 11 – Nov 17)** | **End-to-End Pipeline & Dashboard** | Merge S5 (`cli.py`, `action.yml`, `app.py`). Connect `secagent scan` to runner and engine. Build Streamlit trace inspection dashboard. |
| **Week 5 (Nov 18 – Nov 25)** | **Hardening, Evaluation & Defense Rehearsal** | Multi-agent evaluation matrix, documentation finalization, and live "Broken vs. Fixed" PR demonstration rehearsal. |

---

## 3. Work Breakdown Structure (WBS)

Each student owns a discrete module behind a typed interface contract.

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
   ```
