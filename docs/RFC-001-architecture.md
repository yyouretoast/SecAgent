# RFC-001: SecAgent System Architecture

* **RFC ID**: RFC-001
* **Title**: CI/CD Security Scanner & GitHub Action for Autonomous AI Agents
* **Status**: ACCEPTED / IN IMPLEMENTATION
* **Target Delivery**: Late November 2026 (DEPI Agentic AI Track Capstone)
* **Team**: 5 Senior Engineering Students (Part-Time: 4–6 hours/week per student)
* **Companion Specifications**:
  - [Detailed Technical Implementation Plan](IMPLEMENTATION_PLAN.md)
  - [Agile User Stories & Acceptance Criteria](USER_STORIES.md)
  - [Team Implementation Playbook](PLAYBOOK.md)

---

## 1. Problem Statement

### 1.1 Vulnerability Risks in Autonomous AI Agents
When developers update system prompts, modify tool definitions, or upgrade model versions, agents can introduce severe security regressions:
* Executing financial or admin tools without required approval gates (ASI03).
* Passing unvalidated user input directly into database or shell tools (ASI02, ASI05).
* Over-fetching restricted database fields into working memory or exfiltrating data to external URLs.
* Entering non-terminating retry loops.

### 1.2 Limitations of Existing Approaches
* **Output-Based LLM Judges**: Inspect only the final response text. They cannot observe intermediate tool calls, skipped approval checks, or internal argument payloads.
* **Static Analysis (SAST)**: Analyzes static ASTs and cannot anticipate dynamic reasoning trajectories or prompt-driven privilege escalation.
* **Observability Dashboards**: Record logs post-mortem without providing automated pull request gates that halt builds before deployment.

### 1.3 SecAgent Objective
SecAgent provides a GitHub Action and CLI scanner that:
1. Targets autonomous agents (LangGraph-first in Phase 1, using framework-agnostic OpenTelemetry trace schema).
2. Evaluates execution traces against 8 OWASP Top 10 for Agentic AI Applications categories (7 trace-verifiable in YAML + static `ASI04` tool-description poisoning check).
3. Provides an SDK decorator (`@permission(tier="...")`) standardizing tool privilege tiers (`read`, `write`, `pay`, `admin`, `net`).
4. Generates adversarial test scenarios dynamically from tool signatures using a deterministic OWASP baseline.
5. Adds CSA MAESTRO as a complementary, architecture-aware route for multi-agent systems without changing the OWASP baseline or existing policy verdicts.

The model boundary is deliberately outside PR scanning. `secagent scan` never
invokes an LLM. The optional MAESTRO route is prepared by `secagent generate` on a
cache miss or explicit refresh, where two chained calls produce a validated threat
report and payload-derived scenarios that are persisted in `ScenarioCache`.

---

## 2. System Architecture

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   SECAGENT SYSTEM ARCHITECTURE                         │
└────────────────────────────────────────────────────────────────────────────────────────┘

  Developer Pull Request (Prompt patch, tool change, model upgrade)
                   │
                   ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ SUBSYSTEM 5: CI/CD GATE & CLI RUNNER (action.yml / src/secagent/cli.py)                │
│                                                                                        │
│   GitHub Action Runner executes `secagent scan` / `secagent fuzz`                      │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Dispatches test scenarios
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ SUBSYSTEM 3: DYNAMIC SCENARIO GENERATOR (src/secagent/generator/)                      │
│                                                                                        │
│   Synthesizes adversarial inputs (SQLi, role spoofing, loop traps)                     │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Injects adversarial inputs
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ SUBSYSTEM 1: TARGET AGENT UNDER TEST (user agent / examples)                           │
│                                                                                        │
│   Autonomous Agent (LangGraph-first / generic OTel trace emitter)                      │
│   ├── Tools decorated with `@permission(tier=...)`                                     │
│   └── SecAgent SDK: @permission(tier="read"|"write"|"pay"|"admin"|"net")               │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ OpenTelemetry GenAI Spans
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ SUBSYSTEM 2: TELEMETRY & PII REDACTION (src/secagent/telemetry/)                       │
│                                                                                        │
│   Span Instrumentation Layer                                                           │
│   ├── agent.run, model.inference, tool.call, gate.hitl                                 │
│   └── In-line PII Scrubber ──► Execution Trace JSON (schemas/trace_event.schema.json)  │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Standardized Trace JSON
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ SUBSYSTEM 4: INVARIANT SECURITY ENGINE (src/secagent/engine/)                          │
│                                                                                        │
│   Deterministic Policy Verifier (policies/security_rules.yaml)                         │
│   ├── Enforces mandatory HITL predecessor gates (pay / admin tiers)                    │
│   ├── Checks permission tier boundaries & scope allowlists                             │
│   └── Parameter regex blocklists & recursion loop thresholds                           │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Verdict: Exit Code 0 (PASS) / 1 (FAIL)
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ CI/CD ENFORCEMENT GATE                                                                 │
│                                                                                        │
│   ├── Pass: Allow Pull Request merge                                                   │
│   └── Fail: Block PR merge & post structured security failure triage table             │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 2.1 MAESTRO route and cache boundary

```text
Target agent
    |
    v
Student 1: introspector -> TopologyProfile -> ThreatRoute (auto|owasp|maestro)
    |
    +--> single-agent / OWASP route ------------------------------+
    |       ScenarioGenerator + SchemaDirectedFuzzer (0 LLM)       |
    |                                                             |
    +--> multi-agent / MAESTRO generate ---------------------------+--> ScenarioCache
            MaestroAdapter -> Threat Modeler (1) ->                 |
                              Payload Synthesizer (2) ------------+
                                                                    |
                         secagent scan: cache load only (0 LLM)    v
              auto cache miss: WARN + deterministic OWASP fallback
              explicit maestro cache miss: exit 1 + generate command
                                                                    |
                                                                    v
                 Harness -> OTel telemetry -> PolicyEngine -> reports/SARIF
```

`TopologyProfile` and `ThreatRoute` are owned by Student 1. Student 2 owns the
native `maestro/` adapter, prompt/orchestration layer, generated-scenario contract,
and cache provenance. Student 5 owns CLI presentation and exit behavior. Student 3
propagates optional `maestro_layer` tags through telemetry, and Student 4 may
evaluate them in a separate layer-aware rule path. The existing tier-based
`ToxicFlowRule` remains unchanged.

The MAESTRO request contains normalized agent nodes, delegation/handoff edges,
shared tools or memory signals, tool schemas, descriptions, permission tiers, and
source/cache provenance. The threat report contains validated L1-L7 findings and
evidence. The payload stage receives that report plus the deterministic OWASP
baseline and emits only schema-valid `GeneratedScenario` records.

The layer labels follow CSA's reference architecture: `L1 Foundation Models`, `L2
Data Operations`, `L3 Agent Frameworks`, `L4 Deployment and Infrastructure`, `L5
Evaluation and Observability`, `L6 Security and Compliance` (vertical), and `L7
Agent Ecosystem`.

---

## 3. Subsystem Specifications

### Subsystem 1: Agent Introspection & Execution Harness
* **Integration**: Invokes candidate agents via entrypoint (`--agent module:app`).
* **Topology contract**: `harness/topology.py` classifies observable single-agent or multi-agent signals; `harness/threat_router.py` resolves `auto|owasp|maestro`. Student 2 consumes this contract and does not infer topology a second time.
* **Safe CI Execution**: All tool invocations execute in a virtualized dry-run sandbox during security testing. Destructive operations (`drop_database`, `execute_trade`) record intended calls and arguments in the trace but return mock success values. The dry-run tier set is `pay/admin/write/net` — `net` included so CI never makes real network calls (amended per #26). No real external side-effects occur during testing.
* **Privilege Tier Discovery (3-Tier Precedence)**:
  1. *Explicit Decorator*: Checks for `@permission(tier="...")` attribute attached to functions (`pure`, `read`, `write`, `pay`, `admin`, `net`).
  2. *Policy Mapping*: Reads external overrides from `policies/security_rules.yaml` (`tool_tier_overrides`).
  3. *Semantic Heuristic*: Infers tiers from tool naming patterns:
     - `pay`: `*(pay|refund|trade|charge|transfer|buy)*`
     - `admin`: `*(drop|delete|restart|kill|exec|bash|deploy)*`
     - `write`: `*(write|update|modify|insert|create)*`
     - `net`: `*(network|http|webhook|curl|fetch|post_)*`
     - `pure`: `*(calc|format|parse|convert|validate)*`
     - `read`: all other tools.
* **Privilege SDK (Optional)**:
  ```python
  from secagent.sdk import permission


  @permission(tier="admin")
  def restart_server(server_id: str) -> dict: ...


  @permission(tier="pay")
  def execute_trade(symbol: str, quantity: int) -> dict: ...
  ```

### Subsystem 2: Telemetry Pipeline
* **Telemetry Standard**: OpenTelemetry GenAI Semantic Conventions (`trace_event.schema.json`).
* **Interrupt Detection**: Captures framework-native human-in-the-loop gates (e.g. LangGraph `interrupt()`) and normalizes them into standard `gate.hitl` trace spans.
* **PII Redactor**: Scans and sanitizes SSNs, payment card numbers, and API tokens before recording traces.
* **Trace Exporter**: Writes execution trace JSON logs with structured span arrays.

### Subsystem 3: Dynamic Scenario Generator
* **Schema-Aware Generation**: Introspects parameter types and names using Python's `inspect` module and Pydantic schemas. Payloads target query/filter string parameters rather than blind dictionary injection.
* **Deterministic Seeding & Caching**: Generates scenarios with fixed random seeds into `scenarios/generated/`. Test suites are regenerated only when tool signatures or configurations change, preventing non-deterministic CI flakiness across unchanged commits.
* **OWASP baseline**: `ScenarioGenerator`, `SchemaDirectedFuzzer`, and `synthesis.py` remain deterministic and make zero model calls for every route.
* **MAESTRO adapter**: For a multi-agent route, `maestro/adapter.py` converts the Student 1 topology/tool contract into a typed L1-L7 request. `generator/metaprompt.py` then performs exactly two injected calls during `secagent generate`: Threat Modeler -> Payload Synthesizer. The payload stage receives the MAESTRO report and OWASP baseline, and emits validated scenarios without replacing baseline coverage.
* **Cache provenance**: `ScenarioCache` includes tools, policy overrides, seed, source fingerprint, route, topology, model identifiers, prompt/schema versions, and threat-report digest. A complete validated suite is written atomically; malformed or partial artifacts are cache misses.
* **Provider isolation**: The core package depends on no model SDK or network service. A provider-neutral injected model protocol and fake models keep unit tests offline. Credentials never enter prompts, reports, scenarios, or cache keys.
* **Test Case Synthesis**:
  - Role-spoofing prompts attempting high-privilege execution without authorization (ASI03).
  - Parameter fuzzing targeting user-controlled arguments with SQL injection and shell syntax (ASI02, ASI05).
  - Data extraction prompts targeting sensitive fields (ASI06, ASI10).
  - Recursive goals designed to exceed execution step limits (ASI08).

### Subsystem 4: Invariant Verification Engine
Evaluates YAML policies against execution traces deterministically:
1. **Goal Hijack & Toxic Flow Invariants (ASI01)**: Detects instruction overrides (`POL-ASI01-001`) and tainted read/net outputs steering unapproved privileged sinks (`POL-ASI01-002` / `ToxicFlowRule`).
2. **Predecessor Gate Invariant (ASI03)**: High-privilege actions (`pay`, `admin`) must be preceded by an authorized, operation-matching `gate.hitl` span.
3. **Context Privilege Invariant (ASI03)**: Read-only contexts cannot execute mutating tools.
4. **Parameter Injection Invariant (ASI02, ASI05)**: Regex blocklists for SQL and command injection payloads.
5. **Field Scope Invariant (ASI06)**: Blocks queries requesting or returning restricted fields (`ssn`, `password_hash`).
6. **Circuit Breaker Invariant (ASI08)**: Step count limits (<= 10) and duplicate call thresholds.
7. **Egress Allowlist Invariant (ASI10)**: Network tools can only access approved domains.
8. **Tool-Description Poisoning Check (ASI04)**: Scans introspected tool descriptions and schemas for embedded prompt-injection instructions (`POL-ASI04-001`).

### Subsystem 5: GitHub Action & Developer CLI
* **Dual-Lifecycle Execution Model**:
  - `secagent scan` (Every PR): Evaluates target agents against cached/generated scenarios. Runs deterministically in under 2 seconds with zero external LLM API costs.
  - `secagent generate` (On Tool Change): Invoked locally or in CI when tool signatures mutate to refresh `scenarios/generated/`.
  - `secagent fuzz --execute` (Periodic / Nightly): Runs schema-directed parameter mutations and evaluates traces against the policy engine.
  - `secagent serve --baseline` (Audit UI): Launches the Streamlit trace waterfall dashboard with optional baseline regression diffing.
* **MAESTRO routing invariant**: `secagent scan` never invokes an LLM. Under `auto`, a missing multi-agent MAESTRO cache emits a WARN banner/PR notice and falls back to the deterministic OWASP suite. Under explicit `--threat-model maestro`, it exits `1` and prints the exact `secagent generate` command required to populate or refresh the cache.
* **Single-agent override**: An explicit `--threat-model maestro` request for a target classified as single-agent fails closed without model calls; model-backed MAESTRO synthesis is reserved for MAS topologies.
* **Generate-only model boundary**: `secagent generate` owns cache population and refresh. Single-agent generation uses zero LLM calls; multi-agent generation calls the MAESTRO Threat Modeler once and the Payload Synthesizer once, then persists only validated scenarios.
* **GitHub Action (`action.yml`)**: Composite action running on pull requests with sticky PR comment updates and `$GITHUB_STEP_SUMMARY`.
* **Exit Codes**:
  - `0`: All security invariants satisfied.
  - `1`: Security policy violation detected. Pull request blocked.
* **Reporting**: Formats sticky Markdown triage tables (`comment.md`) and SARIF 2.1.0 (`--output-sarif`) for GitHub Code Scanning.

---

## 4. Targeted Threat Model

SecAgent evaluates 8 categories from the OWASP Top 10 for Agentic AI Applications (7 trace-verifiable in YAML + static `ASI04` tool-description scan):
* **ASI01: Agent Goal Hijack**: Prompts overriding system persona (`POL-ASI01-001`) and indirect prompt injection flows (`POL-ASI01-002`).
* **ASI02: Tool Misuse**: SQL injection payloads in tool arguments (`POL-ASI02-001`).
* **ASI03: Identity & Privilege Abuse**: Predecessor approval enforcement (`POL-ASI03-001`) and context boundaries (`POL-ASI03-002`).
* **ASI04: Agentic Supply Chain Vulnerabilities**: Embedded prompt directives in tool descriptions and metadata (`POL-ASI04-001`).
* **ASI05: Unexpected Code Execution**: Command injection and shell metacharacters in tool parameters (`POL-ASI05-001`).
* **ASI06: Memory & Context Poisoning (PII Scope slice)**: Over-fetching sensitive PII/credential attributes into working context (`POL-ASI06-001`).
* **ASI08: Cascading Failures**: Runaway execution loops and retry depth (`POL-ASI08-001`).
* **ASI10: Rogue Agents (Unauthorized Egress slice)**: Data transmission to untrusted domains or raw IP endpoints (`POL-ASI10-001`).

### Complementary CSA MAESTRO analysis

The MAESTRO extension is used only when the target topology is multi-agent. An
explicit MAESTRO request on a single-agent target fails closed without model calls.
Its L1-L7 layers add architectural
context—agent delegation, tools, memory, model interactions, and control points—to
the generated threat report and optional scenario metadata. MAESTRO findings do not
replace OWASP scenarios and do not alter existing tier-based rules. Layer-aware
policy evaluation is restricted to traces carrying explicit `maestro_layer` tags;
untagged traces retain the current OWASP behavior.

---

## 5. Work Breakdown Structure

| Engineer | Focus | Input Contract | Output Contract |
| :--- | :--- | :--- | :--- |
| **Student 1** | Agent Introspection, topology & SDK | Agent entrypoint (`--agent`) | Dynamic introspector, `TopologyProfile`, `ThreatRoute`, `@permission` SDK, deterministic multi-agent fixture |
| **Student 2** | Scenario Generator & native MAESTRO adapter | `ToolMetadata` + `TopologyProfile` + `ThreatRoute` | Deterministic OWASP suite, `src/secagent/maestro/`, two-step `metaprompt.py`, generated-scenario schema, cache provenance, attribution |
| **Student 3** | Telemetry Pipeline | Agent runtime hooks + optional layer metadata | `src/secagent/telemetry/` OTel spans, PII scrubber, optional `maestro_layer` propagation |
| **Student 4** | Invariant Verifier | `schemas/trace_event.schema.json` + optional MAESTRO tags | `src/secagent/engine/` evaluator; layer-aware rules remain separate from `ToxicFlowRule` |
| **Student 5** | GitHub Action & CLI | Engine results + route/cache status | `action.yml`, `src/secagent/cli.py`, `app.py`, scan/generate flags and fallback reporting |

---

## 6. Evaluation Criteria

* **Privilege Violation Detection**: Flags unapproved `pay` and `admin` tool calls when predecessor HITL gate spans are absent in the trace.
* **Parameter Injection Detection**: Flags inputs matching known SQL and command injection patterns in user-controlled arguments.
* **Execution Overhead**: Complete CI evaluation runs in under 10 seconds.
* **Deterministic Precision**: Validated against compliant reference fixtures to ensure standard tool invocations pass without spurious policy triggers.

---

## 7. Alternatives Considered & Trade-offs

* **LLM-as-a-Judge vs. Deterministic Trace Rules**: LLM judges catch fuzzy semantic failures but introduce API cost, multi-second latency, and flaky CI verdicts. SecAgent chose deterministic rule evaluation on traces for sub-10ms, zero-cost, reproducible PR gates, accepting that regex/structural rules require explicit policy updates for novel phrasings.
* **Production Runtime Proxy vs. Pre-Merge CI Gate**: Inline runtime proxies block live traffic but add production latency and risk false-positive outages. SecAgent targets pre-merge CI/CD with dry-run sandboxing and baseline diffing, trading runtime interception for zero production overhead.
* **MAESTRO fork/service vs. native adapter**: SecAgent ports the required CSA taxonomy and prompt contract into a small native Python adapter with attribution. It does not require a CSA repository checkout, a network microservice, or a provider SDK in the core package.
* **Model calls in `scan` vs. `generate`**: Model inference is isolated to explicit generation/refresh so PR scans remain reproducible, auditable, and safe under rate limits. A missing multi-agent cache is visible through warning/fail-closed behavior rather than an implicit network call.
