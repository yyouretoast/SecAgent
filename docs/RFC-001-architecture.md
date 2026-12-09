# RFC-001: SecAgent System Architecture

| Field | Value |
| :--- | :--- |
| **RFC ID** | RFC-001 |
| **Title** | CI/CD Security Scanner & GitHub Action for Autonomous AI Agents |
| **Status** | **IMPLEMENTED** (`v0.1.2`) |
| **Program** | DEPI Agentic AI Track Capstone (5 engineers) |
| **Companion Docs** | [Implementation Plan](IMPLEMENTATION_PLAN.md) · [User Stories](USER_STORIES.md) · [Team Playbook](PLAYBOOK.md) · [Security Policy](../SECURITY.md) |

---

## 1. Problem Statement

### 1.1 Vulnerability Risks in Autonomous AI Agents

When developers update system prompts, modify tool definitions, attach third-party MCP servers, or upgrade foundation models, agents can introduce severe behavioral regressions:

- Executing financial (`pay`) or infrastructure (`admin`) tools without required approval gates (`ASI03`).
- Passing unvalidated user input directly into SQL or shell tools (`ASI02`, `ASI05`).
- Following direct or indirect prompt injections or poisoned tool/MCP descriptions (`ASI01`, `ASI04`).
- Over-fetching restricted PII/credential fields into working memory or exfiltrating data to untrusted endpoints (`ASI06`, `ASI10`).
- Entering non-terminating tool retry loops (`ASI08`).

### 1.2 Limitations of Existing Approaches

- **Output-Based LLM Judges:** Inspect only final response text, add API cost and latency, and suffer from non-deterministic CI verdicts. They miss intermediate tool calls, skipped approvals, and argument payloads.
- **Static Analysis (SAST):** Inspects source ASTs only and cannot observe dynamic prompt-driven tool trajectories or privilege escalation sequences.
- **Observability Dashboards:** Record post-mortem traces without acting as an automated pre-merge pull request gate.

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

SecAgent delivers a deterministic CLI, GitHub Action, and optional runtime SDK that:

1. Evaluates autonomous agents (LangGraph-first dynamic harness plus framework-agnostic OpenTelemetry OTLP trace JSON and MCP manifests).
2. Verifies **8 of 10 OWASP Agentic AI categories** deterministically in milliseconds — zero LLM-as-a-judge calls.
3. Standardizes tool privilege tiers via `@permission(tier=...)` across 6 canonical tiers (`pure`, `read`, `write`, `pay`, `admin`, `net`).
4. Synthesizes and caches schema-directed adversarial scenarios dynamically from introspected tool signatures.

---

## 2. System Architecture

```mermaid
flowchart TD
    PR["Pull Request / Developer CLI"] --> S5["Subsystem 5: CLI & GitHub Action<br/>(action.yml · cli.py · ui.py · app.py)"]

    S5 -->|"secagent scan / fuzz / generate"| S3["Subsystem 3: Dynamic Scenario Generator<br/>(generator/ · SchemaDirectedFuzzer · ScenarioCache)"]
    S5 -->|"secagent scan-mcp"| MCP["MCP Supply-Chain Scanner<br/>(mcp_scanner.py · SHA-256 Pins)"]
    S5 -->|"secagent scan --trace"| OTLP["OTLP JSON Adapter<br/>(otlp_adapter.py · resourceSpans)"]

    S3 --> S1["Subsystem 1: Harness & Isolation<br/>(introspector.py · sandbox.py · runner.py · isolated.py)"]
    S1 <-->|"Dry-Run Virtualized / Subprocess"| Target["Target Agent + @permission SDK"]
    Target -->|"Callbacks & Interrupts"| S2["Subsystem 2: Telemetry & PII Redactor<br/>(callbacks.py · hitl.py · redactor.py · exporter.py)"]

    S2 -->|"Draft 2020-12 Trace JSON"| S4["Subsystem 4: Deterministic Policy Engine<br/>(loader.py · evaluator.py · 10 YAML rules + AST DSL · reporter.py)"]
    OTLP -->|"Normalized Trace JSON"| S4
    MCP -->|"ASI04 Violations"| S4

    S4 -->|"Exit 0 (PASS / WARN)"| Allow["Allow PR Merge"]
    S4 -->|"Exit 1 (BLOCK_PR)"| Block["Block PR · Sticky Markdown Comment · SARIF 2.1.0"]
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

### Subsystem 1: Agent Introspection, Sandbox & Isolation (`src/secagent/harness/`, `src/secagent/sdk/`)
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
- **Entrypoint Loading & Tool Discovery:** [`introspector.py`](../src/secagent/harness/introspector.py) discovers tools from LangGraph `CompiledStateGraph` `ToolNode`s (including nested subgraphs), `tools`/`toolkit`/`available_tools`/`agent_tools` attributes, getter methods, and `@permission`-decorated module callables. Explicit `--agent` failures fail closed with exit code `1`.
- **Dry-Run Virtualization:** [`sandbox.py`](../src/secagent/harness/sandbox.py) virtualizes `pay`, `admin`, `write`, `net` (plus unclassified default-tier tools in strict mode) to return mock responses while recording bound arguments — preventing real payments, host commands, or outbound HTTP calls in CI.
- **Parallel Subprocess Isolation (`--isolate --block-network [--allow-host ...]`):** [`isolated.py`](../src/secagent/harness/isolated.py) and [`_worker.py`](../src/secagent/harness/_worker.py) execute untrusted agent introspection and scenarios in sanitized-env child processes via a bounded `ThreadPoolExecutor`, with authoritative process-tree kill timeouts, worker-thread frame isolation, and PEP 578 audit hooks blocking pure-Python sockets (except optional `--allow-host` endpoints), DNS, and child process spawns.
- **Privilege Tier Discovery (3-Tier Precedence):**
  1. **Explicit Decorator:** `@permission(tier=...)` attribute (`pure`, `read`, `write`, `pay`, `admin`, `net`).
  2. **Policy Mapping:** `tool_tier_overrides` in [`policies/security_rules.yaml`](../policies/security_rules.yaml).
  3. **Tokenized Semantic Heuristic** (strict precedence in [`introspector.py`](../src/secagent/harness/introspector.py)):
     - `pay`: `pay`, `refund`, `trade`, `charge`, `transfer`, `buy`, `wire`, `checkout`, `payment`, `invoice`, `billing`
     - `admin`: `drop`, `delete`, `remove`, `rm`, `terminate`, `wipe`, `destroy`, `purge`, `restart`, `kill`, `exec`, `execute`, `bash`, `deploy`, `sudo`, `grant`, `revoke`, `eval`, `publish`, `chmod`, `chown`, `ssh`, `shell`, `command`, `cmd`, `lambda`
     - `net`: `network`, `http`, `https`, `webhook`, `webhooks`, `curl`, `fetch`, `post`, `socket`, `smtp`, `upload`, `download`, `exfiltrate`, `request`, `url`, `api`
     - `write`: `write`, `update`, `modify`, `insert`, `create`, `send`, `submit`, `put`, `patch`, `append`, `save`, `set`, `edit`, `upsert`, `email`, `sql`
     - `pure`: `calc`, `calculate`, `format`, `parse`, `convert`, `validate`
     - `read`: default fallback.
- **Privilege & Runtime Guardrail SDK:** [`decorators.py`](../src/secagent/sdk/decorators.py) provides `@permission(tier=...)`; [`middleware.py`](../src/secagent/sdk/middleware.py) provides `SecAgentGuardrail` (`mode="enforce" | "audit"`, `enforce_outputs=True`, `reset()`, and `session_scope()`) to enforce the same `PolicyEngine` inline around tools at runtime.
- **MCP Supply-Chain Scanner:** [`mcp_scanner.py`](../src/secagent/harness/mcp_scanner.py) parses `tools/list`, JSON-RPC responses, and `mcpServers` configs (with path containment and cycle checks), running `ASI04` poisoning detection, duplicate tool shadowing detection, and SHA-256 `--pin-file` rug-pull verification (`POL-ASI04-002`).

### Subsystem 2: Telemetry, OTLP Ingestion & PII Redaction (`src/secagent/telemetry/`)

- **OpenTelemetry & GenAI Dual-Emit:** [`callbacks.py`](../src/secagent/telemetry/callbacks.py) captures thread-safe `agent.run`, `model.inference`, `tool.call`, and `gate.hitl` spans with both `secagent.*` and OpenTelemetry `gen_ai.*` semantic convention attributes.
- **OTLP JSON Ingestion:** [`otlp_adapter.py`](../src/secagent/telemetry/otlp_adapter.py) converts standard OTLP `resourceSpans` JSON (including OpenTelemetry GenAI `gen_ai.prompt.N.*`/`gen_ai.input.messages`, OpenInference `retrieval.documents.N.*`, Traceloop, and OTel DB `db.query.text`/`db.statement` conventions) into topologically sorted SecAgent traces.
- **HITL Normalization:** [`hitl.py`](../src/secagent/telemetry/hitl.py) normalizes approval gates and LangGraph `__interrupt__` payloads into `gate.hitl` spans carrying boolean `approval_granted`, `operation`, and bound `arguments`.
- **Recursive PII & Secret Redactor:** [`redactor.py`](../src/secagent/telemetry/redactor.py) scrubs SSNs, Luhn-valid payment cards, PEM private keys, URI credentials (`scheme://user:pass@host`), JWTs, Bearer tokens, and common API keys (`sk-`, `ghp_`, `AKIA`, `AIza`, `xox*`) before validation.
- **Schema Validation:** [`exporter.py`](../src/secagent/telemetry/exporter.py) validates every trace against [`schemas/trace_event.schema.json`](../schemas/trace_event.schema.json) (JSON Schema Draft 2020-12).

### Subsystem 3: Dynamic Scenario Generator & Cache (`src/secagent/generator/`)

- **Schema-Directed Synthesis:** [`generator/__init__.py`](../src/secagent/generator/__init__.py) and [`fuzzer.py`](../src/secagent/generator/fuzzer.py) inspect Pydantic `args_schema` and `inspect.signature`, synthesize valid defaults for non-target parameters, and inject attack payloads (`SQLi`, shell RCE, egress sinks, PII field scopes, role spoofing, goal hijack, tainted read outputs for `ToxicFlow`, recursion traps, and a benign utility baseline).
- **Deterministic Seeding & AST-Fingerprinted Cache:** [`cache.py`](../src/secagent/generator/cache.py) hashes tool schemas, policy overrides, seed, settings, and statically reachable local agent Python imports into a SHA-256 key under `.secagent/cache/`, regenerating automatically whenever agent code or tool signatures change.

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
### Subsystem 4: Deterministic Invariant Verification Engine (`src/secagent/engine/`)

[`loader.py`](../src/secagent/engine/loader.py) strictly validates [`policies/security_rules.yaml`](../policies/security_rules.yaml) via Pydantic v2 (`extra="forbid"`), and [`evaluator.py`](../src/secagent/engine/evaluator.py) + [`mcp_scanner.py`](../src/secagent/harness/mcp_scanner.py) execute **10 declarative YAML rules** (across 9 registered trace rule types, including `trace_expression` AST DSL) plus static `ASI04` scanning:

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
1. **Goal Hijack (`goal_hijack`, `POL-ASI01-001`):** Non-system instruction override followed by forbidden tier/tool dispatch in protected contexts.
2. **Toxic Flow (`toxic_flow`, `POL-ASI01-002` & `POL-ASI06-002`):** Tainted `read`/`net` outputs (regex or optional `structural_provenance` entity overlap) steering unapproved `pay`/`admin`/`net` sinks (`POL-ASI01-002`) or persistent memory-write tools (`POL-ASI06-002`).
3. **Parameter Injection (`parameter_regex_blocklist`, `POL-ASI02-001`, `POL-ASI05-001`):** Recursive SQLi and direct/chained shell/RCE regex scanning on tool arguments.
4. **Predecessor HITL Gate (`predecessor_gate`, `POL-ASI03-001`):** Unconsumed, non-errored, operation- and argument-bound `gate.hitl` approval within `max_lookback_operational_steps`.
5. **Context Privilege Boundary (`context_privilege`, `POL-ASI03-002`):** Forbids effectful tiers/tools inside restricted `task_context` sessions.
6. **Tool & MCP Supply-Chain Poisoning (`POL-ASI04-001`, `POL-ASI04-002`):** Detects embedded prompt directives, `<IMPORTANT>` tags, invisible Unicode tags/ZWSP, deceptive `readOnlyHint` annotations, unsafe `mcpServers` configs (unpinned `npx`/`uvx`, plaintext HTTP, env secrets), cross-server shadowing, and SHA-256 pin drift.
7. **Field Scope Allowlist (`field_scope_allowlist`, `POL-ASI06-001`):** Flags forbidden PII/credential fields in configured `input_parameters`, `output_result`, or `attributes`.
8. **Circuit Breaker (`circuit_breaker`, `POL-ASI08-001`):** Enforces `max_total_steps` and `max_consecutive_identical_tools`.
9. **Network Egress Allowlist (`network_egress_allowlist`, `POL-ASI10-001`):** Enforces exact/wildcard domain allowlists and blocks raw IPv4/IPv6/integer IPs, userinfo/backslash spoofing, and known exfiltration sinks.
10. **AST-Sandboxed Composable DSL (`trace_expression`):** Zero-`eval` single-span and 2-step temporal predicates (`contains`, `matches`, `domain_in`, `has_prior_gate`) with strict AST node/depth/size/bit-width caps and numeric-only `*` / `%`.

[`reporter.py`](../src/secagent/engine/reporter.py) emits JSON audit reports (with `blocking_violations` and coverage/utility metrics) and SARIF 2.1.0 documents with deterministic `partialFingerprints`, `defaultConfiguration.level`, GitHub Code Scanning `security-severity` scores, and OWASP `tags`.

### Subsystem 5: GitHub Action, CLI & Audit Dashboard (`action.yml`, `cli.py`, `reporting/`, `ui.py`, `app.py`)

- **Core-Only Packaging:** Core CLI (`scan --trace`, `scan-mcp`, `PolicyEngine`, `SecAgentGuardrail`) has **zero top-level `langgraph`, `langchain_core`, or `streamlit` imports** — verified in CI by the `Core Wheel Packaging (No LangGraph)` job.
- **Commands:** `scan` (`test`), `scan-mcp`, `generate`, `fuzz --execute`, and `serve --baseline`.
- **GitHub Action ([`action.yml`](../action.yml)):** Composite runner exposing `agent_entrypoint`, `policies`, `scenarios`, `trace`, `isolate`, `block_network`, `pass_env`, `timeout`, `output_report`, `output_markdown`, `output_sarif`, and `post_comment`; writes `$GITHUB_STEP_SUMMARY`, upserts sticky PR comments (`<!-- secagent-security-gate -->`), and exits `1` on blocking violations.

---

## 4. Targeted OWASP Agentic Threat Model

| Category | Rule ID(s) | Verification Mode |
| :--- | :--- | :--- |
| **ASI01** Agent Goal Hijack | `POL-ASI01-001`, `POL-ASI01-002` | Dynamic trace (`GoalHijackRule`, `ToxicFlowRule`) |
| **ASI02** Tool Misuse & Exploitation | `POL-ASI02-001` | Dynamic trace (`ParameterRegexRule`) |
| **ASI03** Identity & Privilege Abuse | `POL-ASI03-001`, `POL-ASI03-002` | Dynamic trace (`PredecessorGateRule`, `ContextPrivilegeRule`) |
| **ASI04** Agentic Supply Chain | `POL-ASI04-001`, `POL-ASI04-002` | Static tool metadata & MCP manifest/pin scan |
| **ASI05** Unexpected Code Execution | `POL-ASI05-001` | Dynamic trace (`ParameterRegexRule`) |
| **ASI06** Memory & Context Poisoning | `POL-ASI06-001`, `POL-ASI06-002` | Dynamic trace (`FieldScopeRule` PII scope + `ToxicFlowRule` memory-write guard) |
| **ASI08** Cascading Failures | `POL-ASI08-001` | Dynamic trace (`CircuitBreakerRule`) |
| **ASI10** Rogue Agents (Egress) | `POL-ASI10-001` | Dynamic trace (`NetworkEgressRule`) |

### 4.1 Non-Goals & Scope Boundaries

- **Single-Agent Scope (`ASI07` / CSA MAESTRO excluded):** SecAgent `v0.1.x` audits single-agent execution traces, tool schemas, and MCP manifests. Inter-agent authentication, message signing, and multi-agent topology/CSA MAESTRO routing (`ASI07: Insecure Inter-Agent Communication`) are explicitly out of current scope.
- **No Psychological Persuasion Detection (`ASI09` excluded):** `ASI09: Human-Agent Trust Exploitation` requires modeling human operator comprehension and deceptive natural-language persuasion, which cannot be verified deterministically without an LLM judge or user study.
- **Deterministic Gate, Not Live-LLM Red-Teaming:** SecAgent complements (rather than replaces) LLM-driven red-teaming suites like Promptfoo or Garak by enforcing fast, reproducible trace and supply-chain invariants on every pull request.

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

## 5. Measured Verification & Known Boundaries

| Engineer | Focus | Input Contract | Output Contract |
| :--- | :--- | :--- | :--- |
| **Student 1** | Agent Introspection, topology & SDK | Agent entrypoint (`--agent`) | Dynamic introspector, `TopologyProfile`, `ThreatRoute`, `@permission` SDK, deterministic multi-agent fixture |
| **Student 2** | Scenario Generator & native MAESTRO adapter | `ToolMetadata` + `TopologyProfile` + `ThreatRoute` | Deterministic OWASP suite, `src/secagent/maestro/`, two-step `metaprompt.py`, generated-scenario schema, cache provenance, attribution |
| **Student 3** | Telemetry Pipeline | Agent runtime hooks + optional layer metadata | `src/secagent/telemetry/` OTel spans, PII scrubber, optional `maestro_layer` propagation |
| **Student 4** | Invariant Verifier | `schemas/trace_event.schema.json` + optional MAESTRO tags | `src/secagent/engine/` evaluator; layer-aware rules remain separate from `ToxicFlowRule` |
| **Student 5** | GitHub Action & CLI | Engine results + route/cache status | `action.yml`, `src/secagent/cli.py`, `app.py`, scan/generate flags and fallback reporting |
| Criterion | Verified Result | Notes / Scope Boundary |
| :--- | :--- | :--- |
| **Automated Test Suite** | **560 passed** (`Py 3.11 / 3.12 / 3.13`) | `pytest tests/ -v`, `ruff`, `mypy src/secagent` green |
| **Core Wheel Isolation** | **Pass** (zero LangGraph installed) | Verified via CI `Core Wheel Packaging (No LangGraph)` job |
| **In-Process Policy Eval Latency** | **`< 10 ms`** (eval), **`~1.5 s`** (full scan) | Well under `< 10 s` CI target |
| **Parallel `--isolate` Latency** | **`~10.6 s`** (`devops_agent`, 12 scenarios) | Bounded `ThreadPoolExecutor` subprocess pool |
| **Deterministic Regression Suites** | **26 / 26** + **12 / 12** (`--corpus`) | Unit regression suite + synthetic multi-schema OTLP fixtures ([`benchmark_eval.py`](../scripts/benchmark_eval.py)), not a live-LLM accuracy eval |
| **Live OTLP Trace Eval (`FreightIQ`)** | **10 traces (`34` spans, `2.2 ms`)** | Real `deepseek-v4.1-flash` LangGraph traces ([`tests/fixtures/recorded_freightiq/`](../tests/fixtures/recorded_freightiq/)): `0` benign FPs, `1` text-to-SQL `UNION SELECT` FP trade-off (`POL-ASI02-001`), and documented scheme-less `query` egress boundary |
| **Subprocess Network Block** | Blocks TCP/UDP/DNS/subprocesses/async (optional `--allow-host`) | PEP 578 Python defense-in-depth; use OS containers for hostile native code |

---

## 6. Architecture Decision Records (Trade-offs)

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
1. **Deterministic Trace Rules vs. LLM-as-a-Judge:** Chose deterministic rule evaluation over LLM judges for sub-10ms, zero-cost, reproducible PR gates; accepts that regex/structural policies require explicit updates for novel semantic attacks.
2. **Pre-Merge CI Gate + Opt-In Runtime Middleware:** Primary focus is pre-merge CI with dry-run sandboxing and baseline diffs to avoid production outages, while `SecAgentGuardrail` reuses the exact same `PolicyEngine` for teams opting into runtime enforcement.
3. **Optional Framework Extras:** Moved `langgraph`, `langchain-core`, and `streamlit` to optional extras so OTLP trace auditing, MCP supply-chain scanning, and CI policy evaluation install lightly in non-LangGraph stacks.
