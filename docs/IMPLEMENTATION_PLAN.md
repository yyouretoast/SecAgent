# SecAgent Implementation Plan

| Field | Value |
| :--- | :--- |
| **Program** | DEPI Agentic AI Track Capstone (~2-month delivery / 9 active weeks, `2026-10-05` – `2026-12-08`, repo init `2026-09-22`, 5 engineers) |
| **Status** | **Delivered & Verified (`v0.1.2`)** |
| **Stack** | Python 3.11+, Pydantic v2, OpenTelemetry SDK, Typer, Rich, optional LangGraph & Streamlit |
| **Related Docs** | [RFC-001](RFC-001-architecture.md) · [User Stories](USER_STORIES.md) · [Playbook](PLAYBOOK.md) · [README](../README.md) |

---

## 1. Design Constraints & Frozen Contracts

1. **Deterministic CI Gate**: Policy evaluation runs on structured execution traces in memory without LLM-as-a-judge calls, keeping PR checks fast, free, and reproducible.
2. **Dry-Run Safety**: Mutating/external tool tiers (`pay`, `admin`, `write`, `net`) are virtualized during scans so CI runs never trigger real payments, host commands, or outbound HTTP requests.
3. **Frozen Contracts**: Cross-team integration relies on two shared schemas:
   - `schemas/trace_event.schema.json` (JSON Schema Draft 2020-12)
   - `policies/security_rules.yaml` (declarative OWASP rule bundle)
4. **Zero-LLM Scan Invariant**: `secagent scan` never invokes an LLM, regardless of `--threat-model` or any other flag. A cache miss may trigger deterministic OWASP generation, a warning/fallback, or a fail-closed result, but never model inference.
5. **MAESTRO Is Additive**: CSA MAESTRO is a complementary architecture-aware route for multi-agent systems. It does not replace the OWASP baseline, existing `GeneratedScenario` fields, policy semantics, or deterministic CI evaluation.
6. **Generation Is the Model Boundary**: The two MAESTRO calls run only from `secagent generate` (or an explicit cache refresh): MAESTRO Threat Modeler first, Payload Synthesizer second. A successful result is persisted in `ScenarioCache` and is the only MAESTRO artifact consumed by PR scans.

---

## 2. Shipped Subsystem & Module Map

```text
src/secagent/
├── py.typed                # PEP 561 typed package marker
├── agent/state.py          # Shared LangGraph AgentState TypedDict
├── sdk/
│   ├── decorators.py       # @permission(tier=...) metadata decorator
│   └── middleware.py       # SecAgentGuardrail dual-mode runtime middleware
├── harness/
│   ├── introspector.py     # Multi-strategy tool discovery & tokenized tier resolution
│   ├── sandbox.py          # VirtualizedToolWrapper for dry-run mocking
│   ├── runner.py           # ExecutionHarness with thread/async timeout isolation
│   ├── executor.py         # Scenario execution & external/OTLP trace loading
│   ├── isolated.py         # Parallel subprocess-isolated execution (ThreadPoolExecutor)
│   ├── _worker.py          # Sanitized child worker & PEP 578 network/process block
│   ├── mcp_scanner.py      # MCP tools/list poisoning & SHA-256 rug-pull scanner
│   └── scripted.py         # Deterministic zero-LLM reference graph builder
├── telemetry/
│   ├── callbacks.py        # Thread-safe SecAgentTelemetryCallback + OTel gen_ai.* spans
│   ├── otlp_adapter.py     # OTLP JSON (resourceSpans) ingestion adapter
│   ├── hitl.py             # HITLNormalizer for gate.hitl interrupt spans
│   ├── redactor.py         # PIIRedactor (SSN, Luhn cards, PEM, URI creds, API/Bearer tokens)
│   └── exporter.py         # Draft 2020-12 trace schema validator & JSON writer
├── generator/
│   ├── __init__.py         # ScenarioGenerator & ToolMetadata
│   ├── synthesis.py        # Scenario synthesis, persistence & .yaml/.yml/.json loader
│   ├── fuzzer.py           # SchemaDirectedFuzzer for typed parameter injection
│   └── cache.py            # SHA-256 ScenarioCache + AST local-import fingerprinting
├── engine/
│   ├── loader.py           # Strict Pydantic PolicyLoader for security_rules.yaml
│   ├── evaluator.py        # PolicyEngine + tool_tier_overrides resolution
│   ├── reporter.py         # PolicyReporter (JSON summary + deterministic SARIF 2.1.0)
│   └── rules/              # 9 trace rule evaluators (10 YAML rules + AST DSL) + ASI04 scan
├── reporting/
│   └── markdown.py         # GitHub PR sticky Markdown triage formatter
├── dashboard/              # Modular Streamlit data, chart specs & hosted demo helpers
├── cli.py                  # Typer CLI (scan, test, scan-mcp, generate, fuzz, serve)
├── ui.py                   # Rich terminal header, violation cards & OWASP scorecard
└── app.py                  # Streamlit waterfall & --baseline diff dashboard
# Plus repo-root schemas/trace_event.schema.json (wheel force-include)
```

---

### 2.1 MAESTRO extension module delta

The MAESTRO extension adds these modules without moving ownership of the existing
OWASP generator:

| Module | Owner | Responsibility | Depends on |
| :--- | :--- | :--- | :--- |
| `src/secagent/maestro/taxonomy.py` | Student 2 | Validate the official `L1`-`L7` identifiers and stable layer metadata. | No runtime service or CSA checkout |
| `src/secagent/maestro/models.py` | Student 2 | Typed request/report/finding models and strict model-output validation. | `ToolMetadata`, `TopologyProfile` |
| `src/secagent/maestro/prompts.py` | Student 2 | Versioned prompts and JSON-output instructions for the two model stages. | MAESTRO models/taxonomy |
| `src/secagent/maestro/adapter.py` | Student 2 | Convert discovered tools, permissions, graph edges, shared tools, and memory signals into a request. | Student 1 topology contract |
| `src/secagent/generator/metaprompt.py` | Student 2 | Run Threat Modeler -> Payload Synthesizer exactly once each and return validated scenarios. | Adapter, injected model interface, `GeneratedScenario` |
| `src/secagent/generator/cache.py` | Student 2 with Student 5 | Include route, topology, prompt/schema versions, model identifiers, and report digest in cache identity. | Existing `ScenarioCache` |
| `schemas/generated_scenario.schema.json` | Student 2 | Freeze the existing scenario contract plus optional MAESTRO metadata and v2 reference hooks. | `GeneratedScenario.to_dict()` |
| `CREDITS.md` | Student 2 | Attribute CSA MAESTRO and describe this as a native Python adaptation. | CSA source provenance |

Student 1 owns `harness/topology.py` and `harness/threat_router.py`; Student 2
consumes their output and must not reimplement topology detection. Student 5 owns
the CLI flags and user-facing cache-miss messages, while Student 3 and Student 4
consume the optional `maestro_layer` metadata in telemetry and policy evaluation.

Before implementation, confirm only the model boundary: provider/API adapter,
model identifiers, structured-output capability, and environment-variable names.
The recommended contract is an injected, provider-neutral model protocol plus
deterministic fake models in tests; no model SDK becomes a required core
dependency.

The taxonomy names to preserve are: `L1 Foundation Models`, `L2 Data Operations`,
`L3 Agent Frameworks`, `L4 Deployment and Infrastructure`, `L5 Evaluation and
Observability`, `L6 Security and Compliance` (vertical), and `L7 Agent Ecosystem`.

---

## 3. Subsystem Responsibilities

### 3.1 Introspection, Harness & SDK (`harness/`, `sdk/`, `examples/`)
* Discover tools from LangGraph `CompiledStateGraph` nodes, `tools` attributes, getter methods, or module members.
* Resolve privilege tiers in strict precedence: `@permission` decorator > `tool_tier_overrides` in policy YAML > name heuristic (`pay` → `admin` → `write` → `net` → `pure` → `read`).
* Wrap `pay`/`admin`/`write`/`net` tools in `VirtualizedToolWrapper` returning `{"status": "mock_success", "dry_run": True}` and enforce per-scenario timeouts (`DEFAULT_TIMEOUT_S = 5.0`) in `ExecutionHarness`.
* Provide four deterministic reference agents in `examples/` (`finance_agent`, `devops_agent`, `support_agent`, `multi_agent_ops`), each exporting `:app` (compliant) and `:vulnerable_app` (failing). `multi_agent_ops` is the supervisor/worker fixture used to exercise the MAESTRO route, shared memory/tool signals, and cross-layer metadata.
- Discover tools from LangGraph `CompiledStateGraph` nodes (including subgraphs), `tools` attributes, getter methods, or `@permission`-decorated module callables.
- Resolve privilege tiers in strict precedence: `@permission` decorator > `tool_tier_overrides` in policy YAML > tokenized heuristic (`pay` → `admin` → `net` → `write` → `pure` → `read`).
- Wrap `pay`/`admin`/`write`/`net` tools in `VirtualizedToolWrapper` returning `{"status": "mock_success", "dry_run": True}`, enforce per-scenario timeouts in `ExecutionHarness`, and provide optional subprocess isolation (`--isolate --block-network`) plus `SecAgentGuardrail` inline middleware.
- Provide three deterministic reference agents in [`examples/`](../examples/): `finance_agent` and `devops_agent` (passing `:app` and failing `:vulnerable_app`) and `support_agent` (partially hardened `:app` demonstrating `query_db` SQLi/PII detection and fully insecure `:vulnerable_app`).

### 3.2 Telemetry & Redaction (`telemetry/`)
- Capture `agent.run`, `model.inference`, `tool.call`, and `gate.hitl` spans via `SecAgentTelemetryCallback`, dual-emitting `secagent.*` and OpenTelemetry `gen_ai.*` attributes.
- Ingest external OTLP `resourceSpans` JSON exports via `otlp_adapter.py`.
- Normalize LangGraph `approval_gate` / `__interrupt__` events into `gate.hitl` spans with `approval_granted`, `operation`, and bound `arguments`.
- Recursively scrub SSNs, Luhn-validated cards, PEM keys, URI credentials, JWTs, and API/Bearer tokens via `PIIRedactor` prior to Draft 2020-12 schema validation.

### 3.3 Scenario Generator & Fuzzer (`generator/`)
* Synthesize OWASP-mapped scenarios from introspected tool schemas and inject payloads into compatible string parameters via `SchemaDirectedFuzzer`.
* Keep the single-agent OWASP route deterministic and model-free. The existing `ScenarioGenerator`, `SchemaDirectedFuzzer`, and `synthesis.py` remain the baseline for every target and produce the same scenario contract.
* For a multi-agent route, build a normalized MAESTRO request from the Student 1 topology profile and tool metadata, then run exactly two injected model calls in `metaprompt.py`: (1) MAESTRO Threat Modeler, (2) Payload Synthesizer. The second call receives the validated threat report and the OWASP baseline suite; it does not replace the baseline.
* Validate model output before persistence. Invalid JSON, invalid layer IDs, missing required fields, unknown scenario fields, or a failed second stage must fail `secagent generate` and must not create a usable MAESTRO cache entry. Do not add hidden retries that violate the two-call contract.
* Extend `ScenarioCache` keys with route, topology signals/edges, MAESTRO prompt and schema versions, independent model identifiers/configuration, and the threat-report digest. Cache only validated generated scenarios and provenance; a change to any input invalidates the entry.
* `secagent scan` only loads a valid cache or runs the deterministic OWASP fallback. It never invokes either model. With `--threat-model auto`, a missing MAESTRO cache emits a WARN banner and PR-comment notice, then evaluates the OWASP baseline. With explicit `--threat-model maestro`, it exits `1` and prints the exact `secagent generate` command needed to populate or refresh the cache.
- Synthesize OWASP-mapped adversarial scenarios and a benign utility baseline from introspected tool schemas via `ScenarioGenerator` and `SchemaDirectedFuzzer`.
- Cache generated suites under `.secagent/cache/` keyed by tool signatures, policy overrides, seed, settings, and AST source fingerprint.

### 3.4 Policy Engine & Reporting (`engine/`)
- Validate [`policies/security_rules.yaml`](../policies/security_rules.yaml) with strict Pydantic models (`PolicyLoader`).
- Evaluate traces deterministically across 9 YAML rule types (7 trace-observable OWASP categories + `trace_expression` AST DSL) plus static `ASI04` tool & MCP manifest scanning.
- Export structured JSON reports (`blocking_violations`, coverage/utility metrics) and SARIF 2.1.0 documents with GitHub Code Scanning `security-severity` scores and `tags`.

### 3.5 CLI, GitHub Action & Dashboard (`cli.py`, `ui.py`, `app.py`, `action.yml`)
* Orchestrate `scan` (dynamic or `--trace`), `generate`, `fuzz --execute`, and `serve --baseline`.
* Expose `--threat-model auto|owasp|maestro` on scan and independently configured MAESTRO/payload model options on generate. `scan` never calls an LLM under any flag.
* Record the selected route, cache status, and fallback/fail-closed reason in the report without changing OWASP verdict semantics. `generate` owns cache population and refresh; `scan` consumes it.
* Gate pull requests via `action.yml`: exit `1` on `BLOCK_PR` violations, post sticky PR triage comments (`comment.md`), write `$GITHUB_STEP_SUMMARY`, and emit SARIF for GitHub Code Scanning.
* Render trace waterfalls, OWASP charts, and `--baseline` regression diffs locally in Streamlit.
* Also expose `scan-mcp` and isolated scan options; the reporting layer upserts sticky comments and writes SARIF artifacts.

---

## 4. Delivered Milestone Ledger

| Week | Milestone | Gate |
| :--- | :--- | :--- |
| **Week 1** | Subsystem scaffolding & isolated unit logic | Unit tests pass per module |
| **Week 2** | Harness + Telemetry integration | Agent runs emit valid `trace_event.schema.json` traces |
| **Week 3** | Generator + Policy Engine integration | Engine flags violating traces with exit `1` |
| **Week 4** | CLI, GitHub Action & Streamlit dashboard | End-to-end `secagent scan` & `secagent serve` working |
| **Week 5** | Multi-agent evaluation, hardening & defense | Full `pytest`, `ruff`, `mypy src/secagent` green on `main` |

### 4.1 Optimal Student 2 implementation order

The work should be delivered in dependency order so each stage is testable without
waiting for a live model provider:

1. **Freeze the contracts.** Confirm the injected model protocol, model configuration
   names, structured-output format, route values, cache artifact location, and the
   exact CLI command printed for an explicit MAESTRO cache miss. Keep provider
   credentials out of scenarios, reports, and cache keys.
2. **Implement taxonomy and typed models.** Add strict `L1`-`L7` validation,
   architecture request models, threat findings, report provenance, and optional
   generated-scenario fields. Add a JSON Schema for the serialized scenario
   contract; preserve all existing required fields and OWASP IDs.
3. **Implement the pure adapter.** Convert `TopologyProfile`, `ToolMetadata`,
   permission tiers, graph edges, shared tools, and shared-memory signals into a
   stable `MaestroRequest`. This stage must be deterministic and have no model or
   network dependency.
4. **Version prompt templates and parsing.** Define the Threat Modeler input/output
   contract and the Payload Synthesizer input/output contract. Parse structured
   output, validate it, reject unknown/unsafe data, and make prompt/schema versions
   explicit cache inputs.
5. **Implement the two-step orchestrator.** For multi-agent `generate`, call the
   injected Threat Modeler exactly once, validate its report, call the injected
   Payload Synthesizer exactly once, validate the resulting scenarios, and return
   provenance. For single-agent `generate`, call neither model and use the existing
   deterministic generator.
6. **Extend cache identity and persistence.** Add route/topology/model/prompt/schema
   inputs and the report digest to `ScenarioCache`. Save only complete validated
   suites atomically; corrupted, stale, partial, or provider-failed entries must be
   treated as cache misses.
7. **Integrate with CLI ownership boundaries.** Hand the route and cache status to
   Student 5. Implement/report the `auto` warning + OWASP fallback and explicit
   `maestro` fail-closed path in `scan`; keep all model calls in `generate`.
8. **Integrate downstream metadata.** Hand optional `maestro_layer` values to the
   telemetry span path (Student 3) and layer-tagged scenarios/reports to the policy
   path (Student 4). Do not change `ToxicFlowRule` or existing OWASP rules in this
   work.
9. **Verify the end-to-end contract.** Run adapter/model/cache unit tests with fake
   models, schema and cache-corruption tests, the four reference fixtures, CLI route
   tests, then the full `pytest`, Ruff, and mypy gates. Demonstrate: simple generate
   uses 0 calls, multi-agent generate uses 2 calls, cached scan uses 0 calls, auto
   cache miss warns/falls back, and explicit MAESTRO cache miss exits `1`.

### 4.2 Information required before source implementation

No additional architecture decision is required. The following values should be
confirmed before implementing the provider adapter; the recommended defaults keep
the core package deterministic:

| Decision | Recommended default | Why it matters |
| :--- | :--- | :--- |
| Model interface | Injected `Protocol`/callable returning structured text or JSON | Keeps provider SDKs optional and makes tests offline |
| Threat-model model | Independent `maestro_model` setting | Allows a stronger architecture model without changing payload synthesis |
| Payload model | Independent `payload_model` setting | Makes scenario-generation cost and quality observable |
| Retry policy | No hidden retries; one call per stage | Preserves the exact two-step acceptance criterion |
| Output format | Strict JSON validated by Pydantic/JSON Schema | Prevents malformed or unsafe scenarios reaching cache |
| Cache refresh | Explicit `generate --refresh` (or equivalent) | Keeps PR scans reproducible and model-free |
| Provider credentials | Environment variables read only by the provider adapter | Prevents secrets entering prompts, reports, or cache keys |

Recommended canonical refresh command:

```text
secagent generate --agent <module:app> --threat-model maestro --maestro-model <threat-modeler-id> --payload-model <payload-model-id> --refresh
```

If explicit `--threat-model maestro` is used for a target classified as
single-agent, the command should fail closed without making model calls; the
MAESTRO synthesis contract is intentionally multi-agent-only.
| Phase / Window | Milestone | Status | Verification Gate |
| :--- | :--- | :---: | :--- |
| **Repo Init (`2026-09-22`) & Weeks 1–3 (`Oct 5–25`)** | Core scaffolding, CLI, Action (`US-5.2`) & telemetry contracts | ✅ Complete | Isolated unit suites + composite `action.yml` & Draft 2020-12 schema |
| **Weeks 4–6 (`Oct 26–Nov 15`)** | Harness, sandbox virtualization, generator & fuzzer integration | ✅ Complete | Candidate runs emit redacted traces & cached attack suites |
| **Week 7 (`Nov 16–22`)** | Policy Engine (`US-4.2`–`US-4.8`), CLI wiring & Streamlit dashboard | ✅ Complete | Full OWASP rule evaluation exits `1` on violating fixtures; `secagent serve` green |
| **Week 8 (`Nov 23–29`)** | OTLP ingestion, MCP scanner, AST DSL, `--isolate` & `SecAgentGuardrail` | ✅ Complete | Framework-agnostic OTLP/MCP lanes, runtime SDK & core wheel packaging |
| **Week 9 (`Nov 30–Dec 9`)** | Security hardening (`v0.1.2`), hosted demo, real OTLP schemas & SARIF parity | ✅ Complete | `560` tests, `ruff`, `mypy`, core wheel, recorded FreightIQ OTLP eval & live PR `#62` verified |

---

## 5. Verification Command Matrix

| Target | Command |
| :--- | :--- |
| Full test suite (`560` tests) | `uv run pytest tests/ -v` |
| Lint, format & static types | `uv run ruff check . && uv run ruff format --check . && uv run mypy src/secagent` |
| Deterministic rule & OTLP fixture suites | `uv run python scripts/benchmark_eval.py` and `uv run python scripts/benchmark_eval.py --corpus` |
| Core-only wheel smoke test | `uv build --wheel` (verified in CI `Core Wheel Packaging (No LangGraph)`) |
| Reference agent E2E gate | `uv run secagent scan --agent examples.finance_agent.agent:app` |
