# SecAgent Implementation Plan

* **Target**: DEPI Agentic AI Track Capstone (5-week delivery, 5 engineers)
* **Stack**: Python 3.11+, LangGraph, OpenTelemetry SDK, Pydantic v2, Typer, Rich, Streamlit
* **Architecture & Overview**: [RFC-001](RFC-001-architecture.md) · [README](../README.md)

---

## 1. Design Constraints

1. **Deterministic CI Gate**: Policy evaluation runs on structured execution traces in memory without LLM-as-a-judge calls, keeping PR checks fast, free, and reproducible.
2. **Dry-Run Safety**: Mutating/external tool tiers (`pay`, `admin`, `write`, `net`) are virtualized during scans so CI runs never trigger real payments, host commands, or outbound HTTP requests.
3. **Frozen Contracts**: Cross-team integration relies on two shared schemas:
   - `schemas/trace_event.schema.json` (JSON Schema Draft 2020-12)
   - `policies/security_rules.yaml` (declarative OWASP rule bundle)
4. **Zero-LLM Scan Invariant**: `secagent scan` never invokes an LLM, regardless of `--threat-model` or any other flag. A cache miss may trigger deterministic OWASP generation, a warning/fallback, or a fail-closed result, but never model inference.
5. **MAESTRO Is Additive**: CSA MAESTRO is a complementary architecture-aware route for multi-agent systems. It does not replace the OWASP baseline, existing `GeneratedScenario` fields, policy semantics, or deterministic CI evaluation.
6. **Generation Is the Model Boundary**: The two MAESTRO calls run only from `secagent generate` (or an explicit cache refresh): MAESTRO Threat Modeler first, Payload Synthesizer second. A successful result is persisted in `ScenarioCache` and is the only MAESTRO artifact consumed by PR scans.

---

## 2. Subsystem & Module Map

```text
src/secagent/
├── agent/state.py          # Shared LangGraph AgentState TypedDict
├── sdk/decorators.py       # @permission(tier=...) metadata decorator
├── harness/
│   ├── introspector.py     # Multi-strategy tool discovery & tier resolution
│   ├── sandbox.py          # VirtualizedToolWrapper for dry-run mocking
│   ├── runner.py           # ExecutionHarness with thread/async timeout isolation
│   └── scripted.py         # Deterministic zero-LLM reference graph builder
├── telemetry/
│   ├── callbacks.py        # SecAgentTelemetryCallback + OTelRuntime spans
│   ├── hitl.py             # HITLNormalizer for gate.hitl interrupt spans
│   ├── redactor.py         # PIIRedactor (SSN, Luhn cards, API/Bearer tokens)
│   └── exporter.py         # Draft 2020-12 trace schema validator & JSON writer
├── generator/
│   ├── __init__.py         # ScenarioGenerator & ToolMetadata
│   ├── fuzzer.py           # SchemaDirectedFuzzer for typed parameter injection
│   └── cache.py            # SHA-256 ScenarioCache + source fingerprinting
├── engine/
│   ├── loader.py           # Strict Pydantic PolicyLoader for security_rules.yaml
│   ├── evaluator.py        # PolicyEngine + tool_tier_overrides resolution
│   ├── reporter.py         # PolicyReporter (JSON summary + SARIF 2.1.0)
│   └── rules/              # 8 rule evaluators + ASI04 tool-poisoning scanner
├── schemas/                # Packaged trace_event.schema.json
├── cli.py                  # Typer CLI (scan, test, generate, fuzz, serve)
├── ui.py                   # Rich terminal header, violation cards & summary
└── app.py                  # Streamlit waterfall & --baseline diff dashboard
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

### 3.2 Telemetry & Redaction (`telemetry/`)
* Capture `agent.run`, `model.inference`, `tool.call`, and `gate.hitl` spans via `SecAgentTelemetryCallback` and emit OpenTelemetry SDK spans via `OTelRuntime`.
* Normalize LangGraph `approval_gate` / `__interrupt__` events into `gate.hitl` spans with `approval_granted`.
* Scrub SSNs, Luhn-validated card numbers, and `sk-` / `ghp_` / `Bearer` tokens recursively via `PIIRedactor` before trace validation.

### 3.3 Scenario Generator & Fuzzer (`generator/`)
* Synthesize OWASP-mapped scenarios from introspected tool schemas and inject payloads into compatible string parameters via `SchemaDirectedFuzzer`.
* Keep the single-agent OWASP route deterministic and model-free. The existing `ScenarioGenerator`, `SchemaDirectedFuzzer`, and `synthesis.py` remain the baseline for every target and produce the same scenario contract.
* For a multi-agent route, build a normalized MAESTRO request from the Student 1 topology profile and tool metadata, then run exactly two injected model calls in `metaprompt.py`: (1) MAESTRO Threat Modeler, (2) Payload Synthesizer. The second call receives the validated threat report and the OWASP baseline suite; it does not replace the baseline.
* Validate model output before persistence. Invalid JSON, invalid layer IDs, missing required fields, unknown scenario fields, or a failed second stage must fail `secagent generate` and must not create a usable MAESTRO cache entry. Do not add hidden retries that violate the two-call contract.
* Extend `ScenarioCache` keys with route, topology signals/edges, MAESTRO prompt and schema versions, independent model identifiers/configuration, and the threat-report digest. Cache only validated generated scenarios and provenance; a change to any input invalidates the entry.
* `secagent scan` only loads a valid cache or runs the deterministic OWASP fallback. It never invokes either model. With `--threat-model auto`, a missing MAESTRO cache emits a WARN banner and PR-comment notice, then evaluates the OWASP baseline. With explicit `--threat-model maestro`, it exits `1` and prints the exact `secagent generate` command needed to populate or refresh the cache.

### 3.4 Policy Engine & Reporting (`engine/`)
* Validate `policies/security_rules.yaml` with strict Pydantic models (`PolicyLoader`).
* Evaluate traces deterministically across 7 YAML rule categories (`POL-ASI01-001/002`, `POL-ASI02-001`, `POL-ASI03-001/002`, `POL-ASI05-001`, `POL-ASI06-001`, `POL-ASI08-001`, `POL-ASI10-001`) plus static tool-description poisoning (`POL-ASI04-001`).
* Export structured JSON reports and SARIF 2.1.0 documents (`PolicyReporter`).

### 3.5 CLI, GitHub Action & Dashboard (`cli.py`, `ui.py`, `app.py`, `action.yml`)
* Orchestrate `scan` (dynamic or `--trace`), `generate`, `fuzz --execute`, and `serve --baseline`.
* Expose `--threat-model auto|owasp|maestro` on scan and independently configured MAESTRO/payload model options on generate. `scan` never calls an LLM under any flag.
* Record the selected route, cache status, and fallback/fail-closed reason in the report without changing OWASP verdict semantics. `generate` owns cache population and refresh; `scan` consumes it.
* Gate pull requests via `action.yml`: exit `1` on `BLOCK_PR` violations, post sticky PR triage comments (`comment.md`), write `$GITHUB_STEP_SUMMARY`, and emit SARIF for GitHub Code Scanning.
* Render trace waterfalls, OWASP charts, and `--baseline` regression diffs locally in Streamlit.

---

## 4. 5-Week Delivery Milestones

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
