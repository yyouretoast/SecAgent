# SecAgent Implementation Plan

| Field | Value |
| :--- | :--- |
| **Program** | DEPI Agentic AI Track Capstone (~2-month delivery / 9 active weeks, `2026-10-05` – `2026-12-08`, repo init `2026-09-22`, 5 engineers) |
| **Status** | **Delivered & Verified (`v0.1.2`)** |
| **Stack** | Python 3.11+, Pydantic v2, OpenTelemetry SDK, Typer, Rich, optional LangGraph & Streamlit |
| **Related Docs** | [RFC-001](RFC-001-architecture.md) · [User Stories](USER_STORIES.md) · [Playbook](PLAYBOOK.md) · [README](../README.md) |

---

## 1. Design Constraints & Frozen Contracts

1. **Deterministic CI Gate:** Policy evaluation runs on structured execution traces in memory without LLM-as-a-judge calls, keeping PR checks fast, free, and reproducible.
2. **Dry-Run Safety:** Mutating and external tool tiers (`pay`, `admin`, `write`, `net`, plus unclassified tools in strict mode) are virtualized during scans so CI runs never trigger real payments, host commands, or outbound HTTP requests.
3. **Frozen Cross-Subsystem Contracts:**

| Producer | Frozen Contract | Consumer(s) |
| :--- | :--- | :--- |
| Subsystem 1 (`harness/`, `sdk/`) | `ToolInfo` / `ToolMetadata` + `HarnessResult` | Subsystem 2 (`telemetry/`), Subsystem 3 (`generator/`), CLI |
| Subsystem 2 (`telemetry/`) | [`schemas/trace_event.schema.json`](../schemas/trace_event.schema.json) (Draft 2020-12) | Subsystem 4 (`engine/`), Dashboard ([`app.py`](../src/secagent/app.py)) |
| Subsystem 4 (`engine/loader.py`) | [`policies/security_rules.yaml`](../policies/security_rules.yaml) | `PolicyEngine`, `SecAgentGuardrail`, `ScenarioGenerator`, CLI |
| Subsystem 4 (`engine/reporter.py`) | `report.json` + SARIF 2.1.0 | [`markdown.py`](../src/secagent/reporting/markdown.py), [`action.yml`](../action.yml), [`app.py`](../src/secagent/app.py) |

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

## 3. Subsystem Responsibilities

### 3.1 Introspection, Harness & SDK (`harness/`, `sdk/`, `examples/`)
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
- Synthesize OWASP-mapped adversarial scenarios and a benign utility baseline from introspected tool schemas via `ScenarioGenerator` and `SchemaDirectedFuzzer`.
- Cache generated suites under `.secagent/cache/` keyed by tool signatures, policy overrides, seed, settings, and AST source fingerprint.

### 3.4 Policy Engine & Reporting (`engine/`)
- Validate [`policies/security_rules.yaml`](../policies/security_rules.yaml) with strict Pydantic models (`PolicyLoader`).
- Evaluate traces deterministically across 9 YAML rule types (7 trace-observable OWASP categories + `trace_expression` AST DSL) plus static `ASI04` tool & MCP manifest scanning.
- Export structured JSON reports (`blocking_violations`, coverage/utility metrics) and SARIF 2.1.0 documents with GitHub Code Scanning `security-severity` scores and `tags`.

### 3.5 CLI, GitHub Action & Dashboard (`cli.py`, `reporting/`, `ui.py`, `app.py`, `action.yml`)
- Orchestrate `scan` (dynamic, isolated, or `--trace`), `scan-mcp`, `generate`, `fuzz --execute`, and `serve --baseline`.
- Gate pull requests via [`action.yml`](../action.yml): exit `1` on `BLOCK_PR` violations, upsert sticky PR triage comments (`comment.md`), write `$GITHUB_STEP_SUMMARY`, and emit SARIF for GitHub Code Scanning.
- Render trace waterfalls, OWASP charts, and `--baseline` regression diffs locally in Streamlit (`127.0.0.1`).

---

## 4. Delivered Milestone Ledger

| Phase / Window | Milestone | Status | Verification Gate |
| :--- | :--- | :---: | :--- |
| **Repo Init (`2026-09-22`) & Weeks 1–3 (`Oct 5–25`)** | Core scaffolding, CLI, Action (`US-5.2`) & telemetry contracts | ✅ Complete | Isolated unit suites + composite `action.yml` & Draft 2020-12 schema |
| **Weeks 4–6 (`Oct 26–Nov 15`)** | Harness, sandbox virtualization, generator & fuzzer integration | ✅ Complete | Candidate runs emit redacted traces & cached attack suites |
| **Week 7 (`Nov 16–22`)** | Policy Engine (`US-4.2`–`US-4.8`), CLI wiring & Streamlit dashboard | ✅ Complete | Full OWASP rule evaluation exits `1` on violating fixtures; `secagent serve` green |
| **Week 8 (`Nov 23–29`)** | OTLP ingestion, MCP scanner, AST DSL, `--isolate` & `SecAgentGuardrail` | ✅ Complete | Framework-agnostic OTLP/MCP lanes, runtime SDK & core wheel packaging |
| **Week 9 (`Nov 30–Dec 9`)** | Security hardening (`v0.1.2`), hosted demo, real OTLP schemas & SARIF parity | ✅ Complete | `568` tests, `ruff`, `mypy`, core wheel, `16` live DeepSeek OTLP traces (`FreightIQ` + live regressions) & live PR `#62` verified |

---

## 5. Verification Command Matrix

| Target | Command |
| :--- | :--- |
| Full test suite (`568` tests) | `uv run pytest tests/ -v` |
| Lint, format & static types | `uv run ruff check . && uv run ruff format --check . && uv run mypy src/secagent` |
| Deterministic rule & OTLP fixture suites | `uv run python scripts/benchmark_eval.py` and `uv run python scripts/benchmark_eval.py --corpus` |
| Core-only wheel smoke test | `uv build --wheel` (verified in CI `Core Wheel Packaging (No LangGraph)`) |
| Reference agent E2E gate | `uv run secagent scan --agent examples.finance_agent.agent:app` |
