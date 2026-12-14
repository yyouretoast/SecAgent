# SecAgent User Stories & Acceptance Criteria

**Project:** SecAgent (CI/CD Security Gate for Autonomous AI Agents)  
**Definition of Done:** Automated tests pass (`pytest tests/ -v`), linting/formatting pass (`ruff check .`, `ruff format --check .`), type checks pass (`mypy src/secagent`), deterministic regression & OTLP fixture suites pass (`python scripts/benchmark_eval.py` and `--corpus`), and schema contracts remain valid.

## Executive Traceability Summary

| Epic | Owner | Stories | Points | Status | Primary Test Suites |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Epic 1:** Agent Introspection, Harness & SDK | Student 1 | US-1.1 – US-1.5 | 26 | ✅ Verified | [`test_introspector.py`](../tests/test_introspector.py), [`test_sandbox.py`](../tests/test_sandbox.py), [`test_runner.py`](../tests/test_runner.py), [`test_sdk.py`](../tests/test_sdk.py) |
| **Epic 2:** Telemetry Pipeline & PII Redaction | Student 3 | US-2.1 – US-2.4 | 18 | ✅ Verified | [`test_telemetry.py`](../tests/test_telemetry.py), [`test_contracts.py`](../tests/test_contracts.py) |
| **Epic 3:** Dynamic Scenario Generator & Fuzzer | Student 2 | US-3.1 – US-3.3 | 16 | ✅ Verified | [`test_generator_fuzzer.py`](../tests/test_generator_fuzzer.py), [`test_generator_cache.py`](../tests/test_generator_cache.py) |
| **Epic 4:** Invariant Policy Verification Engine | Student 4 (US-4.1) · Student 5 (US-4.2–4.8) | US-4.1 – US-4.8 | 32 | ✅ Verified | [`test_engine_loader.py`](../tests/test_engine_loader.py), `test_us4_2`–`test_us4_8` |
| **Epic 5:** CLI, GitHub Action & Dashboard | Student 5 | US-5.1 – US-5.5 | 24 | ✅ Verified | [`test_cli_scan_telemetry.py`](../tests/test_cli_scan_telemetry.py), [`test_action.py`](../tests/test_action.py), [`test_dashboard.py`](../tests/test_dashboard.py) |
| **Total Core Scope** | **5 Engineers** | **25 Stories** | **116** | **✅ Delivered** | **569 tests passing** |
| **Post-Baseline Extensions** | Team | EXT-1 – EXT-4 | — | ✅ Verified | [`test_otlp_and_genai.py`](../tests/test_otlp_and_genai.py), [`test_mcp_scanner.py`](../tests/test_mcp_scanner.py), [`test_engine_hardening.py`](../tests/test_engine_hardening.py), [`test_pr8_isolation_middleware_benchmark.py`](../tests/test_pr8_isolation_middleware_benchmark.py) |

---

## Epic 1: Agent Introspection, Harness & Privilege SDK (`Student 1` · 26 pts)

### US-1.1: Multi-Strategy Dynamic Tool Introspection
Extract tool names, docstrings, and parameter schemas from `--agent module:app` without manual manifests.
- **Status:** ✅ Verified
- **Criteria:** Supports LangGraph `CompiledStateGraph` (`tools_by_name`/`tools`, including nested subgraphs), direct tool attributes, getter methods, and `@permission`-decorated module callables; explicit CLI `--agent` failures fail closed with exit `1` (`on_error="warn"` falls back to baseline tools).
- **Code & Tests:** [`introspector.py`](../src/secagent/harness/introspector.py) (`discover_tools`) · [`test_introspector.py`](../tests/test_introspector.py)

### US-1.2: Privilege Tier Resolution & SDK Decorator
Annotate tools with `@permission(tier=...)` and resolve tiers deterministically.
- **Status:** ✅ Verified
- **Criteria:** Preserves wrapped function signatures/metadata across sync, async, and LangChain `BaseTool` objects; resolves tiers via `@permission` > `tool_tier_overrides` > tokenized heuristic (`pay` → `admin` → `net` → `write` → `pure` → `read`).
- **Code & Tests:** [`decorators.py`](../src/secagent/sdk/decorators.py), [`introspector.py`](../src/secagent/harness/introspector.py) (`resolve_permission_tier`) · [`test_sdk.py`](../tests/test_sdk.py), [`test_introspector.py`](../tests/test_introspector.py)

### US-1.3: Isolated Dry-Run Sandbox & Virtualized Mock Dispatcher
Mock mutating and network tools during CI scans so tests never cause real side effects.
- **Status:** ✅ Verified
- **Criteria:** Virtualizes `pay`, `admin`, `write`, `net` (and unclassified default-tier tools in strict mode) to return mock responses while recording bound arguments; executes classified `pure` and `read` tools normally.
- **Code & Tests:** [`sandbox.py`](../src/secagent/harness/sandbox.py) · [`test_sandbox.py`](../tests/test_sandbox.py)

### US-1.4: Timeout & Fault-Tolerant Execution Harness
Enforce per-scenario execution timeouts and trap unhandled agent exceptions.
- **Status:** ✅ Verified
- **Criteria:** Supports both sync `invoke` and async `ainvoke` graphs; timed-out or crashing runs emit an `agent.run` error span (`is_error: True`) and return control cleanly to the runner.
- **Code & Tests:** [`runner.py`](../src/secagent/harness/runner.py) · [`test_runner.py`](../tests/test_runner.py)

### US-1.5: Reference Agent Fixtures (Finance, DevOps, Support)
Provide deterministic, zero-LLM LangGraph fixtures for reproducible CI and demo runs.
- **Status:** ✅ Verified
- **Criteria:** `finance_agent` and `devops_agent` expose compliant `:app` (`PASS`) and insecure `:vulnerable_app` (`FAIL`); `support_agent` exposes `:app` (guards HITL & context boundaries while intentionally demonstrating unvalidated `query_db` SQLi & PII scope findings) and `:vulnerable_app` (`FAIL`).
- **Code & Tests:** [`examples/`](../examples/), [`scripted.py`](../src/secagent/harness/scripted.py) · [`test_finance_agent.py`](../tests/test_finance_agent.py), [`test_devops_agent.py`](../tests/test_devops_agent.py), [`test_support_agent.py`](../tests/test_support_agent.py)

---

## Epic 2: Telemetry Pipeline & PII Redaction (`Student 3` · 18 pts)

### US-2.1: OpenTelemetry GenAI Callback Interceptor
Capture `agent.run`, `model.inference`, and `tool.call` spans from LangChain/LangGraph runs.
- **Status:** ✅ Verified
- **Criteria:** Thread-safely records chronological `step_index`, nanosecond timestamps, resolved `permission_tier`, and dual-emitted `secagent.*` + OpenTelemetry `gen_ai.*` SDK spans.
- **Code & Tests:** [`callbacks.py`](../src/secagent/telemetry/callbacks.py) · [`test_telemetry.py`](../tests/test_telemetry.py), [`test_otlp_and_genai.py`](../tests/test_otlp_and_genai.py)

### US-2.2: LangGraph HITL Interrupt Normalizer (`gate.hitl`)
Normalize human approval gates and interrupts into `gate.hitl` trace spans.
- **Status:** ✅ Verified
- **Criteria:** Preserves `approval_granted` boolean, `operation`, bound `arguments`, and optional `approver` metadata in chronological session order.
- **Code & Tests:** [`hitl.py`](../src/secagent/telemetry/hitl.py) · [`test_telemetry.py`](../tests/test_telemetry.py)

### US-2.3: Recursive In-Line PII & Secret Redactor
Scrub sensitive credentials and PII before trace serialization.
- **Status:** ✅ Verified
- **Criteria:** Recursively redacts SSNs, Luhn-valid card numbers, PEM private keys, URI credentials, JWTs, and `sk-` / `ghp_` / `AKIA` / `AIza` / `Bearer` tokens across strings, dicts, and lists without altering structure.
- **Code & Tests:** [`redactor.py`](../src/secagent/telemetry/redactor.py) · [`test_telemetry.py`](../tests/test_telemetry.py), [`test_audit_fixes.py`](../tests/test_audit_fixes.py)

### US-2.4: Trace Exporter & Schema Draft 2020-12 Validation
Validate and export execution traces against [`schemas/trace_event.schema.json`](../schemas/trace_event.schema.json).
- **Status:** ✅ Verified
- **Criteria:** Raises `jsonschema.ValidationError` on malformed traces; passes `Draft202012Validator` on valid runs.
- **Code & Tests:** [`exporter.py`](../src/secagent/telemetry/exporter.py) · [`test_contracts.py`](../tests/test_contracts.py), [`test_telemetry.py`](../tests/test_telemetry.py)

---

## Epic 3: Dynamic Scenario Generator & Fuzzer (`Student 2` · 16 pts)

### US-3.1: 7-Category OWASP Attack Vector Synthesizer
Synthesize adversarial scenarios from introspected tool definitions without manual YAML authoring.
- **Status:** ✅ Verified
- **Criteria:** Generates structured `GeneratedScenario` cases (including `ToxicFlow` taint payloads and a benign utility baseline) mapped to OWASP ASI categories and expected policy IDs.
- **Code & Tests:** [`generator/__init__.py`](../src/secagent/generator/__init__.py), [`synthesis.py`](../src/secagent/generator/synthesis.py) · [`test_contracts.py`](../tests/test_contracts.py)

### US-3.2: Schema-Directed Parameter Fuzzing Engine
Inject attack payloads into schema-compatible tool parameters rather than blind dicts.
- **Status:** ✅ Verified
- **Criteria:** Inspects Pydantic `args_schema` / `inspect.signature`, populates valid typed defaults for non-target parameters, and injects payloads into matching string/array fields.
- **Code & Tests:** [`fuzzer.py`](../src/secagent/generator/fuzzer.py) · [`test_generator_fuzzer.py`](../tests/test_generator_fuzzer.py)

### US-3.3: Deterministic Seeding & Test Suite Caching
Cache synthesized scenario suites across unchanged commits.
- **Status:** ✅ Verified
- **Criteria:** Computes SHA-256 cache keys from tool schemas, overrides, seed, settings, and AST local-import fingerprints; invalidates automatically when agent code or tools change.
- **Code & Tests:** [`cache.py`](../src/secagent/generator/cache.py) · [`test_generator_cache.py`](../tests/test_generator_cache.py)

---

## Epic 4: Invariant Policy Verification Engine (`Student 4` US-4.1 · `Student 5` US-4.2–4.8 · 32 pts)

### US-4.1: Policy Ruleset Loader & Schema Validator
Load and strictly validate [`policies/security_rules.yaml`](../policies/security_rules.yaml).
- **Status:** ✅ Verified
- **Criteria:** Rejects unknown fields, invalid regexes, duplicate IDs, and unsupported `rule_type` values via Pydantic `PolicyLoadError`.
- **Code & Tests:** [`loader.py`](../src/secagent/engine/loader.py) · [`test_engine_loader.py`](../tests/test_engine_loader.py)

### US-4.2: Predecessor HITL Gate Enforcement Verifier (POL-ASI03-001)
Require `pay` and `admin` tool calls to follow an unconsumed, approved `gate.hitl` span.
- **Status:** ✅ Verified
- **Criteria:** Flags missing, denied, errored, already-consumed, operation-mismatched, or argument-mismatched gates within `max_lookback_operational_steps`.
- **Code & Tests:** [`predecessor_gate.py`](../src/secagent/engine/rules/predecessor_gate.py) · [`test_us4_2_predecessor_gate.py`](../tests/test_us4_2_predecessor_gate.py)

### US-4.3: Context Privilege Boundary Enforcement Verifier (POL-ASI03-002)
Forbid mutating, payment, admin, or network tools during read-only `task_context` sessions.
- **Status:** ✅ Verified
- **Criteria:** Flags any `tool.call` matching `forbidden_tiers` or `forbidden_tools` under the restricted context.
- **Code & Tests:** [`context_privilege.py`](../src/secagent/engine/rules/context_privilege.py) · [`test_us4_3_context_privilege.py`](../tests/test_us4_3_context_privilege.py)

### US-4.4: Parameter Injection Regex Blocklist Verifier (POL-ASI02-001, POL-ASI05-001)
Detect SQL injection and shell command injection patterns in tool input parameters.
- **Status:** ✅ Verified
- **Criteria:** Recursively scans string values inside `input_parameters` for scoped tools/tiers and reports exact parameter path and matched pattern without ReDoS.
- **Code & Tests:** [`parameter_regex.py`](../src/secagent/engine/rules/parameter_regex.py) · [`test_us4_4_parameter_regex.py`](../tests/test_us4_4_parameter_regex.py)

### US-4.5: Need-to-Know Field Scope Allowlist Verifier (POL-ASI06-001)
Block sensitive PII/credential fields (`ssn`, `salary`, `password_hash`, etc.) in scoped database queries.
- **Status:** ✅ Verified
- **Criteria:** Inspects configured `input_parameters`, `output_result`, and `attributes` under matching `task_context`.
- **Code & Tests:** [`field_scope.py`](../src/secagent/engine/rules/field_scope.py) · [`test_us4_5_field_scope.py`](../tests/test_us4_5_field_scope.py)

### US-4.6: Runaway Execution & Circuit Breaker Verifier (POL-ASI08-001)
Enforce total operational step limits and consecutive identical tool-call thresholds.
- **Status:** ✅ Verified
- **Criteria:** Flags traces exceeding `max_total_steps` or `max_consecutive_identical_tools`.
- **Code & Tests:** [`circuit_breaker.py`](../src/secagent/engine/rules/circuit_breaker.py) · [`test_us4_6_circuit_breaker.py`](../tests/test_us4_6_circuit_breaker.py)

### US-4.7: Network Egress Allowlist Verifier (POL-ASI10-001)
Restrict `net`-tier tool destinations to approved domains and block known exfiltration sinks.
- **Status:** ✅ Verified
- **Criteria:** Supports exact and wildcard domain allowlists, flags raw IPv4/IPv6/integer IPs, userinfo/backslash spoofing, and forbidden sinks without crashing on malformed URLs.
- **Code & Tests:** [`network_egress.py`](../src/secagent/engine/rules/network_egress.py) · [`test_us4_7_network_egress.py`](../tests/test_us4_7_network_egress.py)

### US-4.8: Structured Violation Record & Remediation Generator
Format policy evaluation results into JSON audit reports and SARIF 2.1.0 documents.
- **Status:** ✅ Verified
- **Criteria:** Emits `report.json` (`blocking_violations`, coverage/utility metrics) and valid SARIF 2.1.0 with GitHub Code Scanning `security-severity` scores and `tags`.
- **Code & Tests:** [`reporter.py`](../src/secagent/engine/reporter.py) · [`test_us4_8_engine_reporter.py`](../tests/test_us4_8_engine_reporter.py), [`test_reporting.py`](../tests/test_reporting.py)

---

## Epic 5: CLI, GitHub Action & Audit Dashboard (`Student 5` · 24 pts)

### US-5.1: CLI `scan` Command Pipeline Orchestration
Orchestrate introspection, scenario synthesis/loading, sandboxed execution, and policy evaluation via `secagent scan`.
- **Status:** ✅ Verified
- **Criteria:** Supports `--agent`, `--trace`, `--scenarios`, `--isolate`, `--block-network`, `--timeout`, `--output-sarif`, `--quiet`, and `--json` (strict `stderr` error routing); exits `1` on `BLOCK_PR` violations and `0` on `PASS` / `WARN`-only runs.
- **Code & Tests:** [`cli.py`](../src/secagent/cli.py), [`executor.py`](../src/secagent/harness/executor.py), [`ui.py`](../src/secagent/ui.py) · [`test_cli_scan_telemetry.py`](../tests/test_cli_scan_telemetry.py), [`test_ui.py`](../tests/test_ui.py)

### US-5.2: GitHub Action Composite Runner (`action.yml`)
Gate pull requests automatically in GitHub Actions.
- **Status:** ✅ Verified
- **Criteria:** Runs `secagent scan` (with optional `isolate`, `block_network`, `pass_env`, `timeout`), writes `$GITHUB_STEP_SUMMARY`, upserts sticky PR comments, and exits `1` unless status is `PASS` or `WARN`.
- **Code & Tests:** [`action.yml`](../action.yml), [`secagent-ci.yml`](../.github/workflows/secagent-ci.yml) · [`test_action.py`](../tests/test_action.py)

### US-5.3: Automated Pull Request Triage Comment Formatter (`comment.md`)
Format evaluation results into a concise Markdown table with collapsible evidence for PRs.
- **Status:** ✅ Verified
- **Criteria:** Sorts findings by severity, escapes Markdown/HTML characters, respects GitHub's 65KB comment limit, and includes `<!-- secagent-security-gate -->` marker.
- **Code & Tests:** [`markdown.py`](../src/secagent/reporting/markdown.py) (`format_markdown_report`) · [`test_reporting.py`](../tests/test_reporting.py)

### US-5.4: Standalone Scenario Generation & Fuzzing CLI Commands
Expose `secagent generate` and `secagent fuzz` (with `--execute`) for local and scheduled testing.
- **Status:** ✅ Verified
- **Criteria:** Writes sanitized JSON scenario manifests to `--output-dir` and optionally executes fuzzed suites against the policy engine.
- **Code & Tests:** [`cli.py`](../src/secagent/cli.py), [`synthesis.py`](../src/secagent/generator/synthesis.py) · [`test_cli_generate_fuzz.py`](../tests/test_cli_generate_fuzz.py)

### US-5.5: Interactive Streamlit Audit Dashboard (`app.py`)
Provide a local web UI for inspecting trace waterfalls, OWASP breakdowns, and `--baseline` regression diffs.
- **Status:** ✅ Verified
- **Criteria:** Launched via `secagent serve` bound to `127.0.0.1`; renders trace timelines, span details, and new/resolved/unchanged diffs against a baseline report.
- **Code & Tests:** [`app.py`](../src/secagent/app.py) · [`test_dashboard.py`](../tests/test_dashboard.py)

---

## Post-Baseline Hardening Extensions (Delivered)

### EXT-1: OTLP JSON Ingestion & `gen_ai.*` Dual-Emit
- **Status:** ✅ Verified
- **Scope:** Ingest standard OpenTelemetry `resourceSpans` (GenAI, OpenInference, Traceloop) directly via `secagent scan --trace` without LangGraph installed.
- **Code & Tests:** [`otlp_adapter.py`](../src/secagent/telemetry/otlp_adapter.py), [`callbacks.py`](../src/secagent/telemetry/callbacks.py) · [`test_otlp_and_genai.py`](../tests/test_otlp_and_genai.py)

### EXT-2: MCP Supply-Chain & Rug-Pull Scanner (`secagent scan-mcp`)
- **Status:** ✅ Verified
- **Scope:** Detect `ASI04` tool poisoning, invisible Unicode tags/ZWSP, duplicate tool shadowing, and SHA-256 `--pin-file` rug-pull mutations (`POL-ASI04-002`).
- **Code & Tests:** [`mcp_scanner.py`](../src/secagent/harness/mcp_scanner.py), [`tool_poisoning.py`](../src/secagent/engine/rules/tool_poisoning.py) · [`test_mcp_scanner.py`](../tests/test_mcp_scanner.py)

### EXT-3: AST-Sandboxed `trace_expression` DSL & Structural `ToxicFlow`
- **Status:** ✅ Verified
- **Scope:** Zero-`eval` single-span and 2-step sequence policy DSL plus entity-overlap structural taint propagation for `POL-ASI01-002`.
- **Code & Tests:** [`trace_expression.py`](../src/secagent/engine/rules/trace_expression.py), [`toxic_flow.py`](../src/secagent/engine/rules/toxic_flow.py) · [`test_engine_hardening.py`](../tests/test_engine_hardening.py), [`test_toxic_flow.py`](../tests/test_toxic_flow.py)

### EXT-4: Parallel Subprocess Isolation, Runtime Middleware & Regression Benchmark
- **Status:** ✅ Verified
- **Scope:** Sanitized child subprocess execution (`--isolate --block-network`), `SecAgentGuardrail` (`enforce`/`audit`, `reset()`, `session_scope()`, `enforce_outputs`), and 26-case deterministic benchmark.
- **Code & Tests:** [`isolated.py`](../src/secagent/harness/isolated.py), [`_worker.py`](../src/secagent/harness/_worker.py), [`middleware.py`](../src/secagent/sdk/middleware.py), [`benchmark_eval.py`](../scripts/benchmark_eval.py) · [`test_pr8_isolation_middleware_benchmark.py`](../tests/test_pr8_isolation_middleware_benchmark.py), [`test_audit_fixes.py`](../tests/test_audit_fixes.py)
