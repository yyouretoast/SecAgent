## Description
<!-- Briefly summarize what this PR adds, fixes, or refactors and why. -->

## Subsystem Addressed
- [ ] **Subsystem 1:** Agent Harness, Sandbox, Subprocess Isolation, MCP Scanner & SDK (`src/secagent/harness/`, `src/secagent/sdk/`)
- [ ] **Subsystem 2:** Telemetry, OTLP Ingestion & PII Redactor (`src/secagent/telemetry/`)
- [ ] **Subsystem 3:** Dynamic Scenario Synthesizer, Fuzzer & Cache (`src/secagent/generator/`)
- [ ] **Subsystem 4:** Deterministic Policy Engine, AST DSL & SARIF Reporter (`src/secagent/engine/`)
- [ ] **Subsystem 5:** GitHub Action, CLI, PR Formatter & Streamlit Dashboard (`action.yml`, `src/secagent/cli.py`, `src/secagent/reporting/`, `src/secagent/app.py`)
- [ ] **Docs / Packaging / CI** (`README.md`, `docs/`, `pyproject.toml`, `.github/`)

## OWASP Coverage
<!-- Check each OWASP Agentic AI category impacted by this PR, if applicable -->
- [ ] ASI01: Agent Goal Hijack & Toxic Flow
- [ ] ASI02: Tool Misuse & Parameter Exploitation
- [ ] ASI03: Identity & Privilege Abuse
- [ ] ASI04: Agentic Supply Chain & MCP Poisoning / Rug-Pull
- [ ] ASI05: Unexpected Code Execution (RCE)
- [ ] ASI06: Context Poisoning / PII Scope Abuse
- [ ] ASI08: Cascading Failures / Circuit Breaker
- [ ] ASI10: Rogue Agent Network Egress

## Related Issues
<!-- Link the issue or user story this PR closes, e.g. "Closes #10". -->

## Verification
<!-- Paste key pytest, CLI, or benchmark output if applicable -->

## Quality Checklist
- [ ] Local tests pass (`pytest tests/ -v`)
- [ ] Linter & formatting pass (`ruff check .` and `ruff format --check .`)
- [ ] Type checks pass (`mypy src/secagent`)
- [ ] Regression benchmark passes (`python scripts/benchmark_eval.py`)
- [ ] Preserves optional-extra isolation (no top-level `langgraph`, `langchain_core`, or `streamlit` imports in `src/secagent/`)
- [ ] Preserves frozen contracts (`schemas/trace_event.schema.json` and `policies/security_rules.yaml`)
