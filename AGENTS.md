# SecAgent — Agent Instructions

Deterministic CI/CD security gate for autonomous AI agents (OWASP Agentic Top 10, 8/10 categories, SARIF 2.1.0 output). **Zero LLM-as-a-judge.**

## Tooling & Verification
- Package manager: `uv` (`uv.lock` present). Never use global `pip`. If `uv` is not on `PATH` (e.g., local Windows shells), invoke the synced `.venv\Scripts\*` binaries directly (`.venv\Scripts\pytest.exe`, `.venv\Scripts\ruff.exe`, `.venv\Scripts\mypy.exe`, `.venv\Scripts\python.exe`).
- Python: `>=3.11`, line length `100`, Ruff lint (`E, F, I, W, UP, B, S110, BLE001`, ignore `E501`), Mypy (`src/secagent`, `warn_unused_ignores`, `check_untyped_defs`; `disallow_untyped_defs` on `engine/` and `sdk/`).
- Run narrow tests first, then full checks before claiming done:
  - Target test: `uv run pytest tests/test_<module>.py`
  - Full suite: `uv run pytest`
  - Lint & format: `uv run ruff check .` and `uv run ruff format --check .`
  - Typecheck: `uv run mypy src/secagent`
  - CLI entrypoint: `uv run secagent --help`

## Repo Map
- `src/secagent/tiers.py` — Zero-dependency leaf privilege-tier classification module
- `src/secagent/cli.py` & `src/secagent/cli_helpers.py` — Typer CLI (`secagent`) and execution/reporting/MCP helpers
- `src/secagent/engine/` — Policy loader, evaluator, JSON/SARIF reporters, PR Markdown formatter (`markdown.py`), and `rules/` evaluators
- `src/secagent/sdk/` — `@permission` / `SecAgentGuardrail` privilege SDK
- `src/secagent/telemetry/` — OpenTelemetry callbacks (`callbacks.py`), OTLP adapter (`otlp_adapter.py`), HITL normalizer (`hitl.py`), PII redactor (`redactor.py`), and schema exporter (`exporter.py`)
- `src/secagent/generator/` — Scenario generation, fuzzing, caching
- `src/secagent/harness/` & `src/secagent/agent/` — Execution harnesses, sandbox, MCP scanner, and shared LangGraph `AgentState`
- `src/secagent/ui.py` — Rich CLI output helpers (header, violation cards, OWASP scorecard)
- `policies/` — OWASP security rules YAML & custom DSL policies
- `schemas/` — Draft 2020-12 JSON Schemas (`trace_event.schema.json`, `report.schema.json`)
- `scenarios/` & `examples/` — Scenario authoring template (`TEMPLATE.yaml`) and reference agents (`finance_agent`, `devops_agent`, `support_agent`)
- `action.yml` — GitHub Action definition
- `tests/` — Pytest suite (`pythonpath = ["src", "."]`)

## Hard Invariants & Scope
- **Determinism first:** Never introduce external LLM judge calls or flaky network dependencies into core evaluation/CI gates.
- **Fail-closed contracts:** Schema validation, policy loading errors, and exit codes must fail explicitly, never silently pass.
- **Submission scope:** Multi-agent / CSA MAESTRO extension PRs are out of current submission scope unless explicitly requested.
- **Diff discipline:** Do not reformat untouched files, loosen test assertions, or commit scratch report artifacts (`vuln_report.json`, `safe_report.json`, `comment.md`) unless requested.
