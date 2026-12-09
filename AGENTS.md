# SecAgent — Agent Instructions

Deterministic CI/CD security gate for autonomous AI agents (OWASP Agentic Top 10, 8/10 categories, SARIF 2.1.0 output). **Zero LLM-as-a-judge.**

## Tooling & Verification
- Package manager: `uv` (`uv.lock` present). Never use global `pip`. If `uv` is not on `PATH` (e.g., local Windows shells), invoke the synced `.venv\Scripts\*` binaries directly (`.venv\Scripts\pytest.exe`, `.venv\Scripts\ruff.exe`, `.venv\Scripts\mypy.exe`, `.venv\Scripts\python.exe`).
- Python: `>=3.11`, line length `100`, Ruff lint (`E, F, I, W, UP`, ignore `E501`), Mypy (`src/secagent`).
- Run narrow tests first, then full checks before claiming done:
  - Target test: `uv run pytest tests/test_<module>.py`
  - Full suite: `uv run pytest`
  - Lint & format: `uv run ruff check .` and `uv run ruff format --check .`
  - Typecheck: `uv run mypy src/secagent`
  - CLI entrypoint: `uv run secagent --help`

## Repo Map
- `src/secagent/cli.py` — Typer CLI (`secagent`)
- `src/secagent/engine/` — Policy loader, evaluator, SARIF/JSON/Markdown reporters
- `src/secagent/sdk/` — `@permission` / `SecAgentGuardrail` privilege SDK
- `src/secagent/telemetry/` — OpenTelemetry span capture & fallbacks
- `src/secagent/generator/` — Scenario generation, fuzzing, caching
- `src/secagent/harness/` & `src/secagent/agent/` — Reference agents & test harnesses
- `src/secagent/app.py` & `src/secagent/ui.py` — Streamlit dashboard
- `policies/` — OWASP security rules YAML & custom DSL policies
- `schemas/` — JSON Schemas for reports/configs
- `scenarios/` & `examples/` — Attack/benign scenarios and sample agents
- `action.yml` — GitHub Action definition
- `tests/` — Pytest suite (`pythonpath = ["src", "."]`)

## Hard Invariants & Scope
- **Determinism first:** Never introduce external LLM judge calls or flaky network dependencies into core evaluation/CI gates.
- **Fail-closed contracts:** Schema validation, policy loading errors, and exit codes must fail explicitly, never silently pass.
- **Submission scope:** Multi-agent / CSA MAESTRO extension PRs are out of current submission scope unless explicitly requested.
- **Diff discipline:** Do not reformat untouched files, loosen test assertions, or commit scratch report artifacts (`vuln_report.json`, `safe_report.json`, `comment.md`) unless requested.
