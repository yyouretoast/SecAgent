# Contributing to SecAgent

Thank you for contributing to SecAgent. This guide covers local setup, architectural guardrails, adding new security rules, and our pull request workflow.

---

## 1. Engineering Principles

1. **Contract Stability:** [`schemas/trace_event.schema.json`](../schemas/trace_event.schema.json) and [`policies/security_rules.yaml`](../policies/security_rules.yaml) are frozen cross-subsystem contracts. Schema changes require team consensus and updated contract tests.
2. **Optional-Extra Isolation:** Core modules under [`src/secagent/`](../src/secagent/) must never perform top-level imports of `langgraph`, `langchain_core`, or `streamlit`. Guard optional imports lazily or with `try`/`except ImportError` so `Core Wheel Packaging (No LangGraph)` stays green in CI.
3. **Deterministic CI:** All unit, contract, and benchmark checks must run deterministically with zero external LLM API keys or network dependencies.
4. **Type & Quality Discipline:** Public functions require type annotations. All PRs must pass `pytest`, `ruff check`, `ruff format --check`, `mypy src/secagent`, and `scripts/benchmark_eval.py`.
5. **Security Disclosures:** Report suspected vulnerabilities in SecAgent privately via [SECURITY.md](../SECURITY.md).
6. **Community & Support:** Follow our [Code of Conduct](../CODE_OF_CONDUCT.md); for usage questions or issue triage guidance, see [SUPPORT.md](../SUPPORT.md).

---

## 2. Local Setup

```bash
git clone https://github.com/yyouretoast/SecAgent.git
cd SecAgent

# Recommended (uv, matches uv.lock & CI):
uv sync --extra dev
uv run pytest tests/ -v

# Or using pip:
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest tests/ -v
```

---

## 3. How to Add a New Policy Rule

For simple invariants, prefer [`trace_expression`](../src/secagent/engine/rules/trace_expression.py) in YAML first. To add a new built-in rule type:

1. **Declare schema validation** in [`src/secagent/engine/loader.py`](../src/secagent/engine/loader.py): add your `rule_type` to `SUPPORTED_RULE_TYPES`, `REQUIRED_CONDITION_FIELDS`, `CONDITION_FIELD_TYPES`, and `RULE_ID_PREFIXES`.
2. **Implement a `BaseRule` subclass** under [`src/secagent/engine/rules/`](../src/secagent/engine/rules/) using `self.violation(span, evidence)` and export it from [`rules/__init__.py`](../src/secagent/engine/rules/__init__.py).
3. **Register & test:** Add the evaluator to `RULE_REGISTRY` in [`src/secagent/engine/evaluator.py`](../src/secagent/engine/evaluator.py), add positive + negative unit tests in `tests/`, and add a regression case to [`scripts/benchmark_eval.py`](../scripts/benchmark_eval.py).

---

## 4. Subsystem Map

| Subsystem | Scope | Primary Directory | Deliverable Artifact |
| :--- | :--- | :--- | :--- |
| **Harness & SDK** | Agent introspection, sandbox, isolation, MCP & runtime SDK | [`harness/`](../src/secagent/harness/), [`sdk/`](../src/secagent/sdk/) | Introspector, sandbox, isolator, MCP scanner & `SecAgentGuardrail` |
| **Generator** | Attack synthesis, parameter fuzzing & suite caching | [`generator/`](../src/secagent/generator/) | Dynamic synthesizer, fuzzer & SHA-256 cache |
| **Telemetry & OTLP** | OTel callbacks, OTLP ingestion & redaction | [`telemetry/`](../src/secagent/telemetry/) | OTel `gen_ai.*` callbacks, OTLP adapter & PII redactor |
| **Policy Engine** | Declarative OWASP rules, AST DSL & reporting | [`engine/`](../src/secagent/engine/) | Strict YAML loader, 9 trace rule evaluators (10 YAML rules) & SARIF reporter |
| **Action, CLI & UI** | CI gate, CLI commands & local/hosted dashboard | [`action.yml`](../action.yml), [`cli.py`](../src/secagent/cli.py), [`app.py`](../src/secagent/app.py), [`dashboard/`](../src/secagent/dashboard/), [`reporting/`](../src/secagent/reporting/) | Composite Action, Typer CLI, PR formatter & Streamlit UI |

---

## 5. Pull Request Workflow

1. Create a focused branch following our naming convention (`feat/<story-id>-<short-name>`, `fix/<issue>-<short-name>`, or `docs/<short-name>`):
   ```bash
   git checkout -b feat/us4-9-custom-rule
   ```
2. **One story or focused change per PR** so `main` stays green and easy to review.
3. Run the full local verification suite before pushing:
   ```bash
   uv run pytest tests/ -v
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy src/secagent
   uv run python scripts/benchmark_eval.py
   uv run python scripts/benchmark_eval.py --corpus
   uv run python scripts/record_live_regressions.py --verify-only
   ```
4. Open a pull request against `main` using [`.github/pull_request_template.md`](../.github/pull_request_template.md). Merging requires a passing `OWASP Policy Invariants & Action Gate` CI check and review approval.
