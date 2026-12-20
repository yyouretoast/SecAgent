# Changelog

All notable changes to SecAgent are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Repository governance and community health files: `.github/CODEOWNERS`, `CODE_OF_CONDUCT.md`, and `SUPPORT.md`.

### Security
- Added deny-by-default top-level `permissions: {}` and explicit `timeout-minutes` limits to `.github/workflows/secagent-ci.yml`.
- Enabled GitHub immutable releases, `refs/tags/v*` tag protection ruleset, required SHA pinning for Actions, `all_external_contributors` fork PR approval, CodeQL default setup, and `require_last_push_approval`.

## [0.1.3] - 2026-12-14

### Added
- Live DeepSeek (`deepseek-v4.1-flash`) policy-regression OTLP trace suite (`tests/fixtures/recorded_live_regressions/`) and reproducible `scripts/record_live_regressions.py --verify-only` runner.
- Hosted live demo links in `README.md` for the Streamlit audit dashboard and Render `ttyd` Rich CLI shell, plus `workflow_dispatch` support in `.github/workflows/secagent-ci.yml`.

### Fixed
- `secagent fuzz` now validates `--allow-host` with `--isolate`/`--block-network`, forwards `allowed_hosts` into isolated subprocesses, and emits `ERROR` JSON/Markdown reports on isolated crashes.
- `secagent scan --scenarios` without `--agent` now fails closed (`NOT_EVALUATED`, exit `1`) when zero valid scenarios load.
- `secagent scan-mcp` now emits `--output-markdown` when an empty manifest yields `NOT_EVALUATED`.
- `action.yml` now rejects mutually exclusive combinations of `mcp_manifest` and `scan`-only inputs (`agent_entrypoint`, `scenarios`, `trace`, `isolate`, `block_network`, `allow_hosts`, `pass_env`).
- Removed unused `_extract_openinference_messages` helper in `src/secagent/telemetry/otlp_adapter.py`.

## [0.1.2] - 2026-12-09

### Added
- FreightIQ live LangGraph OTLP trace evaluation corpus (`10` traces, `34` spans).
- Hosted Streamlit demo presets (`vuln`, `safe`, `mcp`, `otlp`) and Render `ttyd` CLI demo shell.

### Security
- Cross-platform `--isolate` subprocess sandbox (`_worker.py` preimports, PEP 578 audit hooks, network allowlist).
- Engine hardening (`POL-ASI06-002`), SARIF 2.1.0 deterministic output, MCP rug-pull pin verification, and Typer `0.29` compatibility.

## [0.1.1] - 2026-12-03

### Security
- Policy rule evaluators, recursive PII redactor, execution harness, Rich CLI/dashboard assets, and GitHub Action PR triage integration.

## [0.1.0] - 2026-12-03

### Added
- Initial public release of SecAgent: deterministic OWASP Agentic AI CI/CD security gate (`8/10` categories), `@permission` / `SecAgentGuardrail` SDK, OpenTelemetry `gen_ai.*` trace exporter (Draft 2020-12), SARIF 2.1.0 reporter, composite `action.yml`, and Streamlit baseline diff dashboard.

[Unreleased]: https://github.com/yyouretoast/SecAgent/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/yyouretoast/SecAgent/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/yyouretoast/SecAgent/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/yyouretoast/SecAgent/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/yyouretoast/SecAgent/releases/tag/v0.1.0
