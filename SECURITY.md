# Security Policy

## Supported Versions

SecAgent is currently in pre-1.0 (`0.1.x`) development. Security patches are released from the `main` branch.

| Version | Supported |
| :--- | :---: |
| `0.1.x` / `main` | ✅ |
| `< 0.1.0` | ❌ |

---

## Security Model & Trust Boundaries

Because SecAgent audits untrusted prompts, traces, policies, and agent code, its internal defenses are explicit about what each layer guarantees and what remains a host responsibility:

| Surface | Built-In Defense | Trust Boundary / Limitation |
| :--- | :--- | :--- |
| **Dry-Run Sandbox** ([`sandbox.py`](src/secagent/harness/sandbox.py)) | Virtualizes `pay`, `admin`, `write`, `net` (and unclassified tools in strict mode) so mutating tools return mock responses. | Requires tools to be discoverable via LangGraph `ToolNode`, `tools` attributes, or `@permission`; fails closed unless `--allow-live-tools` is passed. |
| **Subprocess Isolation** ([`isolated.py`](src/secagent/harness/isolated.py), [`_worker.py`](src/secagent/harness/_worker.py)) | Runs untrusted agents in sanitized-env child processes with hard `proc.kill()` timeouts and PEP 578 audit hooks (`--block-network`) blocking Python sockets, DNS (`getaddrinfo`/`gethostbyname`/`gethostbyaddr`/`getnameinfo`), `subprocess.Popen`, `os.system`, `os.exec`, `os.spawn`, `os.posix_spawn`, `os.startfile`, and `_winapi.CreateProcess`. | Defense-in-depth for pure-Python code, **not** an OS VM. Native C extensions, `ctypes`, or direct Windows `_overlapped` C-extension calls can bypass Python audit hooks; wrap CI runners in containers/seccomp when scanning hostile binaries. |
| **Policy Expression DSL** ([`trace_expression.py`](src/secagent/engine/rules/trace_expression.py)) | Zero-`eval` AST allowlist blocking dunder/private access, dynamic callables, string `*`/`%` amplification, and enforcing AST node (`256`), depth (`32`), size (`100k`), and int-width (`2048`-bit) caps. | Regexes in `matches()` rely on Python's `re` engine; review third-party policy YAML before enabling untrusted regexes. |
| **MCP Manifest Loader** ([`mcp_scanner.py`](src/secagent/harness/mcp_scanner.py)) | Enforces base-directory path containment and cycle detection on referenced `mcpServers.*.manifest` files. | Static inspection only; does not execute remote MCP servers. |
| **PII & Secret Redactor** ([`redactor.py`](src/secagent/telemetry/redactor.py)) | Recursively scrubs SSNs, Luhn-valid cards, PEM private keys, URI credentials, JWTs, Bearer tokens, and common cloud/API prefixes before trace export. | Pattern-based best effort; do not treat trace JSON as safe for public disclosure without reviewing custom secret formats. |
| **Audit Dashboard** ([`app.py`](src/secagent/app.py), `secagent serve`) | Local `secagent serve` binds to `127.0.0.1` and enforces working-directory/base-dir path containment. Hosted demo mode (`SECAGENT_HOSTED_DEMO` / `?preset=`) disables server-side filesystem path inputs and accepts only built-in presets or uploaded JSON. | Do **not** expose local filesystem mode (`--report`) behind an unauthenticated public reverse proxy. |

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities in SecAgent itself (such as sandbox escapes, path traversal, policy bypasses, or DoS in the scanner).

1. Report privately via GitHub **Security Advisories**: [`Security → Advisories → Report a vulnerability`](https://github.com/yyouretoast/SecAgent/security/advisories/new).
2. Include a minimal reproduction (trace JSON, policy YAML, MCP manifest, or CLI command) and expected vs. observed behavior.
3. **Response targets:**
   - **Acknowledgement:** within **72 hours**
   - **Triage & severity assessment:** within **7 days**
   - **Fix & coordinated disclosure:** prioritized on `main` with credit in release notes (unless anonymity is requested)
