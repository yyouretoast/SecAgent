"""Restricted interactive PTY shell for hosting SecAgent's Rich CLI via ttyd."""

from __future__ import annotations

import importlib
import os
import re
import shlex
import shutil
import signal
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from secagent import __version__
from secagent.ui import render_welcome_banner

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DASHBOARD_URL = "https://secagent-fk88xfnh8t9kavvgrdwzga.streamlit.app"
COMMAND_TIMEOUT_SECONDS = 45
IDLE_TIMEOUT_SECONDS = int(os.environ.get("SECAGENT_DEMO_IDLE_TIMEOUT", "600") or "600")

ALLOWED_SUBCOMMANDS = frozenset({"scan", "test", "scan-mcp", "fuzz", "generate", "serve"})
ALLOWED_AGENT_MODULES = frozenset(
    {
        "examples.finance_agent.agent",
        "examples.devops_agent.agent",
        "examples.support_agent.agent",
    }
)
_AGENT_ATTR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

BLOCKED_FLAGS = frozenset({"--allow-live-tools", "--pass-env"})

SHORTCUT_COMMANDS: dict[str, tuple[str, str, str | None]] = {
    "1": (
        "Scan vulnerable finance agent (FAIL + CRIT/HIGH violations)",
        "secagent scan --agent examples.finance_agent.agent:vulnerable_app "
        "--output-report report.json --output-sarif vuln.sarif",
        "vuln",
    ),
    "2": (
        "Scan compliant finance agent (PASS)",
        "secagent scan --agent examples.finance_agent.agent:app --output-report safe_report.json",
        "safe",
    ),
    "3": (
        "Audit poisoned MCP manifest (ASI04 supply-chain scan)",
        "secagent scan-mcp tests/fixtures/mcp/sample_mcp_manifest.json "
        "--output-report mcp_report.json",
        "mcp",
    ),
    "4": (
        "Fuzz tool policy boundaries (secagent fuzz --execute)",
        "secagent fuzz --agent examples.finance_agent.agent:vulnerable_app "
        "--iterations 5 --execute --output-report fuzz_report.json",
        "vuln",
    ),
}

_INPUT_PATH_FLAGS = frozenset(
    {
        "--policies",
        "-p",
        "--scenarios",
        "-s",
        "--trace",
        "-t",
        "--report",
        "-r",
        "--baseline",
        "-b",
    }
)
_OUTPUT_PATH_FLAGS = frozenset(
    {
        "--output-report",
        "--output-markdown",
        "--output-sarif",
        "--output-dir",
    }
)


@dataclass(frozen=True)
class ValidationResult:
    """Validated ``secagent`` invocation or user-facing error."""

    ok: bool
    args: tuple[str, ...] = ()
    subcommand: str | None = None
    preset_hint: str | None = None
    error: str | None = None


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _validate_agent_spec(spec: str) -> bool:
    if ":" in spec:
        module, attr = spec.split(":", 1)
        return module in ALLOWED_AGENT_MODULES and bool(_AGENT_ATTR_RE.match(attr))
    return spec in ALLOWED_AGENT_MODULES


def _resolve_input_path(raw: str, *, session_dir: Path, repo_root: Path) -> Path | None:
    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        session_candidate = (session_dir / candidate).resolve()
        if _is_within(session_candidate, session_dir) and session_candidate.exists():
            return session_candidate
        resolved = (repo_root / candidate).resolve()

    if _is_within(resolved, session_dir) and resolved.exists():
        return resolved

    for allowed_dir in ("tests/fixtures", "policies", "scenarios", "examples"):
        allowed_root = (repo_root / allowed_dir).resolve()
        if _is_within(resolved, allowed_root) and resolved.exists():
            return resolved
    return None


def _resolve_output_path(raw: str, *, session_dir: Path) -> Path | None:
    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (session_dir / candidate).resolve()
    if _is_within(resolved, session_dir):
        return resolved
    return None


def _split_flag_token(token: str) -> tuple[str, str | None]:
    if token.startswith("--") and "=" in token:
        flag, val = token.split("=", 1)
        return flag, val
    return token, None


def _infer_preset_hint(args: Sequence[str], subcommand: str | None) -> str | None:
    joined = " ".join(args)
    if subcommand == "scan-mcp" or "sample_mcp_manifest" in joined or "mcp_report.json" in joined:
        return "mcp"
    if "sample_otlp_trace" in joined or "otlp_report.json" in joined:
        return "otlp"
    if (
        "examples.finance_agent.agent:app" in joined and "vulnerable_app" not in joined
    ) or "safe_report.json" in joined:
        return "safe"
    if "vulnerable_app" in joined or "vuln_report.json" in joined:
        return "vuln"
    return None


def validate_secagent_args(
    raw_args: Sequence[str],
    *,
    session_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> ValidationResult:
    """Validate and rewrite ``secagent`` CLI arguments for safe sandboxed execution."""
    if not raw_args:
        return ValidationResult(ok=True, args=(), subcommand=None)

    first = raw_args[0]
    if first in {"--help", "-h", "--version", "-V"} and len(raw_args) == 1:
        return ValidationResult(ok=True, args=(first,), subcommand=None)

    if first not in ALLOWED_SUBCOMMANDS:
        return ValidationResult(
            ok=False,
            error=(
                f"Subcommand '{first}' is not permitted in the public demo. "
                f"Allowed: {', '.join(sorted(ALLOWED_SUBCOMMANDS))}"
            ),
        )

    subcommand = first
    sanitized: list[str] = [subcommand]
    idx = 1
    while idx < len(raw_args):
        token = raw_args[idx]
        flag, inline_val = _split_flag_token(token)

        if flag in BLOCKED_FLAGS:
            return ValidationResult(
                ok=False,
                error=f"Flag '{flag}' is disabled in the public demo sandbox.",
            )

        if flag in {"--help", "-h"}:
            sanitized.append(flag)
            idx += 1
            continue

        if flag in {"--agent", "-a"}:
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error=f"Missing value for {flag}.")
                idx += 1
                val = raw_args[idx]
            if not _validate_agent_spec(val):
                allowed = ", ".join(sorted(ALLOWED_AGENT_MODULES))
                return ValidationResult(
                    ok=False,
                    error=f"Demo --agent must target a built-in example ({allowed}).",
                )
            sanitized.extend([flag, val])
            idx += 1
            continue

        if flag in {"--port", "-p"} and subcommand == "serve":
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error=f"Missing port for {flag}.")
                idx += 1
                val = raw_args[idx]
            try:
                port_num = int(val)
            except ValueError:
                return ValidationResult(ok=False, error=f"Invalid port for {flag}: {val}")
            if port_num < 1 or port_num > 65535:
                return ValidationResult(ok=False, error=f"{flag} must be between 1 and 65535.")
            sanitized.extend([flag, str(port_num)])
            idx += 1
            continue

        if flag in _INPUT_PATH_FLAGS:
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error=f"Missing path for {flag}.")
                idx += 1
                val = raw_args[idx]
            resolved = _resolve_input_path(val, session_dir=session_dir, repo_root=repo_root)
            if resolved is None:
                return ValidationResult(
                    ok=False,
                    error=f"Input path '{val}' must exist inside your session or built-in fixtures.",
                )
            sanitized.extend([flag, str(resolved)])
            idx += 1
            continue

        if flag in _OUTPUT_PATH_FLAGS or flag in {"-o", "-m"}:
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error=f"Missing path for {flag}.")
                idx += 1
                val = raw_args[idx]
            out_path = _resolve_output_path(val, session_dir=session_dir)
            if out_path is None:
                return ValidationResult(
                    ok=False,
                    error=f"Output path '{val}' must stay inside the session workspace.",
                )
            is_output_dir_flag = flag == "--output-dir" or (
                flag == "-o" and subcommand in {"generate", "fuzz"}
            )
            if not is_output_dir_flag and (
                out_path.resolve() == session_dir.resolve() or out_path.is_dir()
            ):
                return ValidationResult(
                    ok=False,
                    error=f"Output path '{val}' must be a file path inside the session workspace, not a directory.",
                )
            sanitized.extend([flag, str(out_path.relative_to(session_dir))])
            idx += 1
            continue

        if flag == "--pin-file":
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error="Missing path for --pin-file.")
                idx += 1
                val = raw_args[idx]
            pin_path = _resolve_output_path(val, session_dir=session_dir)
            if pin_path is None:
                return ValidationResult(
                    ok=False,
                    error="--pin-file path must stay inside the session workspace.",
                )
            if pin_path.resolve() == session_dir.resolve() or pin_path.is_dir():
                return ValidationResult(
                    ok=False,
                    error="--pin-file path must be a file path inside the session workspace, not a directory.",
                )
            sanitized.extend([flag, str(pin_path.relative_to(session_dir))])
            idx += 1
            continue

        if flag in {"--iterations", "-n"} and subcommand in {"fuzz", "generate"}:
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error=f"Missing integer for {flag}.")
                idx += 1
                val = raw_args[idx]
            try:
                num = int(val)
            except ValueError:
                return ValidationResult(ok=False, error=f"Invalid integer for {flag}: {val}")
            cap = 25 if subcommand == "fuzz" else 10
            if num < 1 or num > cap:
                return ValidationResult(
                    ok=False,
                    error=f"{flag} must be between 1 and {cap} in the demo sandbox.",
                )
            sanitized.extend([flag, str(num)])
            idx += 1
            continue

        if flag in {"--per-tool"} and subcommand == "generate":
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error="Missing integer for --per-tool.")
                idx += 1
                val = raw_args[idx]
            try:
                num = int(val)
            except ValueError:
                return ValidationResult(ok=False, error=f"Invalid integer for --per-tool: {val}")
            if num < 1 or num > 10:
                return ValidationResult(
                    ok=False,
                    error="--per-tool must be between 1 and 10 in the demo sandbox.",
                )
            sanitized.extend([flag, str(num)])
            idx += 1
            continue

        if flag == "--timeout":
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error="Missing float for --timeout.")
                idx += 1
                val = raw_args[idx]
            try:
                timeout_val = float(val)
            except ValueError:
                return ValidationResult(ok=False, error=f"Invalid timeout: {val}")
            if timeout_val < 0.1 or timeout_val > 30.0:
                return ValidationResult(
                    ok=False,
                    error="--timeout must be between 0.1 and 30.0 seconds in the demo sandbox.",
                )
            sanitized.extend([flag, str(timeout_val)])
            idx += 1
            continue

        if flag in {"--seed"}:
            val = inline_val
            if val is None:
                if idx + 1 >= len(raw_args):
                    return ValidationResult(ok=False, error="Missing integer for --seed.")
                idx += 1
                val = raw_args[idx]
            try:
                int(val)
            except ValueError:
                return ValidationResult(ok=False, error=f"Invalid integer for --seed: {val}")
            sanitized.extend([flag, val])
            idx += 1
            continue

        if flag in {
            "--isolate",
            "--block-network",
            "--save-scenarios",
            "--quiet",
            "-q",
            "--json",
            "--execute",
            "--aggressive",
            "--update-pins",
        }:
            sanitized.append(flag)
            idx += 1
            continue

        if subcommand == "scan-mcp" and not token.startswith("-"):
            resolved = _resolve_input_path(token, session_dir=session_dir, repo_root=repo_root)
            if resolved is None:
                return ValidationResult(
                    ok=False,
                    error=f"Manifest '{token}' must exist inside your session or built-in fixtures.",
                )
            sanitized.append(str(resolved))
            idx += 1
            continue

        return ValidationResult(
            ok=False,
            error=f"Unsupported option or argument in demo shell: '{token}'. Try 'help'.",
        )

    return ValidationResult(
        ok=True,
        args=tuple(sanitized),
        subcommand=subcommand,
        preset_hint=_infer_preset_hint(sanitized, subcommand),
    )


def prepare_session_workspace(session_dir: Path, *, repo_root: Path = REPO_ROOT) -> None:
    """Seed an isolated per-visitor workspace with read-only policy defaults."""
    policies_src = repo_root / "policies"
    policies_dst = session_dir / "policies"
    if policies_src.is_dir() and not policies_dst.exists():
        shutil.copytree(policies_src, policies_dst)


def render_quick_demos(console: Console) -> None:
    """Print the 1-key preset demo shortcuts above the prompt."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold cyan", justify="right")
    table.add_column()
    for key, (label, cmd, _) in SHORTCUT_COMMANDS.items():
        table.add_row(f"[{key}]", f"{escape(label)}  [dim]({escape(cmd)})[/]")
    console.print(
        Panel(
            table,
            title="[bold]Quick Demos (press 1–4 + Enter, or type any secagent command)[/]",
            border_style="cyan",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )
    console.print(
        "  [dim]Helpers:[/] [cyan]help[/] · [cyan]examples[/] · [cyan]ls[/] · "
        "[cyan]cat <file>[/] · [cyan]clear[/] · [cyan]exit[/]\n"
    )


def _dashboard_url(preset_hint: str | None) -> str:
    base = os.environ.get("SECAGENT_DASHBOARD_URL", DEFAULT_DASHBOARD_URL).strip().rstrip("/")
    if not base:
        base = DEFAULT_DASHBOARD_URL
    if preset_hint:
        return f"{base}/?preset={preset_hint}"
    return base


def _handle_serve_in_sandbox(
    console: Console,
    *,
    validated: ValidationResult,
    last_preset: str | None,
) -> None:
    preset = validated.preset_hint or last_preset
    url = _dashboard_url(preset)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", width=12)
    grid.add_column()
    grid.add_row("Dashboard", f"[bold cyan]{escape(url)}[/]")
    grid.add_row(
        "Note",
        "Inspect the Trace Waterfall, OWASP Breakdown, and Baseline Diff at the live URL above."
        if not any(
            f in validated.args
            for f in ("--report", "-r", "--trace", "-t", "--baseline", "-b", "--port")
        )
        else "Hosted demo serves preset views; use 'cat <file>' to inspect local session artifacts.",
    )
    console.print(
        Panel(
            grid,
            title="[bold green]Live Audit Dashboard[/]",
            border_style="green",
            box=box.ROUNDED,
            padding=(0, 1),
        )
    )


def _list_session_files(console: Console, session_dir: Path, repo_root: Path) -> None:
    files = sorted(
        p.relative_to(session_dir).as_posix()
        for p in session_dir.rglob("*")
        if p.is_file() and p.relative_to(session_dir).parts[0] != "policies"
    )
    console.print("[bold]Session Artifacts:[/]")
    if files:
        for rel in files:
            size = (session_dir / rel).stat().st_size
            console.print(f"  [cyan]{escape(rel)}[/] [dim]({size} bytes)[/]")
    else:
        console.print("  [dim](none yet — run a scan like '1' to generate report.json)[/]")

    console.print("\n[bold]Built-in Fixtures:[/]")
    fixtures_root = repo_root / "tests" / "fixtures"
    if fixtures_root.is_dir():
        for p in sorted(fixtures_root.rglob("*.json")):
            console.print(f"  [dim]{escape(p.relative_to(repo_root).as_posix())}[/]")


def _cat_session_file(console: Console, raw_path: str, session_dir: Path) -> None:
    target = _resolve_output_path(raw_path, session_dir=session_dir)
    if target is None or not target.is_file():
        console.print(f"[red]File not found in session workspace: {escape(raw_path)}[/]")
        return
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    preview = "\n".join(lines[:120])
    console.print(preview)
    if len(lines) > 120:
        console.print(f"\n[dim]... truncated ({len(lines)} total lines)[/]")


def _ensure_repo_sys_path(repo_root: Path) -> None:
    for entry in (str(repo_root), str(repo_root / "src")):
        if entry not in sys.path:
            sys.path.insert(0, entry)


def _run_secagent_inprocess(
    args: Sequence[str],
    *,
    session_dir: Path,
    repo_root: Path,
) -> int:
    _ensure_repo_sys_path(repo_root)
    from secagent.cli import app as cli_app

    prev_cwd = Path.cwd()
    prev_pythonpath = os.environ.get("PYTHONPATH")
    required_pp = [str(repo_root), str(repo_root / "src")]
    existing_pp = [p for p in (prev_pythonpath or "").split(os.pathsep) if p]
    os.environ["PYTHONPATH"] = os.pathsep.join(dict.fromkeys([*required_pp, *existing_pp]))

    alarm_supported = hasattr(signal, "SIGALRM")
    prev_handler = None
    if alarm_supported:

        def _on_timeout(_signum: int, _frame: object) -> None:
            raise TimeoutError(f"Command exceeded {COMMAND_TIMEOUT_SECONDS}s limit")

        prev_handler = signal.signal(signal.SIGALRM, _on_timeout)
        signal.alarm(COMMAND_TIMEOUT_SECONDS)

    os.chdir(session_dir)
    try:
        ret = cli_app(args=list(args), prog_name="secagent", standalone_mode=False)
        return ret if isinstance(ret, int) and not isinstance(ret, bool) else 0
    except typer.Exit as exc:
        return int(exc.exit_code or 0)
    except typer.Abort:
        return 1
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    except Exception as exc:
        show_fn = getattr(exc, "show", None)
        exit_code = getattr(exc, "exit_code", None)
        if callable(show_fn) and isinstance(exit_code, int):
            show_fn()
            return exit_code
        raise
    finally:
        if alarm_supported:
            signal.alarm(0)
            if prev_handler is not None:
                signal.signal(signal.SIGALRM, prev_handler)
        if prev_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = prev_pythonpath
        os.chdir(prev_cwd)


class _IdleTimeoutError(Exception):
    """Raised when an interactive demo session remains idle beyond IDLE_TIMEOUT_SECONDS."""


def _read_shell_line(prompt: str, *, idle_timeout_s: int = IDLE_TIMEOUT_SECONDS) -> str:
    """Read a line from stdin with POSIX SIGALRM idle-inactivity enforcement."""
    alarm_supported = idle_timeout_s > 0 and hasattr(signal, "SIGALRM")
    prev_handler = None
    if alarm_supported:

        def _on_idle_timeout(_signum: int, _frame: object) -> None:
            raise _IdleTimeoutError()

        prev_handler = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, _on_idle_timeout)
        signal.alarm(idle_timeout_s)
    try:
        return input(prompt)
    finally:
        if alarm_supported:
            signal.alarm(0)
            if prev_handler is not None:
                signal.signal(signal.SIGALRM, prev_handler)


def run_interactive_shell(*, repo_root: Path = REPO_ROOT) -> int:
    """Run the interactive restricted SecAgent PTY shell."""
    try:
        import readline

        readline.parse_and_bind("tab: complete")
        commands = [
            "secagent",
            "secagent scan",
            "secagent scan-mcp",
            "secagent fuzz",
            "secagent generate",
            "secagent serve",
            "help",
            "examples",
            "ls",
            "cat",
            "clear",
            "exit",
        ]

        def _completer(text: str, state: int) -> str | None:
            matches = [c for c in commands if c.startswith(text)]
            return matches[state] if state < len(matches) else None

        readline.set_completer(_completer)
    except ImportError:
        pass

    console = Console()
    _ensure_repo_sys_path(repo_root)
    importlib.import_module("secagent.cli")
    with tempfile.TemporaryDirectory(prefix="secagent_demo_") as tmp:
        session_dir = Path(tmp)
        prepare_session_workspace(session_dir, repo_root=repo_root)

        prev_cwd = Path.cwd()
        os.chdir(session_dir)
        try:
            render_welcome_banner(console, __version__)
        finally:
            os.chdir(prev_cwd)
        render_quick_demos(console)

        last_preset: str | None = None

        while True:
            sys.stdout.flush()
            try:
                raw = _read_shell_line("secagent> ").strip()
            except _IdleTimeoutError:
                console.print(
                    f"\n[dim]Session closed after {IDLE_TIMEOUT_SECONDS}s of inactivity.[/]"
                )
                return 0
            except (EOFError, KeyboardInterrupt):
                console.print("\n[dim]Session closed.[/]")
                return 0

            if not raw:
                continue

            if raw in {"exit", "quit"}:
                console.print("[dim]Session closed.[/]")
                return 0
            if raw == "clear":
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
                continue
            if raw in {"help", "?"}:
                render_quick_demos(console)
                continue
            if raw == "examples":
                render_quick_demos(console)
                continue
            if raw == "ls":
                _list_session_files(console, session_dir, repo_root)
                continue
            if raw == "serve":
                tokens = ["secagent", "serve"]
            else:
                try:
                    tokens = shlex.split(raw)
                except ValueError as exc:
                    console.print(f"[red]Syntax error: {escape(str(exc))}[/]")
                    continue

            if tokens[0] == "cat":
                if len(tokens) != 2:
                    console.print("[yellow]Usage: cat <session-file>[/]")
                else:
                    _cat_session_file(console, tokens[1], session_dir)
                continue

            if raw in SHORTCUT_COMMANDS:
                _, preset_cmd, preset_tag = SHORTCUT_COMMANDS[raw]
                console.print(f"[dim]$ {escape(preset_cmd)}[/]\n")
                tokens = shlex.split(preset_cmd)
                if preset_tag:
                    last_preset = preset_tag

            if tokens[0] != "secagent":
                console.print(
                    f"[red]Unknown command '{escape(tokens[0])}'.[/] "
                    "Type [cyan]1–4[/], [cyan]secagent ...[/], or [cyan]help[/]."
                )
                continue

            validated = validate_secagent_args(
                tokens[1:],
                session_dir=session_dir,
                repo_root=repo_root,
            )
            if not validated.ok:
                console.print(f"[red]{escape(validated.error or 'Invalid command.')}[/]")
                continue

            if validated.subcommand == "serve":
                _handle_serve_in_sandbox(
                    console,
                    validated=validated,
                    last_preset=last_preset,
                )
                continue

            try:
                exit_code = _run_secagent_inprocess(
                    validated.args,
                    session_dir=session_dir,
                    repo_root=repo_root,
                )
                if validated.preset_hint:
                    last_preset = validated.preset_hint
                console.print(f"[dim](exit code {exit_code})[/]")
            except TimeoutError:
                console.print(
                    f"[red]Command timed out after {COMMAND_TIMEOUT_SECONDS}s in demo sandbox.[/]"
                )
            except Exception as exc:
                console.print(f"[red]Command failed: {escape(str(exc))}[/]")


if __name__ == "__main__":
    raise SystemExit(run_interactive_shell())
