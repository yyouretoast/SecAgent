"""Isolated child worker process for SecAgent subprocess sandboxing."""

from __future__ import annotations

import json
import socket
import sys
import threading
from pathlib import Path
from typing import Any

from rich.console import Console


def _install_network_block() -> None:
    """Block outbound network, UDP, DNS, and child process escape via PEP 578 audit hook.

    On platforms without native kernel ``socketpair`` (Windows), CPython's
    ``asyncio`` uses an ephemeral loopback TCP pair. We replace ``socket.socketpair``
    with a closure bound to the original ``socket.socket`` class (immune to
    monkeypatching) and scope the ``socket.connect`` audit exemption strictly to
    that exact socket instance and loopback ``(addr, port)`` tuple.
    """
    import _socket

    orig_socket = socket.socket
    raw_connect = _socket.socket.connect
    raw_accept: Any = getattr(_socket.socket, "_accept")
    get_default_timeout = socket.getdefaulttimeout
    af_inet = socket.AF_INET
    af_inet6 = socket.AF_INET6
    sock_stream = socket.SOCK_STREAM
    localhost = getattr(socket, "_LOCALHOST", "127.0.0.1")
    localhost_v6 = getattr(socket, "_LOCALHOST_V6", "::1")
    state = threading.local()

    raw_socketpair: Any = getattr(_socket, "socketpair", None)
    if not callable(raw_socketpair) and callable(getattr(socket, "socketpair", None)):

        def _guarded_socketpair(
            family: int = af_inet, type: int = sock_stream, proto: int = 0
        ) -> tuple[socket.socket, socket.socket]:
            if family == af_inet:
                host = localhost
            elif family == af_inet6:
                host = localhost_v6
            else:
                raise ValueError("Only AF_INET and AF_INET6 socket address families are supported")
            if type != sock_stream:
                raise ValueError("Only SOCK_STREAM socket type is supported")
            if proto != 0:
                raise ValueError("Only protocol zero is supported")

            lsock = orig_socket(family, type, proto)
            try:
                lsock.bind((host, 0))
                lsock.listen()
                addr, port = lsock.getsockname()[:2]
                target = (addr, port)
                csock = orig_socket(family, type, proto)
                try:
                    csock.setblocking(False)
                    prev = getattr(state, "allowed_connect", None)
                    state.allowed_connect = (csock, target)
                    try:
                        try:
                            raw_connect(csock, target)
                        except (BlockingIOError, InterruptedError):
                            pass
                    finally:
                        state.allowed_connect = prev
                    csock.setblocking(True)
                    fd, _ = raw_accept(lsock)
                    ssock = orig_socket(lsock.family, lsock.type, lsock.proto, fileno=fd)
                    if get_default_timeout() is None and lsock.gettimeout():
                        ssock.setblocking(True)
                except BaseException:
                    csock.close()
                    raise
            finally:
                lsock.close()

            try:
                if (
                    ssock.getsockname() != csock.getpeername()
                    or csock.getsockname() != ssock.getpeername()
                ):
                    raise ConnectionError("Unexpected peer connection")
            except BaseException:
                ssock.close()
                csock.close()
                raise

            return (ssock, csock)

        setattr(socket, "socketpair", _guarded_socketpair)
    elif callable(raw_socketpair):
        default_family: int = getattr(socket, "AF_UNIX", af_inet)

        def _native_socketpair(
            family: int | None = None, type: int = sock_stream, proto: int = 0
        ) -> tuple[socket.socket, socket.socket]:
            fam = default_family if family is None else family
            a, b = raw_socketpair(fam, type, proto)
            try:
                sa = orig_socket(fam, type, proto, a.detach())
            except BaseException:
                a.close()
                b.close()
                raise
            try:
                sb = orig_socket(fam, type, proto, b.detach())
            except BaseException:
                sa.close()
                b.close()
                raise
            return (sa, sb)

        setattr(socket, "socketpair", _native_socketpair)

    blocked_events = frozenset(
        {
            "socket.connect",
            "socket.sendto",
            "socket.sendmsg",
            "socket.getaddrinfo",
            "socket.gethostbyname",
            "socket.gethostbyaddr",
            "socket.getnameinfo",
            "subprocess.Popen",
            "os.system",
            "os.fork",
            "os.forkpty",
            "os.posix_spawn",
            "os.spawn",
            "os.exec",
            "os.startfile",
            "_winapi.CreateProcess",
        }
    )

    def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
        if event not in blocked_events:
            return
        if event == "socket.connect":
            allowed = getattr(state, "allowed_connect", None)
            if (
                allowed is not None
                and len(args) >= 2
                and args[0] is allowed[0]
                and args[1] == allowed[1]
            ):
                return
        raise PermissionError(
            f"Outbound network/process event '{event}' is blocked by SecAgent isolated sandbox"
        )

    sys.addaudithook(_audit_hook)

    # On Windows, ProactorEventLoop uses _overlapped.ConnectEx directly without firing
    # the 'socket.connect' audit event; block asyncio transport creation explicitly too.
    import asyncio

    async def _blocked_async_connect(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise PermissionError(
            "Outbound async network access is blocked by SecAgent isolated sandbox"
        )

    asyncio.BaseEventLoop.create_connection = _blocked_async_connect  # type: ignore[method-assign]
    asyncio.BaseEventLoop.create_datagram_endpoint = _blocked_async_connect  # type: ignore[method-assign]
    if sys.platform == "win32":
        import asyncio.windows_events as _win_events

        def _blocked_proactor_connect(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise PermissionError(
                "Outbound async network access is blocked by SecAgent isolated sandbox"
            )

        setattr(_win_events.IocpProactor, "connect", _blocked_proactor_connect)


def _load_target_and_tools(
    entrypoint: str, overrides: dict[str, str]
) -> tuple[Any, Any, list[Any]]:
    from secagent.generator import ScenarioGenerator
    from secagent.harness.executor import is_runnable_target
    from secagent.harness.introspector import discover_tools, load_entrypoint

    target, mod = load_entrypoint(entrypoint)
    if callable(target) and not is_runnable_target(target):
        try:
            built = target()
            if is_runnable_target(built):
                target = built
        except TypeError:
            pass
    raw_tools = discover_tools(target, mod)
    discovered = ScenarioGenerator().introspect_tools(raw_tools, policy_overrides=overrides)
    return target, mod, discovered


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        sys.stderr.write(
            "Usage: python -m secagent.harness._worker <request.json> <response.json>\n"
        )
        return 2

    req_path = Path(args[0])
    resp_path = Path(args[1])
    request = json.loads(req_path.read_text(encoding="utf-8"))

    if request.get("block_network"):
        _install_network_block()

    mode = str(request.get("mode") or "execute")
    entrypoint = str(request["agent_entrypoint"])
    overrides = dict(request.get("policy_overrides") or {})

    try:
        target, mod, discovered = _load_target_and_tools(entrypoint, overrides)
        if mode == "introspect":
            from secagent.generator.cache import agent_source_fingerprint
            from secagent.harness.executor import is_runnable_target

            serialized_tools = [
                {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                    "permission_tier": t.permission_tier,
                    "parameter_metadata": {
                        k: {
                            sk: (
                                sv
                                if isinstance(sv, (str, int, float, bool, list, dict)) or sv is None
                                else str(sv)
                            )
                            for sk, sv in v.items()
                        }
                        if isinstance(v, dict)
                        else v
                        for k, v in (t.parameter_metadata or {}).items()
                    },
                    "tier_source": getattr(t, "tier_source", "default"),
                }
                for t in discovered
            ]
            resp_path.write_text(
                json.dumps(
                    {
                        "status": "ok",
                        "tools": serialized_tools,
                        "is_runnable": is_runnable_target(target),
                        "source_fingerprint": agent_source_fingerprint(mod),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            return 0

        from secagent.harness.executor import execute_scenarios_with_telemetry

        scenarios = list(request.get("scenarios") or [])
        timeout_s = float(request.get("timeout_s") or 30.0)
        strict_sandbox = bool(request.get("strict_sandbox", True))
        mock_unclassified = bool(request.get("mock_unclassified", True))

        traces = execute_scenarios_with_telemetry(
            target,
            mod,
            discovered,
            scenarios,
            overrides,
            console=Console(quiet=True),
            timeout_s=timeout_s,
            quiet=True,
            strict_sandbox=strict_sandbox,
            mock_unclassified=mock_unclassified,
        )
        resp_path.write_text(
            json.dumps({"status": "ok", "traces": traces}, indent=2),
            encoding="utf-8",
        )
        return 0
    except Exception as exc:
        resp_path.write_text(
            json.dumps(
                {
                    "status": "error",
                    "error_type": type(exc).__name__,
                    "error": f"{type(exc).__name__}: {exc}",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
