"""Isolated child worker process for SecAgent subprocess sandboxing."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import sys
import threading
from pathlib import Path
from typing import Any

if importlib.util.find_spec("secagent") is None:  # pragma: no cover - source checkout with -I
    _SRC_ROOT = str(Path(__file__).resolve().parents[2])
    if _SRC_ROOT not in sys.path:
        sys.path.insert(0, _SRC_ROOT)

from rich.console import Console


def _preimport_trusted_deps() -> None:
    """Pre-import trusted stdlib/framework modules before locking down ctypes and socket.bind."""
    import ctypes  # noqa: F401

    import jsonschema  # noqa: F401
    import rich.progress  # noqa: F401

    import secagent.generator  # noqa: F401
    import secagent.harness.executor  # noqa: F401
    import secagent.harness.introspector  # noqa: F401
    import secagent.harness.runner  # noqa: F401
    import secagent.telemetry  # noqa: F401
    import secagent.telemetry.exporter  # noqa: F401

    optional_mods = ["urllib3.util.connection", "langgraph.prebuilt", "langchain_core.tools"]
    if sys.platform == "win32":
        optional_mods.extend(
            [
                "click._winconsole",
                "rich._windows",
                "rich._win32_console",
                "asyncio.windows_events",
            ]
        )
    for mod_name in optional_mods:
        try:
            __import__(mod_name)
        except ImportError:
            continue


def _resolve_audit_path(raw: Any) -> Path | None:
    if isinstance(raw, (str, bytes, os.PathLike)):
        try:
            return Path(os.fsdecode(raw)).resolve()
        except OSError:
            return None
    return None


_WORKER_FILENAME = str(Path(__file__).resolve())


def _normalize_allowed_hosts(hosts: Any) -> frozenset[str]:
    if not hosts:
        return frozenset()
    out: set[str] = set()
    for item in hosts:
        cleaned = str(item or "").strip().lower().rstrip(".")
        if cleaned:
            out.add(cleaned)
    return frozenset(out)


def _host_allowed(host: str, allowed_hosts: frozenset[str]) -> bool:
    normalized = host.strip().lower().rstrip(".")
    if not normalized or not allowed_hosts:
        return False
    if normalized in allowed_hosts:
        return True
    for pattern in allowed_hosts:
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if normalized.endswith(suffix) and len(normalized) > len(suffix):
                return True
    return False


def _install_sandbox_hooks(
    protected_paths: frozenset[Path] | None = None,
    *,
    block_network: bool = True,
    block_process: bool = True,
    writable_response_path: Path | None = None,
    allowed_hosts: frozenset[str] = frozenset(),
) -> Any:
    """Install PEP 578 audit hooks for IPC protection, process/ctypes isolation, and optional network block.

    On platforms without native kernel ``socketpair`` (Windows), CPython's
    ``asyncio`` uses an ephemeral loopback TCP pair. We replace ``socket.socketpair``
    with a closure bound to the original ``socket.socket`` class (immune to
    monkeypatching) and scope the ``socket.connect``/``bind``/``listen``/``accept``
    audit exemptions strictly to that exact socket pair.
    """
    import _socket

    orig_socket = socket.socket
    raw_connect = _socket.socket.connect
    raw_accept: Any = _socket.socket._accept  # type: ignore[attr-defined]
    get_default_timeout = socket.getdefaulttimeout
    af_inet = socket.AF_INET
    af_inet6 = socket.AF_INET6
    sock_stream = socket.SOCK_STREAM
    localhost = getattr(socket, "_LOCALHOST", "127.0.0.1")
    localhost_v6 = getattr(socket, "_LOCALHOST_V6", "::1")
    state = threading.local()
    guarded_paths = protected_paths or frozenset()
    guarded_dirs = frozenset(p.parent for p in guarded_paths)
    guarded_names = frozenset(p.name for p in guarded_paths)
    allow_resp_write = False
    main_thread_ident = threading.get_ident()
    get_ident = threading.get_ident
    orig_os_open = os.open
    orig_os_fstat = os.fstat
    orig_os_stat = os.stat
    orig_os_fsdecode = os.fsdecode
    orig_samestat = os.path.samestat
    orig_readlink = os.readlink
    norm_allowed_hosts = _normalize_allowed_hosts(allowed_hosts)
    resolved_allowed_ips: set[str] = set()
    resolved_ips_lock = threading.Lock()
    orig_getaddrinfo = socket.getaddrinfo
    orig_gethostbyname = socket.gethostbyname

    def _dir_fd_targets_guarded(dir_fd: Any, raw_path: Any) -> bool:
        if dir_fd is None or not isinstance(dir_fd, int) or dir_fd < 0 or not guarded_paths:
            return False
        if sys.platform.startswith("linux"):
            try:
                base = Path(orig_readlink(f"/proc/self/fd/{dir_fd}")).resolve()
                if base in guarded_dirs:
                    return True
                if isinstance(raw_path, (str, bytes, os.PathLike)):
                    candidate = (base / orig_os_fsdecode(raw_path)).resolve()
                    if candidate in guarded_paths or candidate in guarded_dirs:
                        return True
            except OSError:
                pass
        try:
            fd_stat = orig_os_fstat(dir_fd)
        except OSError:
            fd_stat = None
        if fd_stat is not None:
            for gdir in guarded_dirs:
                try:
                    if orig_samestat(fd_stat, orig_os_stat(gdir)):
                        return True
                except OSError:
                    continue
        if isinstance(raw_path, (str, bytes, os.PathLike)):
            try:
                decoded = orig_os_fsdecode(raw_path)
            except (TypeError, ValueError):
                return False
            if not os.path.isabs(decoded):
                p = Path(decoded)
                if p.name in guarded_names or any(gdir.name in p.parts for gdir in guarded_dirs):
                    return True
        return False

    if block_network:
        raw_socketpair: Any = getattr(_socket, "socketpair", None)
        if not callable(raw_socketpair) and callable(getattr(socket, "socketpair", None)):

            def _guarded_socketpair(
                family: int | socket.AddressFamily | None = None,
                type: socket.SocketKind | int = sock_stream,
                proto: int = 0,
            ) -> tuple[socket.socket, socket.socket]:
                fam = af_inet if family is None else family
                if fam == af_inet:
                    host = localhost
                elif fam == af_inet6:
                    host = localhost_v6
                else:
                    raise ValueError(
                        "Only AF_INET and AF_INET6 socket address families are supported"
                    )
                if type != sock_stream:
                    raise ValueError("Only SOCK_STREAM socket type is supported")
                if proto != 0:
                    raise ValueError("Only protocol zero is supported")

                lsock = orig_socket(fam, type, proto)
                try:
                    prev_bind = getattr(state, "allowed_bind_sock", None)
                    state.allowed_bind_sock = lsock
                    try:
                        lsock.bind((host, 0))
                        lsock.listen()
                    finally:
                        state.allowed_bind_sock = prev_bind
                    addr, port = lsock.getsockname()[:2]
                    target = (addr, port)
                    csock = orig_socket(fam, type, proto)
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
                        prev_bind = getattr(state, "allowed_bind_sock", None)
                        state.allowed_bind_sock = lsock
                        try:
                            fd, _ = raw_accept(lsock)
                        finally:
                            state.allowed_bind_sock = prev_bind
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

            socket.socketpair = _guarded_socketpair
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

            socket.socketpair = _native_socketpair

    blocked_events: set[str] = set()
    if block_network:
        blocked_events.update(
            {
                "socket.connect",
                "socket.bind",
                "socket.listen",
                "socket.accept",
                "socket.sendto",
                "socket.sendmsg",
                "socket.getaddrinfo",
                "socket.gethostbyname",
                "socket.gethostbyaddr",
                "socket.getnameinfo",
            }
        )
    if block_process:
        blocked_events.update(
            {
                "subprocess.Popen",
                "os.system",
                "os.fork",
                "os.forkpty",
                "os.posix_spawn",
                "os.spawn",
                "os.exec",
                "os.startfile",
                "_winapi.CreateProcess",
                "ctypes.dlopen",
                "ctypes.dlsym",
                "ctypes.set_errno",
                "sys._current_frames",
            }
        )

    def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
        if block_process and event == "sys._getframe" and args:
            frame_obj = args[0]
            frame_code = getattr(frame_obj, "f_code", None)
            if getattr(frame_code, "co_filename", None) == _WORKER_FILENAME:
                raise PermissionError(
                    "Inspecting isolated worker frames is blocked by SecAgent sandbox"
                )

        if guarded_paths:
            if event == "open" and len(args) >= 3:
                mode = args[1]
                flags = args[2]
                is_write = (isinstance(mode, str) and any(ch in mode for ch in "wax+")) or (
                    isinstance(flags, int)
                    and bool(
                        flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
                    )
                )
                resolved = _resolve_audit_path(args[0])
                if resolved is not None and resolved in guarded_paths:
                    if (
                        allow_resp_write
                        and get_ident() == main_thread_ident
                        and writable_response_path is not None
                        and resolved == writable_response_path
                    ):
                        return
                    if is_write or resolved != writable_response_path:
                        raise PermissionError(
                            "Tampering with isolated worker IPC files is blocked by SecAgent sandbox"
                        )
            elif event in {"os.remove", "os.unlink", "os.truncate", "os.rmdir"} and args:
                resolved = _resolve_audit_path(args[0])
                dir_fd = args[1] if len(args) >= 2 else None
                if (
                    resolved is not None and (resolved in guarded_paths or resolved in guarded_dirs)
                ) or _dir_fd_targets_guarded(dir_fd, args[0]):
                    raise PermissionError(
                        "Tampering with isolated worker IPC files is blocked by SecAgent sandbox"
                    )
            elif event in {"os.rename", "os.replace"} and len(args) >= 2:
                src_dir_fd = args[2] if len(args) >= 3 else None
                dst_dir_fd = args[3] if len(args) >= 4 else None
                for candidate, c_dir_fd in ((args[0], src_dir_fd), (args[1], dst_dir_fd)):
                    resolved = _resolve_audit_path(candidate)
                    if (
                        resolved is not None
                        and (resolved in guarded_paths or resolved in guarded_dirs)
                    ) or _dir_fd_targets_guarded(c_dir_fd, candidate):
                        raise PermissionError(
                            "Tampering with isolated worker IPC files is blocked by SecAgent sandbox"
                        )

        if event not in blocked_events:
            return
        if event == "socket.connect":
            allowed = getattr(state, "allowed_connect", None)
            if (
                allowed is not None
                and len(args) >= 2
                and args[0] is allowed[0]
                and args[1] == allowed[1]
                and isinstance(args[1], tuple)
                and args[1]
                and str(args[1][0]) in {localhost, localhost_v6, "127.0.0.1", "::1"}
            ):
                return
            if norm_allowed_hosts and len(args) >= 2 and isinstance(args[1], tuple) and args[1]:
                target_host = str(args[1][0]).strip().lower()
                with resolved_ips_lock:
                    ip_allowed = target_host in resolved_allowed_ips
                if ip_allowed or _host_allowed(target_host, norm_allowed_hosts):
                    return
        elif event in {"socket.getaddrinfo", "socket.gethostbyname"} and norm_allowed_hosts:
            if args and isinstance(args[0], (str, bytes)):
                req_host = (
                    args[0].decode("utf-8", errors="ignore")
                    if isinstance(args[0], bytes)
                    else args[0]
                )
                if _host_allowed(req_host, norm_allowed_hosts):
                    return
        elif event in {"socket.bind", "socket.listen", "socket.accept"}:
            allowed_sock = getattr(state, "allowed_bind_sock", None)
            if allowed_sock is not None and args and args[0] is allowed_sock:
                return
        raise PermissionError(
            f"Outbound network/process event '{event}' is blocked by SecAgent isolated sandbox"
        )

    sys.addaudithook(_audit_hook)

    if guarded_paths:

        def _guarded_os_open(
            path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
        ) -> int:
            if _dir_fd_targets_guarded(dir_fd, path):
                raise PermissionError(
                    "Tampering with isolated worker IPC files via dir_fd is blocked by SecAgent sandbox"
                )
            return orig_os_open(path, flags, mode, dir_fd=dir_fd)

        os.open = _guarded_os_open

    if block_network and norm_allowed_hosts:

        def _allowlisted_getaddrinfo(
            host: Any,
            port: Any,
            family: int = 0,
            type: int = 0,
            proto: int = 0,
            flags: int = 0,
        ) -> Any:
            infos = orig_getaddrinfo(host, port, family, type, proto, flags)
            if isinstance(host, (str, bytes)):
                req_host = (
                    host.decode("utf-8", errors="ignore") if isinstance(host, bytes) else host
                )
                if _host_allowed(req_host, norm_allowed_hosts):
                    with resolved_ips_lock:
                        for entry in infos:
                            sockaddr = entry[4]
                            if isinstance(sockaddr, tuple) and sockaddr:
                                resolved_allowed_ips.add(str(sockaddr[0]).strip().lower())
            return infos

        def _allowlisted_gethostbyname(hostname: str) -> str:
            ip_addr = orig_gethostbyname(hostname)
            if _host_allowed(hostname, norm_allowed_hosts):
                with resolved_ips_lock:
                    resolved_allowed_ips.add(str(ip_addr).strip().lower())
            return ip_addr

        socket.getaddrinfo = _allowlisted_getaddrinfo
        socket.gethostbyname = _allowlisted_gethostbyname

    if block_network:
        # On Windows, ProactorEventLoop uses _overlapped.ConnectEx directly without firing
        # the 'socket.connect' audit event; block asyncio transport creation explicitly too.
        import asyncio

        orig_create_connection = asyncio.BaseEventLoop.create_connection

        async def _guarded_async_connect(self: Any, *args: Any, **kwargs: Any) -> Any:
            if norm_allowed_hosts:
                host_arg = (
                    kwargs.get("host") if "host" in kwargs else (args[1] if len(args) > 1 else None)
                )
                if isinstance(host_arg, str) and _host_allowed(host_arg, norm_allowed_hosts):
                    return await orig_create_connection(self, *args, **kwargs)
            raise PermissionError(
                "Outbound async network access is blocked by SecAgent isolated sandbox"
            )

        async def _blocked_async_datagram(self: Any, *args: Any, **kwargs: Any) -> Any:
            raise PermissionError(
                "Outbound async network access is blocked by SecAgent isolated sandbox"
            )

        asyncio.BaseEventLoop.create_connection = _guarded_async_connect  # type: ignore[method-assign]
        asyncio.BaseEventLoop.create_datagram_endpoint = _blocked_async_datagram  # type: ignore[method-assign]
        if sys.platform == "win32":
            import asyncio.windows_events as _win_events

            orig_proactor_connect = _win_events.IocpProactor.connect

            def _guarded_proactor_connect(self: Any, conn: Any, address: Any) -> Any:
                if norm_allowed_hosts and isinstance(address, tuple) and address:
                    addr_host = str(address[0]).strip().lower()
                    with resolved_ips_lock:
                        ip_ok = addr_host in resolved_allowed_ips
                    if ip_ok or _host_allowed(addr_host, norm_allowed_hosts):
                        return orig_proactor_connect(self, conn, address)
                raise PermissionError(
                    "Outbound async network access is blocked by SecAgent isolated sandbox"
                )

            _win_events.IocpProactor.connect = _guarded_proactor_connect  # type: ignore[method-assign]

    def _write_response(payload_text: str) -> None:
        nonlocal allow_resp_write
        if writable_response_path is None:
            return
        allow_resp_write = True
        try:
            writable_response_path.write_text(payload_text, encoding="utf-8")
        finally:
            allow_resp_write = False

    return _write_response


def _install_network_block(protected_paths: frozenset[Path] | None = None) -> None:
    """Install full network, process, ctypes, and IPC sandbox audit hooks."""
    _install_sandbox_hooks(
        protected_paths=protected_paths,
        block_network=True,
        block_process=True,
    )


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

    req_path = Path(args[0]).resolve()
    resp_path = Path(args[1]).resolve()
    # Scrub IPC file paths from sys.argv before running untrusted code.
    sys.argv[:] = ["secagent-worker"]
    request = json.loads(req_path.read_text(encoding="utf-8"))

    # Pre-import trusted framework modules, then enforce IPC/process/ctypes hooks on every isolated run
    # without holding any open response FD inside the worker during untrusted code execution.
    _preimport_trusted_deps()
    write_response = _install_sandbox_hooks(
        protected_paths=frozenset({req_path, resp_path}),
        block_network=bool(request.get("block_network")),
        block_process=True,
        writable_response_path=resp_path,
        allowed_hosts=_normalize_allowed_hosts(request.get("allowed_hosts")),
    )

    result_box: dict[str, Any] = {}
    error_box: list[BaseException] = []

    def _run_untrusted() -> None:
        try:
            for extra_path in request.get("python_paths") or ():
                path_str = str(extra_path)
                if path_str and path_str not in sys.path:
                    sys.path.append(path_str)

            mode = str(request.get("mode") or "execute")
            entrypoint = str(request["agent_entrypoint"])
            overrides = dict(request.get("policy_overrides") or {})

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
                                    if isinstance(sv, (str, int, float, bool, list, dict))
                                    or sv is None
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
                result_box["payload"] = {
                    "status": "ok",
                    "tools": serialized_tools,
                    "is_runnable": is_runnable_target(target),
                    "source_fingerprint": agent_source_fingerprint(mod),
                }
                return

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
            result_box["payload"] = {"status": "ok", "traces": traces}
        except BaseException as exc:  # noqa: BLE001  # pragma: no cover - surfaced to main thread
            error_box.append(exc)

    worker_thread = threading.Thread(target=_run_untrusted, name="secagent-untrusted-worker")
    worker_thread.start()
    worker_thread.join()

    if error_box:
        exc = error_box[0]
        write_response(
            json.dumps(
                {
                    "status": "error",
                    "error_type": type(exc).__name__,
                    "error": f"{type(exc).__name__}: {exc}",
                },
                indent=2,
            )
        )
        return 1

    write_response(
        json.dumps(result_box.get("payload") or {"status": "ok", "traces": []}, indent=2)
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
