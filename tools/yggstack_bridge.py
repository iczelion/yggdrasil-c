#!/usr/bin/env python3
"""Start/stop a standalone YggStack TCP/SOCKS bridge from a JSON spec.

This is a launcher for the external yggstack executable, not a Yggdrasil
transport implementation. It never creates or configures a TUN/TAP device.
"""
import argparse
import ctypes
import hashlib
import ipaddress
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path


class BridgeError(Exception):
    pass


def _port(value, label):
    try:
        result = int(value)
    except (TypeError, ValueError):
        raise BridgeError("%s port must be an integer" % label)
    if isinstance(value, bool) or result < 1 or result > 65535:
        raise BridgeError("%s port must be between 1 and 65535" % label)
    return result


def _split_endpoint(value, label):
    if not isinstance(value, str) or not value:
        raise BridgeError("%s must be a host:port endpoint" % label)
    if value.startswith("["):
        close = value.find("]")
        if close < 0 or value[close + 1:close + 2] != ":":
            raise BridgeError("%s must use [IPv6]:port or IPv4:port" % label)
        host = value[1:close]
        port_text = value[close + 2:]
    else:
        host, separator, port_text = value.rpartition(":")
        if not separator or ":" in host:
            raise BridgeError("%s IPv6 addresses must be bracketed" % label)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise BridgeError("%s host must be an IP address" % label)
    return address, _port(port_text, label)


def _endpoint_text(address, port):
    host = "[%s]" % address.compressed if address.version == 6 else address.compressed
    return "%s:%d" % (host, port)


def _default_state_dir(spec_path):
    digest = hashlib.sha256(str(spec_path).encode("utf-8")).hexdigest()[:16]
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or
                    (Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_STATE_HOME") or
                    (Path.home() / ".local" / "state"))
    return base / "yggstack-bridge" / digest


def load_spec(spec_file):
    spec_path = Path(spec_file).expanduser().resolve()
    try:
        with spec_path.open("r", encoding="utf-8") as stream:
            raw = json.load(stream)
    except OSError as exc:
        raise BridgeError("cannot read spec %s: %s" % (spec_path, exc))
    except ValueError as exc:
        raise BridgeError("invalid JSON spec %s: %s" % (spec_path, exc))
    if not isinstance(raw, dict):
        raise BridgeError("spec root must be a JSON object")
    allowed = {"command", "config", "state_dir", "socks", "nameserver",
               "forwards", "startup_timeout"}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise BridgeError("unknown spec field(s): %s" % ", ".join(unknown))

    command = raw.get("command", os.environ.get("YGGSTACK", "yggstack"))
    if isinstance(command, str):
        command = [command]
    if (not isinstance(command, list) or not command or
            any(not isinstance(item, str) or not item for item in command)):
        raise BridgeError("command must be a non-empty string or string array")

    config_value = raw.get("config")
    if not isinstance(config_value, str) or not config_value:
        raise BridgeError("spec requires a YggStack `config` path")
    config_path = Path(config_value).expanduser()
    if not config_path.is_absolute():
        config_path = spec_path.parent / config_path
    config_path = config_path.resolve()

    state_value = raw.get("state_dir")
    if state_value is None:
        state_dir = _default_state_dir(spec_path)
    elif isinstance(state_value, str) and state_value:
        state_dir = Path(state_value).expanduser()
        if not state_dir.is_absolute():
            state_dir = spec_path.parent / state_dir
        state_dir = state_dir.resolve()
    else:
        raise BridgeError("state_dir must be a non-empty path when provided")

    socks_raw = raw.get("socks", "127.0.0.1:1080")
    socks = None
    if socks_raw is not None:
        socks_address, socks_port = _split_endpoint(socks_raw, "socks")
        if not socks_address.is_loopback:
            raise BridgeError("SOCKS must bind to a loopback address")
        socks = (socks_address, socks_port)

    nameserver = raw.get("nameserver")
    if nameserver is not None:
        if not isinstance(nameserver, str) or not nameserver:
            raise BridgeError("nameserver must be a non-empty endpoint string")
        _split_endpoint(nameserver, "nameserver")

    forwards_raw = raw.get("forwards", [])
    if not isinstance(forwards_raw, list):
        raise BridgeError("forwards must be an array")
    forwards = []
    seen_listeners = set()
    if socks is not None:
        seen_listeners.add(socks)
    for index, item in enumerate(forwards_raw):
        if not isinstance(item, dict):
            raise BridgeError("forwards[%d] must be an object" % index)
        listen_address, listen_port = _split_endpoint(item.get("listen"),
                                                       "forwards[%d].listen" % index)
        if not listen_address.is_loopback:
            raise BridgeError("forwards[%d].listen must bind to loopback" % index)
        target_value = item.get("target")
        if (not isinstance(target_value, str) or not target_value.startswith("[") or
                "]:" not in target_value):
            raise BridgeError("forwards[%d].target must be [Yggdrasil-IPv6]:port" % index)
        target_address, target_port = _split_endpoint(target_value,
                                                       "forwards[%d].target" % index)
        if target_address.version != 6:
            raise BridgeError("forwards[%d].target must be IPv6" % index)
        listen = (listen_address, listen_port)
        if listen in seen_listeners:
            raise BridgeError("duplicate local forward listener %s" %
                              _endpoint_text(listen_address, listen_port))
        seen_listeners.add(listen)
        forwards.append({
            "listen_address": listen_address,
            "listen_port": listen_port,
            "target_address": target_address,
            "target_port": target_port,
        })

    timeout = raw.get("startup_timeout", 15.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise BridgeError("startup_timeout must be a number")
    if timeout < 1 or timeout > 120:
        raise BridgeError("startup_timeout must be between 1 and 120 seconds")

    return {
        "spec_path": spec_path,
        "command": command,
        "config_path": config_path,
        "state_dir": state_dir,
        "socks": socks,
        "nameserver": nameserver,
        "forwards": forwards,
        "startup_timeout": float(timeout),
    }


def resolve_command(command):
    first = command[0]
    if os.path.dirname(first) or os.path.isabs(first):
        executable = Path(first).expanduser()
        if not executable.is_file():
            raise BridgeError("YggStack executable not found: %s" % first)
        executable = executable.resolve()
    else:
        found = shutil.which(first)
        if not found:
            raise BridgeError("YggStack executable not found on PATH: %s" % first)
        executable = Path(found).resolve()
    return [str(executable)] + command[1:]


def build_argv(spec):
    if not spec["config_path"].is_file():
        raise BridgeError("YggStack config not found: %s" % spec["config_path"])
    argv = resolve_command(spec["command"])
    argv += ["-useconffile", str(spec["config_path"])]
    if spec["nameserver"]:
        argv += ["-nameserver", spec["nameserver"]]
    if spec["socks"]:
        argv += ["-socks", _endpoint_text(*spec["socks"])]
    for item in spec["forwards"]:
        local = _endpoint_text(item["listen_address"], item["listen_port"])
        remote = _endpoint_text(item["target_address"], item["target_port"])
        argv += ["-local-tcp", local + ":" + remote]
    return argv


def spec_signature(spec, argv):
    try:
        config_hash = hashlib.sha256(spec["config_path"].read_bytes()).hexdigest()
    except OSError as exc:
        raise BridgeError("cannot read YggStack config: %s" % exc)
    document = json.dumps({"argv": argv, "config_sha256": config_hash},
                          sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(document.encode("utf-8")).hexdigest()


def _pid_path(spec):
    return spec["state_dir"] / "yggstack.pid.json"


def _log_path(spec):
    return spec["state_dir"] / "yggstack.log"


@contextmanager
def state_lock(state_dir):
    state_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(str(state_dir), 0o700)
        except OSError:
            pass
    lock_file = (state_dir / "wrapper.lock").open("a+b")
    try:
        if os.name == "nt":
            import msvcrt
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (OSError, IOError) as exc:
        lock_file.close()
        raise BridgeError("another wrapper operation holds the state lock: %s" % exc)
    try:
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_file.close()


def read_record(spec):
    path = _pid_path(spec)
    if not path.is_file():
        return None
    try:
        with path.open("r", encoding="utf-8") as stream:
            record = json.load(stream)
        pid = record.get("pid")
        binary = record.get("binary")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("invalid pid")
        if not isinstance(binary, str) or not binary:
            raise ValueError("invalid executable path")
        return record
    except (OSError, ValueError, AttributeError) as exc:
        raise BridgeError("invalid YggStack pid file %s: %s" % (path, exc))


def write_record(spec, record):
    path = _pid_path(spec)
    temporary = path.with_name(path.name + ".tmp.%d" % os.getpid())
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write("\n")
        os.replace(str(temporary), str(path))
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise BridgeError("cannot write pid file %s: %s" % (path, exc))


def remove_record(spec):
    try:
        _pid_path(spec).unlink()
    except OSError:
        pass


def _windows_process_image(pid):
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    close_handle = kernel.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    open_process = kernel.OpenProcess
    open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    open_process.restype = wintypes.HANDLE
    handle = open_process(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        exit_code = wintypes.DWORD()
        get_exit = kernel.GetExitCodeProcess
        get_exit.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        get_exit.restype = wintypes.BOOL
        if not get_exit(handle, ctypes.byref(exit_code)) or exit_code.value != 259:
            return None
        query = kernel.QueryFullProcessImageNameW
        query.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                          ctypes.POINTER(wintypes.DWORD)]
        query.restype = wintypes.BOOL
        buffer = ctypes.create_unicode_buffer(32768)
        length = wintypes.DWORD(len(buffer))
        if not query(handle, 0, buffer, ctypes.byref(length)):
            return None
        return buffer.value
    finally:
        close_handle(handle)


def process_info(pid):
    if pid <= 0:
        return False, None
    if os.name == "nt":
        image = _windows_process_image(pid)
        return image is not None, image
    try:
        os.kill(pid, 0)
    except OSError:
        return False, None
    proc_exe = Path("/proc") / str(pid) / "exe"
    if proc_exe.exists():
        try:
            return True, os.path.realpath(str(proc_exe))
        except OSError:
            pass
    ps = shutil.which("ps")
    if ps:
        try:
            name = subprocess.check_output([ps, "-p", str(pid), "-o", "comm="],
                                           stderr=subprocess.DEVNULL,
                                           universal_newlines=True, timeout=2).strip()
            return True, name or None
        except (OSError, subprocess.SubprocessError):
            pass
    return True, None


def _same_executable(expected, actual):
    if not actual:
        return False
    if os.path.isabs(actual):
        return os.path.normcase(os.path.realpath(actual)) == os.path.normcase(os.path.realpath(expected))
    return os.path.normcase(os.path.basename(actual)) == os.path.normcase(os.path.basename(expected))


def record_process_state(record):
    running, image = process_info(record["pid"])
    if not running:
        return "stopped", image
    if image is None and os.name != "nt":
        return "running", None
    if _same_executable(record["binary"], image):
        return "running", image
    return "mismatch", image


def _socks_ready(endpoint):
    address, port = endpoint
    try:
        with socket.create_connection((address.compressed, port), timeout=0.35) as sock:
            sock.settimeout(0.35)
            sock.sendall(b"\x05\x01\x00")
            return sock.recv(2) == b"\x05\x00"
    except OSError:
        return False


def _tail(path, limit=30):
    try:
        data = path.read_bytes().decode("utf-8", "replace").splitlines()
        return "\n".join(data[-limit:])
    except OSError:
        return "(no log available)"


def _stop_pid(pid, binary):
    running, image = process_info(pid)
    if not running:
        return
    if image is None and os.name == "nt":
        raise BridgeError("cannot verify PID %d; refusing to stop an unknown process" % pid)
    if image is not None and not _same_executable(binary, image):
        raise BridgeError("PID %d belongs to %s, not the recorded YggStack executable; not stopping it" %
                          (pid, image))
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        running, _ = process_info(pid)
        if running:
            raise BridgeError("cannot stop YggStack PID %d: %s" % (pid, exc))
        return
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        running, image = process_info(pid)
        if not running or (image is not None and not _same_executable(binary, image)):
            return
        time.sleep(0.1)
    if os.name != "nt":
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    else:
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        terminate = kernel.TerminateProcess
        terminate.argtypes = [wintypes.HANDLE, wintypes.UINT]
        terminate.restype = wintypes.BOOL
        close_handle = kernel.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL
        handle = open_process(0x0001, False, pid)  # PROCESS_TERMINATE
        if handle:
            try:
                terminate(handle, 1)
            finally:
                close_handle(handle)


def command_start(spec):
    argv = build_argv(spec)
    signature = spec_signature(spec, argv)
    with state_lock(spec["state_dir"]):
        existing = read_record(spec)
        if existing is not None:
            state, image = record_process_state(existing)
            if state == "running":
                if existing.get("signature") == signature:
                    print("YggStack already running (pid=%d)." % existing["pid"])
                    return 0
                raise BridgeError("YggStack is already running with a different spec; stop it first")
            if state == "mismatch":
                raise BridgeError("pid file points to another process (%s); refusing to launch" % image)
            remove_record(spec)

        spec["state_dir"].mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                os.chmod(str(spec["state_dir"]), 0o700)
            except OSError:
                pass
        log_path = _log_path(spec)
        try:
            log_stream = log_path.open("ab")
        except OSError as exc:
            raise BridgeError("cannot open YggStack log %s: %s" % (log_path, exc))
        kwargs = {
            "stdin": subprocess.DEVNULL,
            "stdout": log_stream,
            "stderr": subprocess.STDOUT,
            "close_fds": True,
        }
        if os.name == "nt":
            kwargs["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0x00000008) |
                                        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200))
        else:
            kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(argv, **kwargs)
        except OSError as exc:
            log_stream.close()
            raise BridgeError("could not start YggStack: %s" % exc)
        log_stream.close()
        record = {
            "pid": process.pid,
            "binary": argv[0],
            "signature": signature,
            "started_at": time.time(),
        }
        try:
            write_record(spec, record)
            deadline = time.monotonic() + spec["startup_timeout"]
            stable_after = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise BridgeError("YggStack exited during startup (code %s):\n%s" %
                                      (process.returncode, _tail(log_path)))
                if spec["socks"]:
                    if _socks_ready(spec["socks"]):
                        break
                elif time.monotonic() >= stable_after:
                    break
                time.sleep(0.1)
            else:
                raise BridgeError("YggStack did not become ready within %.1f seconds:\n%s" %
                                  (spec["startup_timeout"], _tail(log_path)))
        except BaseException:
            try:
                _stop_pid(record["pid"], record["binary"])
            except BridgeError:
                pass
            remove_record(spec)
            raise

        if spec["socks"]:
            print("YggStack started (pid=%d); local SOCKS5 handshake is ready." % process.pid)
        else:
            print("YggStack started (pid=%d)." % process.pid)
        print("This confirms local startup only, not remote peer reachability.")
        print("Log: %s" % log_path)
        return 0


def command_status(spec):
    with state_lock(spec["state_dir"]):
        record = read_record(spec)
        if record is None:
            print("STOPPED")
            return 0
        state, image = record_process_state(record)
        if state == "running":
            print("RUNNING pid=%d" % record["pid"])
            return 0
        if state == "mismatch":
            print("STALE_PID_FILE pid=%d actual=%s" % (record["pid"], image),
                  file=sys.stderr)
            return 2
        print("STOPPED (removing stale PID file)")
        remove_record(spec)
        return 0


def command_stop(spec):
    with state_lock(spec["state_dir"]):
        record = read_record(spec)
        if record is None:
            print("YggStack is already stopped.")
            return 0
        state, image = record_process_state(record)
        if state == "mismatch":
            raise BridgeError("PID %d now belongs to %s; refusing to stop it" %
                              (record["pid"], image))
        if state == "stopped":
            remove_record(spec)
            print("Removed stale PID file; YggStack was not running.")
            return 0
        _stop_pid(record["pid"], record["binary"])
        remove_record(spec)
        print("YggStack stopped (pid=%d)." % record["pid"])
        return 0


def command_probe(spec, requested_listen, timeout):
    record = read_record(spec)
    if record is None:
        raise BridgeError("YggStack is not running; start it before probing a forward")
    current_signature = spec_signature(spec, build_argv(spec))
    if record.get("signature") != current_signature:
        raise BridgeError("running YggStack does not match this spec; stop and start it again")
    state, image = record_process_state(record)
    if state == "mismatch":
        raise BridgeError("PID %d is not the recorded YggStack process (%s)" %
                          (record["pid"], image))
    if state != "running":
        raise BridgeError("YggStack is not running")

    if requested_listen is not None:
        address, port = _split_endpoint(requested_listen, "--listen")
        listeners = [item for item in spec["forwards"]
                     if item["listen_address"] == address and item["listen_port"] == port]
        if not listeners:
            raise BridgeError("listener %s is not declared in this spec" %
                              _endpoint_text(address, port))
    else:
        listeners = spec["forwards"]
    if not listeners:
        raise BridgeError("spec contains no TCP forwards to probe")

    failed = False
    for item in listeners:
        local = _endpoint_text(item["listen_address"], item["listen_port"])
        target = _endpoint_text(item["target_address"], item["target_port"])
        try:
            with socket.create_connection((item["listen_address"].compressed,
                                           item["listen_port"]), timeout=timeout):
                print("PASS %s -> %s (TCP connect)" % (local, target))
        except OSError as exc:
            failed = True
            print("FAIL %s -> %s: %s" % (local, target, exc), file=sys.stderr)
    return 1 if failed else 0


def make_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action")
    for action in ("start", "status", "stop"):
        sub = subparsers.add_parser(action)
        sub.add_argument("--spec", required=True, help="path to the bridge JSON spec")
    probe = subparsers.add_parser("probe")
    probe.add_argument("--spec", required=True, help="path to the bridge JSON spec")
    probe.add_argument("--listen", help="probe only this declared local forward")
    probe.add_argument("--timeout", type=float, default=3.0,
                       help="TCP connect timeout in seconds (default: 3)")
    return parser


def main(argv=None):
    args = make_parser().parse_args(argv)
    if not args.action:
        make_parser().print_help()
        return 2
    try:
        spec = load_spec(args.spec)
        if args.action == "start":
            return command_start(spec)
        if args.action == "status":
            return command_status(spec)
        if args.action == "stop":
            return command_stop(spec)
        if args.action == "probe":
            if args.timeout <= 0 or args.timeout > 60:
                raise BridgeError("--timeout must be greater than 0 and at most 60 seconds")
            return command_probe(spec, args.listen, args.timeout)
    except BridgeError as exc:
        print("yggstack-bridge: %s" % exc, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
