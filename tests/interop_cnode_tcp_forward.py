#!/usr/bin/env python3
"""C-only YggStack TCP forward live interop test.

Topology (all C binaries):

  host TCP -> yggstack-c A (local-tcp)  ->  yggdrasil-c B (transit)
                                          ->  yggstack-c C (remote-tcp) -> host TCP echo

Checks:
  * yggdrasil-c -genconf / -genconf -json output (JSON parses, config loads)
  * three-node discovery: A and C each peer with the transit node B
  * -remote-tcp on C maps a Yggdrasil TCP port to a host echo server
  * -local-tcp on A relays a host TCP connection to C's Yggdrasil port
  * a TCP echo crosses two Yggdrasil hops both ways

Usage: python tests/interop_cnode_tcp_forward.py [--top {all,bridge}]
       [--c-app PATH] [--c-stack PATH] [--timeout SEC]
"""

import argparse
import json
import os
import random
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_C_APP = os.path.join(ROOT, "yggdrasil-c.exe" if os.name == "nt" else "yggdrasil-c")
DEFAULT_C_STACK = os.path.join(ROOT, "yggstack-c.exe" if os.name == "nt" else "yggstack-c")

ADDR_RE = re.compile(r"(?:C gateway|C node) address: (\S+)")
LEARNED_RE = re.compile(r"PathNotify learned IPv6 route")


class Proc:
    def __init__(self, name, argv, log_path):
        self.name = name
        self.log_path = log_path
        self.log = open(log_path, "wb")
        self.proc = subprocess.Popen(
            argv, stdout=self.log, stderr=subprocess.STDOUT,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0),
        )

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        try:
            self.log.close()
        except Exception:
            pass


def read_log(path):
    try:
        with open(path, "rb") as handle:
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def wait_marker(paths, pattern, timeout, label):
    """Wait until every (path) log matches pattern (str or list of str)."""
    patterns = pattern if isinstance(pattern, (list, tuple)) else [pattern]
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(any(p in read_log(path) for p in patterns) for path in paths):
            return
        time.sleep(0.25)
    raise RuntimeError("timeout waiting for %s in %s" % (label, paths))


def genconf(app, tempdir, name, json_output):
    argv = [app, "-genconf"] + (["-json"] if json_output else [])
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise RuntimeError("genconf failed for %s: %s" % (name, result.stderr.decode("utf-8", "replace")))
    text = result.stdout.decode("utf-8", "replace")
    if json_output:
        return json.loads(text)
    if "PrivateKey" not in text:
        raise RuntimeError("genconf HJSON output missing PrivateKey")
    return text


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class EchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.running = True

    def run(self):
        self.sock.settimeout(0.5)
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        try:
            conn.settimeout(10)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


class EchoRetry(Exception):
    pass


def echo_roundtrip(port, payloads, timeout=30):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(10)
                for payload in payloads:
                    sock.sendall(payload)
                    got = b""
                    while len(got) < len(payload):
                        chunk = sock.recv(len(payload) - len(got))
                        if not chunk:
                            raise EchoRetry("EOF during echo")
                        got += chunk
                    if got != payload:
                        raise RuntimeError("echo mismatch: %r != %r" % (got, payload))
                return
        except (OSError, EchoRetry) as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError("echo roundtrip failed: %s" % last_error)


def run_forward_test(args):
    tempdir = tempfile.mkdtemp(prefix="yggfwd-")
    procs = []
    echo = EchoServer()
    echo.start()
    try:
        # 1. genconf smoke (HJSON + JSON), then use the JSON as node configs.
        genconf(args.c_app, tempdir, "hjson", json_output=False)
        cfg_a = genconf(args.c_app, tempdir, "a", json_output=True)
        cfg_b = genconf(args.c_app, tempdir, "b", json_output=True)
        cfg_c = genconf(args.c_app, tempdir, "c", json_output=True)

        port_b = free_port()
        for cfg in (cfg_a, cfg_b, cfg_c):
            cfg.pop("AdminListen", None)  # no admin listener in the test nodes
            cfg["MulticastInterfaces"] = []
        cfg_b["Listen"] = ["tcp://127.0.0.1:%d" % port_b]
        cfg_b["Peers"] = []
        cfg_a["Listen"] = []
        cfg_a["Peers"] = ["tcp://127.0.0.1:%d" % port_b]
        cfg_c["Listen"] = []
        cfg_c["Peers"] = ["tcp://127.0.0.1:%d" % port_b]

        paths = {}
        for name, cfg in (("b", cfg_b), ("a", cfg_a), ("c", cfg_c)):
            cfg_path = os.path.join(tempdir, "config-%s.json" % name)
            with open(cfg_path, "w") as handle:
                json.dump(cfg, handle)
            paths[name] = cfg_path

        # 2. transit node B.
        log_b = os.path.join(tempdir, "nodeB.log")
        procs.append(Proc("nodeB", [args.c_app, "--config", paths["b"]], log_b))
        wait_marker([log_b], "Yggdrasil C node address:", args.timeout, "nodeB ready")

        # 3. gateway C with -remote-tcp mapping a Ygg port to the echo server.
        port_remote = random.randint(40000, 60000)
        log_c = os.path.join(tempdir, "nodeC.log")
        procs.append(Proc("nodeC", [
            args.c_stack, "--config", paths["c"],
            "-remote-tcp", "%d:127.0.0.1:%d" % (port_remote, echo.port),
        ], log_c))
        wait_marker([log_c], "Yggdrasil C gateway address:", args.timeout, "nodeC ready")
        wait_marker([log_c], "remote-tcp serving Yggdrasil TCP port %d" % port_remote,
                    args.timeout, "nodeC remote-tcp")
        address_c = ADDR_RE.search(read_log(log_c)).group(1)

        # 4. gateway A with -local-tcp relaying to C's Yggdrasil port.
        log_a = os.path.join(tempdir, "nodeA.log")
        procs.append(Proc("nodeA", [
            args.c_stack, "--config", paths["a"],
            "-local-tcp", "127.0.0.1:0:[%s]:%d" % (address_c, port_remote),
        ], log_a))
        wait_marker([log_a], "Yggdrasil C gateway address:", args.timeout, "nodeA ready")
        match = re.search(r"local-tcp listening at \S+?:(\d+)", read_log(log_a))
        if not match:
            raise RuntimeError("nodeA banner missing local-tcp line")
        port_a = int(match.group(1))

        # 5. echo across two hops (retries while discovery resolves),
        # then require the PathNotify marker A learned while relaying.
        payloads = [b"ygg-forward-%04d" % i for i in range(8)]
        payloads.append(b"X" * 32768)  # larger than one forward buffer
        echo_roundtrip(port_a, payloads)
        wait_marker([log_a], LEARNED_RE.pattern, args.timeout, "nodeA PathNotify")

        text_a = read_log(log_a)
        text_c = read_log(log_c)
        if "failed" in text_a.lower() or "failed" in text_c.lower():
            raise RuntimeError("failure marker in gateway logs")
        print("PASS: C-only three-node TCP forwards (local-tcp/remote-tcp) and "
              "genconf live interop")
        return 0
    except Exception as exc:
        for name in ("nodeB", "nodeC", "nodeA"):
            path = os.path.join(tempdir, name + ".log")
            if os.path.isfile(path):
                print("===== %s.log =====" % name)
                print(read_log(path))
        raise exc
    finally:
        echo.stop()
        for proc in procs:
            proc.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", default="all", choices=("all",))
    parser.add_argument("--c-app", default=DEFAULT_C_APP)
    parser.add_argument("--c-stack", default=DEFAULT_C_STACK)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    for path in (args.c_app, args.c_stack):
        if not os.path.isfile(path):
            print("SKIP: missing binary %s" % path)
            return 0
    return run_forward_test(args)


if __name__ == "__main__":
    sys.exit(main())
