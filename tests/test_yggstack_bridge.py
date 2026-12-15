import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
WRAPPER = REPO / "tools" / "yggstack_bridge.py"
FAKE_YGGSTACK = r'''
import re
import select
import socket
import sys

listeners = []
socks_listener = None
args = sys.argv[1:]
for index, arg in enumerate(args[:-1]):
    value = args[index + 1]
    if arg == "-socks":
        host, port = value.rsplit(":", 1)
        if host.startswith("["):
            host = host[1:-1]
        listener = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                                 socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, int(port)))
        listener.listen(8)
        listeners.append(listener)
        socks_listener = listener
    elif arg == "-local-tcp":
        match = re.match(r"^([^:]+):(\d+):\[([^]]+)\]:(\d+)$", value)
        if not match:
            raise SystemExit("bad local-tcp endpoint: " + value)
        host, port = match.group(1), int(match.group(2))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(8)
        listeners.append(listener)

while True:
    readable, _, _ = select.select(listeners, [], [], 0.2)
    for listener in readable:
        conn, _ = listener.accept()
        try:
            if listener is socks_listener:
                conn.settimeout(1.0)
                greeting = conn.recv(3)
                if greeting == b"\x05\x01\x00":
                    conn.sendall(b"\x05\x00")
        finally:
            conn.close()
'''


def free_port(excluded=()):
    for _ in range(20):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        finally:
            sock.close()
        if port not in excluded:
            return port
    raise RuntimeError("could not find a unique temporary TCP port")


class YggStackBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="yggstack-bridge-test-")
        self.root = Path(self.temp.name)
        self.fake = self.root / "fake_yggstack.py"
        self.fake.write_text(FAKE_YGGSTACK, encoding="utf-8")
        self.config = self.root / "yggdrasil.conf"
        self.config.write_text("{}\n", encoding="utf-8")
        self.socks_port = free_port()
        self.forward_port = free_port((self.socks_port,))
        self.state_dir = self.root / "state"
        self.spec = self.root / "bridge.json"
        self._write_spec()

    def tearDown(self):
        if self.spec.exists():
            try:
                self.run_wrapper("stop", timeout=8)
            except Exception:
                pass
        self.temp.cleanup()

    def _write_spec(self, **updates):
        data = {
            "command": [sys.executable, str(self.fake)],
            "config": str(self.config),
            "state_dir": str(self.state_dir),
            "socks": "127.0.0.1:%d" % self.socks_port,
            "forwards": [{
                "listen": "127.0.0.1:%d" % self.forward_port,
                "target": "[2001:db8::1]:22",
            }],
            "startup_timeout": 5,
        }
        data.update(updates)
        self.spec.write_text(json.dumps(data), encoding="utf-8")

    def run_wrapper(self, action, *extra, timeout=12):
        return subprocess.run(
            [sys.executable, str(WRAPPER), action, "--spec", str(self.spec)] + list(extra),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=timeout)

    def test_start_status_probe_stop(self):
        started = self.run_wrapper("start")
        self.assertEqual(started.returncode, 0, started.stdout)
        self.assertIn("local SOCKS5 handshake is ready", started.stdout)

        status = self.run_wrapper("status")
        self.assertEqual(status.returncode, 0, status.stdout)
        self.assertIn("RUNNING pid=", status.stdout)

        probe = self.run_wrapper("probe", "--listen",
                                 "127.0.0.1:%d" % self.forward_port)
        self.assertEqual(probe.returncode, 0, probe.stdout)
        self.assertIn("PASS 127.0.0.1:%d -> [2001:db8::1]:22" % self.forward_port,
                      probe.stdout)

        stopped = self.run_wrapper("stop")
        self.assertEqual(stopped.returncode, 0, stopped.stdout)
        self.assertIn("YggStack stopped", stopped.stdout)
        self.assertIn("STOPPED", self.run_wrapper("status").stdout)

    def test_refuses_non_loopback_forward(self):
        self._write_spec(forwards=[{
            "listen": "0.0.0.0:%d" % self.forward_port,
            "target": "[2001:db8::1]:22",
        }])
        result = self.run_wrapper("start")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("loopback", result.stdout)

    def test_refuses_socks_forward_port_collision(self):
        self._write_spec(forwards=[{
            "listen": "127.0.0.1:%d" % self.socks_port,
            "target": "[2001:db8::1]:22",
        }])
        result = self.run_wrapper("start")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("duplicate local forward listener", result.stdout)

    def test_refuses_non_ipv6_remote_target(self):
        self._write_spec(forwards=[{
            "listen": "127.0.0.1:%d" % self.forward_port,
            "target": "[192.0.2.1]:22",
        }])
        result = self.run_wrapper("start")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("must be IPv6", result.stdout)


if __name__ == "__main__":
    unittest.main()
