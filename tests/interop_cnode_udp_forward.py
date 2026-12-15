#!/usr/bin/env python3
"""C-only YggStack UDP forward and DNS live interop test.

Topology (all C binaries plus two tiny host helpers on node C):

  UDP client -> yggstack-c A (-local-udp)  ->  yggdrasil-c B (transit)
                                             ->  yggstack-c C (-remote-udp)
                                                 -> host UDP echo

Checks:
  * -remote-udp / -local-udp relay a UDP echo across two Yggdrasil hops
  * SOCKS5 CONNECT to <64-hex-pubkey>.pk.ygg resolves without DNS
  * -nameserver resolves a name through a DNS server exposed by -remote-udp
  * both SOCKS5 paths reach a TCP echo exposed by -remote-tcp

Usage: python tests/interop_cnode_udp_forward.py [--c-app PATH]
       [--c-stack PATH] [--timeout SEC]
"""

import argparse
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_C_APP = os.path.join(ROOT, "yggdrasil-c.exe" if os.name == "nt" else "yggdrasil-c")
DEFAULT_C_STACK = os.path.join(ROOT, "yggstack-c.exe" if os.name == "nt" else "yggstack-c")

ADDR_RE = re.compile(r"(?:C gateway|C node) address: (\S+)")

DOMAIN = "svc.ygg"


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
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(pattern in read_log(path) for path in paths):
            return
        time.sleep(0.25)
    raise RuntimeError("timeout waiting for %s in %s" % (label, paths))


def genconf(app, json_output):
    argv = [app, "-genconf"] + (["-json"] if json_output else [])
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise RuntimeError("genconf failed: %s" % result.stderr.decode("utf-8", "replace"))
    return json.loads(result.stdout.decode("utf-8", "replace"))


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class UdpEchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True

    def run(self):
        self.sock.settimeout(0.5)
        while self.running:
            try:
                data, address = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.sock.sendto(data, address)
            except OSError:
                pass

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


class DnsServer(threading.Thread):
    """Answers AAAA(DOMAIN) with a fixed address; anything else NXDOMAIN."""

    def __init__(self, address_bytes=b""):
        super().__init__(daemon=True)
        self.address = address_bytes
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True

    def run(self):
        self.sock.settimeout(0.5)
        while self.running:
            try:
                data, address = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            reply = self.build_reply(data)
            if reply:
                try:
                    self.sock.sendto(reply, address)
                except OSError:
                    pass

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass

    def build_reply(self, query):
        if len(query) < 12:
            return None
        # question section: labels until 0, then type+class
        offset = 12
        labels = []
        while offset < len(query):
            tag = query[offset]
            if tag == 0:
                offset += 1
                break
            if tag & 0xC0:
                return None
            labels.append(query[offset + 1:offset + 1 + tag].decode("ascii", "replace").lower())
            offset += 1 + tag
        if offset + 4 > len(query):
            return None
        qtype, qclass = struct.unpack("!HH", query[offset:offset + 4])
        name = ".".join(labels)
        question = query[12:offset + 4]
        header = bytearray(query[:12])
        header[2] = 0x81  # QR + RD
        header[3] = 0x80  # RA
        header[6:8] = b"\x00\x00"
        header[8:12] = b"\x00\x00\x00\x00"
        if name == DOMAIN and qtype == 28 and qclass == 1 and \
                len(self.address) == 16:
            header[6:8] = b"\x00\x01"
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + self.address
            return bytes(header) + question + answer
        return bytes(header) + question


class TcpEchoServer(threading.Thread):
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


def udp_echo_roundtrip(port, payloads, timeout=60):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                for payload in payloads:
                    for attempt in range(3):
                        sock.sendto(payload, ("127.0.0.1", port))
                        got, _ = sock.recvfrom(65535)
                        if got == payload:
                            break
                        last_error = RuntimeError(
                            "udp echo mismatch: %r != %r" % (got, payload))
                    else:
                        raise last_error or RuntimeError("udp echo lost")
            return
        except (OSError, RuntimeError) as exc:
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError("udp echo roundtrip failed: %s" % last_error)


def socks5_connect(socks_port, host_bytes, port, timeout=20):
    """SOCKS5 no-auth CONNECT; host_bytes is raw ATYP payload (addr or name)."""
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            raise RuntimeError("unexpected greeting %r" % greeting)
        request = b"\x05\x01\x00" + host_bytes + struct.pack("!H", port)
        sock.sendall(request)
        reply = b""
        while len(reply) < 4:
            chunk = sock.recv(4 - len(reply))
            if not chunk:
                raise RuntimeError("EOF during CONNECT reply")
            reply += chunk
        atyp = reply[3]
        if atyp == 1:
            rest = 4 + 2
        elif atyp == 4:
            rest = 16 + 2
        elif atyp == 3:
            length = sock.recv(1)
            rest = length[0] + 2 if length else 0
        else:
            raise RuntimeError("bad reply ATYP %d" % atyp)
        while rest > 0:
            chunk = sock.recv(rest)
            if not chunk:
                raise RuntimeError("EOF during CONNECT reply tail")
            rest -= len(chunk)
        if reply[1] != 0:
            raise RuntimeError("CONNECT REP=%d" % reply[1])
        payload = b"ygg-udp-dns-%04d" % random.randint(0, 9999)
        sock.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = sock.recv(len(payload) - len(got))
            if not chunk:
                raise RuntimeError("EOF during echo")
            got += chunk
        if got != payload:
            raise RuntimeError("echo mismatch")
        return True


def socks5_connect_retry(socks_port, host_bytes, port, timeout_each=25, attempts=3):
    last_error = None
    for _ in range(attempts):
        try:
            return socks5_connect(socks_port, host_bytes, port, timeout_each)
        except RuntimeError as exc:
            last_error = exc
            time.sleep(1.0)
    raise RuntimeError("SOCKS5 connect failed: %s" % last_error)


def run_test(args):
    tempdir = tempfile.mkdtemp(prefix="ygudpfwd-")
    procs = []
    udp_echo = UdpEchoServer()
    tcp_echo = TcpEchoServer()
    udp_echo.start()
    tcp_echo.start()
    dns = None
    try:
        cfg_a = genconf(args.c_app, True)
        cfg_b = genconf(args.c_app, True)
        cfg_c = genconf(args.c_app, True)
        port_b = free_port()
        for cfg in (cfg_a, cfg_b, cfg_c):
            cfg.pop("AdminListen", None)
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

        # pk.ygg name for node C: Go Ed25519 private key = seed || public.
        c_priv_hex = cfg_c["PrivateKey"].strip()
        if len(c_priv_hex) != 128:
            raise RuntimeError("unexpected PrivateKey length")
        c_pub_hex = c_priv_hex[64:]
        pkygg_name = c_pub_hex + ".pk.ygg"

        # transit node B
        log_b = os.path.join(tempdir, "nodeB.log")
        procs.append(Proc("nodeB", [args.c_app, "--config", paths["b"]], log_b))
        wait_marker([log_b], "Yggdrasil C node address:", args.timeout, "nodeB ready")

        # node C: remote-udp to the host UDP echo and to the host DNS server,
        # plus a remote-tcp echo for the SOCKS5 checks. The DNS server answers
        # with C's own Yggdrasil address (filled in after C logs it).
        port_remote_udp = random.randint(40000, 60000)
        port_dns_udp = random.randint(40000, 60000)
        port_remote_tcp = random.randint(40000, 60000)
        dns = DnsServer()
        dns.start()
        log_c = os.path.join(tempdir, "nodeC.log")
        procs.append(Proc("nodeC", [
            args.c_stack, "--config", paths["c"],
            "-remote-udp", "%d:127.0.0.1:%d" % (port_remote_udp, udp_echo.port),
            "-remote-udp", "%d:127.0.0.1:%d" % (port_dns_udp, dns.port),
            "-remote-tcp", "%d:127.0.0.1:%d" % (port_remote_tcp, tcp_echo.port),
        ], log_c))
        wait_marker([log_c], "Yggdrasil C gateway address:", args.timeout, "nodeC ready")
        address_c = ADDR_RE.search(read_log(log_c)).group(1)
        dns.address = socket.inet_pton(socket.AF_INET6, address_c)

        # node A: local-udp to C's remote-udp echo, nameserver at C, SOCKS5.
        log_a = os.path.join(tempdir, "nodeA.log")
        procs.append(Proc("nodeA", [
            args.c_stack, "--config", paths["a"],
            "-socks", "127.0.0.1:0",
            "-nameserver", "[%s]:%d" % (address_c, port_dns_udp),
            "-local-udp", "127.0.0.1:0:[%s]:%d" % (address_c, port_remote_udp),
        ], log_a))
        wait_marker([log_a], "Yggdrasil C gateway address:", args.timeout, "nodeA ready")
        match = re.search(r"local-udp listening at \S+?:(\d+)", read_log(log_a))
        if not match:
            raise RuntimeError("nodeA banner missing local-udp line")
        port_a_udp = int(match.group(1))
        match = re.search(r"SOCKS5 TCP listening at \S+?:(\d+)", read_log(log_a))
        if not match:
            raise RuntimeError("nodeA banner missing socks line")
        port_a_socks = int(match.group(1))

        # 1. UDP echo across two hops (local-udp -> transit -> remote-udp).
        payloads = [b"udp-fwd-%04d" % i for i in range(6)]
        payloads.append(b"Z" * 8192)
        udp_echo_roundtrip(port_a_udp, payloads)

        # 2. SOCKS5 CONNECT to <pubkey>.pk.ygg (built-in resolver).
        name_bytes = b"\x03" + bytes([len(pkygg_name)]) + pkygg_name.encode("ascii")
        socks5_connect_retry(port_a_socks, name_bytes, port_remote_tcp)

        # 3. SOCKS5 CONNECT to DOMAIN via -nameserver (DNS over Yggdrasil).
        name_bytes = b"\x03" + bytes([len(DOMAIN)]) + DOMAIN.encode("ascii")
        socks5_connect_retry(port_a_socks, name_bytes, port_remote_tcp)

        print("PASS: C-only UDP forwards, pk.ygg resolver, and -nameserver "
              "(DNS over Yggdrasil) live interop")
        return 0
    except Exception as exc:
        for name in ("nodeB", "nodeC", "nodeA"):
            path = os.path.join(tempdir, name + ".log")
            if os.path.isfile(path):
                print("===== %s.log =====" % name)
                print(read_log(path))
        raise exc
    finally:
        if dns is not None:
            dns.stop()
        udp_echo.stop()
        tcp_echo.stop()
        for proc in procs:
            proc.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c-app", default=DEFAULT_C_APP)
    parser.add_argument("--c-stack", default=DEFAULT_C_STACK)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    for path in (args.c_app, args.c_stack):
        if not os.path.isfile(path):
            print("SKIP: missing binary %s" % path)
            return 0
    return run_test(args)


if __name__ == "__main__":
    sys.exit(main())
