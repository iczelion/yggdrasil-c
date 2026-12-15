#!/usr/bin/env python3
"""Verify C runtime SOCKS5 TCP echo against a temporary YggStack test peer.

The Go-based YggStack is used only as the remote test endpoint. It runs with a
user-space TCP mapping to a loopback echo server; the C runtime under test owns
the SOCKS5 client-facing side. No TUN/TAP or persistent YggStack service is
started.
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

DEFAULT_YGGSTACK = r"C:\Users\Admin\tools\yggstack-1.0.7-win7\yggstack.exe"
DEFAULT_C_NODE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "yggstack-c.exe")
PAYLOAD = b"C-core-through-SOCKS5-to-Go-YggStack"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def extract_private_key(yggstack):
    output = subprocess.check_output([yggstack, "-genconf"],
                                     universal_newlines=True,
                                     stderr=subprocess.STDOUT)
    match = re.search(r"(?m)^\s*PrivateKey:\s*[\"']?([0-9a-fA-F]{128})", output)
    if match is None:
        raise RuntimeError("could not generate an ephemeral test identity")
    return match.group(1).lower()


def render_config(private_key, peers, listeners):
    fields = [
        "{",
        "  PrivateKey: " + json.dumps(private_key),
        "  Peers: " + json.dumps(peers),
        "  InterfacePeers: {}",
        "  Listen: " + json.dumps(listeners),
        "  MulticastInterfaces: []",
        "  AllowedPublicKeys: []",
        '  GroupPassword: ""',
        '  AdminListen: "none"',
        '  IfName: "none"',
        "  IfMTU: 65535",
        "}",
        "",
    ]
    return "\n".join(fields)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError:
        return ""


def stop_process(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("SOCKS connection closed with %d bytes pending" % remaining)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_socks_reply(sock):
    header = recv_exact(sock, 4)
    if header[0] != 5:
        raise RuntimeError("unexpected SOCKS reply header: " + header.hex())
    if header[3] == 1:
        address = recv_exact(sock, 4)
    elif header[3] == 4:
        address = recv_exact(sock, 16)
    elif header[3] == 3:
        address = recv_exact(sock, recv_exact(sock, 1)[0])
    else:
        raise RuntimeError("unexpected SOCKS reply address type: " + header.hex())
    return header, address, recv_exact(sock, 2)


def start_loopback_echo():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    received = bytearray()
    stop_event = threading.Event()

    def serve():
        while not stop_event.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(0.2)
                while not stop_event.is_set():
                    try:
                        data = connection.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    received.extend(data)
                    connection.sendall(data)

    thread = threading.Thread(target=serve, name="interop-loopback-echo", daemon=True)
    thread.start()
    return listener, listener.getsockname()[1], stop_event, thread, received


def wait_for_log(process, paths, marker, timeout, label):
    deadline = time.time() + timeout
    while time.time() < deadline:
        text = "\n".join(read_text(path) for path in paths)
        if marker in text:
            return text
        if process.poll() is not None:
            raise RuntimeError("%s exited before %r appeared in its log" % (label, marker))
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for %s log marker %r" % (label, marker))


def tail(text, count=100):
    return "\n".join(text.splitlines()[-count:])


def run(args):
    if not os.path.isfile(args.yggstack):
        raise SystemExit("YggStack test binary not found: " + args.yggstack)
    if not os.path.isfile(args.c_node):
        raise SystemExit("C runtime binary not found; build yggdrasil-c.exe first: " + args.c_node)
    if not 1 <= args.service_port <= 65535:
        raise SystemExit("--service-port must be in 1..65535")

    work = tempfile.mkdtemp(prefix="yggdrasil-c-socks-tcp-interop-")
    peer_port = free_port()
    socks_port = free_port()
    echo_listener, echo_port, echo_stop, echo_thread, echo_received = start_loopback_echo()
    go_config = os.path.join(work, "go-peer.hjson")
    c_config = os.path.join(work, "c-node.hjson")
    go_stdout = os.path.join(work, "go-peer.stdout.log")
    go_stderr = os.path.join(work, "go-peer.stderr.log")
    c_stdout = os.path.join(work, "c-node.stdout.log")
    c_stderr = os.path.join(work, "c-node.stderr.log")
    handles = []
    go_process = c_process = None
    success = False

    def spawn(command, stdout_path, stderr_path):
        stdout = open(stdout_path, "w", encoding="utf-8")
        stderr = open(stderr_path, "w", encoding="utf-8")
        handles.extend([stdout, stderr])
        return subprocess.Popen(command, stdout=stdout, stderr=stderr)

    try:
        go_key = extract_private_key(args.yggstack)
        c_key = extract_private_key(args.yggstack)
        peer_uri = "tcp://127.0.0.1:%d" % peer_port
        with open(go_config, "w", encoding="utf-8") as stream:
            stream.write(render_config(go_key, [], [peer_uri]))
        with open(c_config, "w", encoding="utf-8") as stream:
            stream.write(render_config(c_key, [peer_uri], []))

        go_process = spawn(
            [args.yggstack, "-useconffile", go_config,
             "-remote-tcp", "%d:127.0.0.1:%d" % (args.service_port, echo_port),
             "-loglevel", "debug", "-logto", "stdout"],
            go_stdout, go_stderr)
        go_text = wait_for_log(go_process, [go_stdout, go_stderr],
                               "Mapping Yggdrasil TCP port %d" % args.service_port,
                               20.0, "YggStack test peer")
        go_text = wait_for_log(go_process, [go_stdout, go_stderr],
                               "Your IPv6 address is ", 5.0, "YggStack test peer")
        address_match = re.search(r"Your IPv6 address is ([0-9a-fA-F:]+)", go_text)
        if address_match is None:
            raise RuntimeError("YggStack did not report its IPv6 address")
        go_address = address_match.group(1)

        c_process = spawn(
            [args.c_node, "--config", c_config,
             "--socks5-bind", "127.0.0.1:%d" % socks_port],
            c_stdout, c_stderr)
        c_text = wait_for_log(c_process, [c_stdout, c_stderr],
                              "Yggdrasil TCP peer outbound", 20.0, "C runtime")
        c_text = wait_for_log(c_process, [c_stdout, c_stderr],
                              "SOCKS5 TCP listening", 5.0, "C runtime")
        time.sleep(0.5)  # allow the encrypted session to settle after the link handshake

        with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as client:
            client.settimeout(10.0)
            client.sendall(b"\x05\x01\x00")
            if recv_exact(client, 2) != b"\x05\x00":
                raise RuntimeError("SOCKS5 no-auth negotiation failed")
            request = (b"\x05\x01\x00\x04" +
                       ipaddress.IPv6Address(go_address).packed +
                       struct.pack("!H", args.service_port))
            client.sendall(request)
            reply, _, _ = recv_socks_reply(client)
            if reply[1] != 0:
                raise RuntimeError("SOCKS5 CONNECT failed with REP=%d" % reply[1])
            client.sendall(PAYLOAD)
            echoed = recv_exact(client, len(PAYLOAD))
            if echoed != PAYLOAD:
                raise RuntimeError("TCP echo mismatch: %r" % echoed)

        deadline = time.time() + 2.0
        while bytes(echo_received) != PAYLOAD and time.time() < deadline:
            time.sleep(0.02)
        if bytes(echo_received) != PAYLOAD:
            raise RuntimeError("loopback echo server did not receive the exact test payload")
        c_text = read_text(c_stdout) + "\n" + read_text(c_stderr)
        expected_address = ipaddress.IPv6Address(go_address).compressed.lower()
        route_marker = re.compile(
            r"PathNotify learned IPv6 route\s+" + re.escape(expected_address) + r"(?:\s|$)",
            re.IGNORECASE)
        if route_marker.search(c_text) is None:
            raise RuntimeError("C runtime did not learn the destination through partial-key PathNotify")
        success = True
        print("PASS C-SOCKS5-YGGSTACK-TCP-ECHO: greeting=0500; partial-key lookup/PathNotify learned %s; CONNECT REP=0 to port %d; exact %d-byte echo verified" %
              (expected_address, args.service_port, len(PAYLOAD)))
    finally:
        stop_process(c_process)
        stop_process(go_process)
        echo_stop.set()
        try:
            echo_listener.close()
        except OSError:
            pass
        echo_thread.join(2.0)
        for handle in handles:
            handle.close()
        if success and not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("Artifacts kept at: " + work)
            print("--- YggStack test peer log ---\n" + tail(read_text(go_stdout) + "\n" + read_text(go_stderr)))
            print("--- C runtime log ---\n" + tail(read_text(c_stdout) + "\n" + read_text(c_stderr)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--yggstack", default=os.environ.get("YGGSTACK_BIN", DEFAULT_YGGSTACK),
                        help="temporary Go YggStack test-peer executable")
    parser.add_argument("--c-node", default=DEFAULT_C_NODE,
                        help="C runtime executable to test")
    parser.add_argument("--service-port", type=int, default=8080,
                        help="temporary Yggdrasil-side TCP echo mapping port")
    parser.add_argument("--keep", action="store_true",
                        help="retain temporary configs (contain generated keys) and logs")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
