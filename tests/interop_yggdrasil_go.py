#!/usr/bin/env python3
"""Live TCP/Ironwood interoperability check against yggdrasil-go 0.5.16.

Run after building yggdrasil-c.exe:
  python tests/interop_yggdrasil_go.py
  python tests/interop_yggdrasil_go.py --reference "C:\Program Files\Yggdrasil\yggdrasil.exe"
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def extract_private_key(reference):
    text = subprocess.check_output([reference, "-genconf"], universal_newlines=True)
    match = re.search(r"(?m)^\s*PrivateKey:\s*([0-9a-fA-F]{128})\s*$", text)
    if not match:
        raise RuntimeError("could not read an Ed25519 private key from -genconf")
    return match.group(1).lower()


def render_config(private_key, peers, listeners, admin_port):
    lines = [
        "{",
        "  PrivateKey: " + private_key,
        "  Peers: " + json.dumps(peers),
        "  InterfacePeers: {}",
        "  Listen: " + json.dumps(listeners),
        "  MulticastInterfaces: []",
        "  AllowedPublicKeys: []",
        '  GroupPassword: ""',
        '  AdminListen: "tcp://127.0.0.1:%d"' % admin_port,
        "  IfName: none",
        "  IfMTU: 65535",
        "}",
    ]
    return "\n".join(lines) + "\n"


def read_log(path):
    try:
        with open(path, "r") as stream:
            return stream.read()
    except IOError:
        return ""


def query_peers(admin_port):
    request = {"request": "getPeers", "arguments": {}}
    with socket.create_connection(("127.0.0.1", admin_port), timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall(json.dumps(request).encode("utf-8") + b"\n")
        response = sock.makefile("rb").read()
    if not response:
        return []
    data = json.loads(response.decode("utf-8"))
    if data.get("status") != "success":
        raise RuntimeError("reference admin getPeers failed: " + repr(data))
    return data.get("response", {}).get("peers", [])


def spawn(args, stdout_path, stderr_path, handles):
    stdout = open(stdout_path, "w")
    stderr = open(stderr_path, "w")
    handles.extend([stdout, stderr])
    return subprocess.Popen(args, stdout=stdout, stderr=stderr)


def stop_process(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_case(reference, c_node, work, c_outbound):
    port = free_port()
    go_admin = free_port()
    c_admin = free_port()
    go_key = extract_private_key(reference)
    c_key = extract_private_key(reference)
    c_public = c_key[64:]
    uri = "tcp://127.0.0.1:%d" % port

    go_peers = [] if c_outbound else [uri]
    go_listen = [uri] if c_outbound else []
    c_peers = [uri] if c_outbound else []
    c_listen = [] if c_outbound else [uri]
    go_conf = os.path.join(work, "go-outbound.hjson" if c_outbound else "go-inbound.hjson")
    c_conf = os.path.join(work, "c-outbound.hjson" if c_outbound else "c-inbound.hjson")
    with open(go_conf, "w") as stream:
        stream.write(render_config(go_key, go_peers, go_listen, go_admin))
    with open(c_conf, "w") as stream:
        stream.write(render_config(c_key, c_peers, c_listen, c_admin))

    go_log = os.path.join(work, "go.log")
    go_err = os.path.join(work, "go.err")
    c_log = os.path.join(work, "c.log")
    c_err = os.path.join(work, "c.err")
    handles = []
    go_process = c_process = None
    direction = "C-outbound -> go-listener" if c_outbound else "go-outbound -> C-listener"
    try:
        if c_outbound:
            go_process = spawn([reference, "-useconffile", go_conf,
                               "-loglevel", "debug", "-logto", "stdout"],
                              go_log, go_err, handles)
            time.sleep(0.7)
            c_process = spawn([c_node, "--config", c_conf,
                               "--socks5-bind", "127.0.0.1:0"],
                              c_log, c_err, handles)
        else:
            c_process = spawn([c_node, "--config", c_conf,
                               "--socks5-bind", "127.0.0.1:0"],
                              c_log, c_err, handles)
            time.sleep(0.7)
            go_process = spawn([reference, "-useconffile", go_conf,
                                "-loglevel", "debug", "-logto", "stdout"],
                               go_log, go_err, handles)

        # getPeers reports the C node as the remote in both directions.
        expected_key = c_public
        deadline = time.time() + 15.0
        peer = None
        while time.time() < deadline:
            if go_process.poll() is not None or c_process.poll() is not None:
                break
            try:
                peers = query_peers(go_admin)
                peer = next((item for item in peers
                             if item.get("key", "").lower() == expected_key), None)
                if peer is not None and peer.get("up") and int(peer.get("port", 0)) > 0:
                    break
            except (OSError, ValueError, RuntimeError):
                pass
            time.sleep(0.2)

        time.sleep(6.5)
        peers = query_peers(go_admin)
        peer = next((item for item in peers
                     if item.get("key", "").lower() == expected_key), None)
        go_text, c_text = read_log(go_log), read_log(c_log)
        go_errors, c_errors = read_log(go_err), read_log(c_err)
        disconnect_marker = "Disconnected outbound:" if c_outbound else "Disconnected inbound:"
        session_end = "outbound Ironwood peer session ended" if c_outbound else "inbound Ironwood peer session ended"
        if (go_process.poll() is not None or c_process.poll() is not None or
                peer is None or not peer.get("up") or int(peer.get("port", 0)) == 0 or
                disconnect_marker in go_text or session_end in c_errors):
            raise RuntimeError(
                "interop failed (%s)\nGo log:\n%s\nC log:\n%s\nC stderr:\n%s\nGo stderr:\n%s" %
                (direction, go_text, c_text, c_errors, go_errors))
        print("PASS %s: v0.5.16 admin getPeers reports key=%s up=true port=%s" %
              (direction, expected_key, peer.get("port")))
    finally:
        stop_process(c_process)
        stop_process(go_process)
        for handle in handles:
            handle.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default=os.environ.get(
        "YGGDRASIL_REFERENCE", r"C:\Program Files\Yggdrasil\yggdrasil.exe"))
    parser.add_argument("--c-node", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "yggdrasil-c.exe"))
    parser.add_argument("--keep", action="store_true",
                        help="keep generated configs and logs in the temp directory")
    args = parser.parse_args()
    if not os.path.isfile(args.reference):
        raise SystemExit("reference yggdrasil-go executable not found: " + args.reference)
    if not os.path.isfile(args.c_node):
        raise SystemExit("C node executable not found: " + args.c_node)
    version = subprocess.check_output([args.reference, "-version"],
                                      universal_newlines=True, stderr=subprocess.STDOUT)
    if "0.5.16" not in version:
        raise SystemExit("reference binary must be yggdrasil-go 0.5.16; got: " + version)
    work = tempfile.mkdtemp(prefix="yggdrasil-c-interop-")
    try:
        run_case(args.reference, args.c_node, work, True)
        run_case(args.reference, args.c_node, work, False)
        print("Both TCP directions completed the signed metadata handshake and remained registered as Ironwood peers.")
    except Exception:
        print("Artifacts kept at: " + work)
        raise
    else:
        if args.keep:
            print("Artifacts kept at: " + work)
        else:
            shutil.rmtree(work)


if __name__ == "__main__":
    main()
