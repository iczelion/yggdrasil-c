#!/usr/bin/env python3
"""Admin API (AdminListen) interoperability check against yggdrasil-go 0.5.16.

Replays the live-probe command set (probe_admin_api{,2}.py) against a running
yggdrasil-c daemon and diffs the normalized responses against the captured Go
reference responses (probe_admin_dump.json / probe_admin_dump2.json). With
--reference it can also boot the Go daemon and diff C against Go live.

Run after building yggdrasil-c (Linux) or yggdrasil-c.exe (Windows):
  python tests/interop_admin_api.py
  python tests/interop_admin_api.py --reference "C:\\Program Files\\Yggdrasil\\yggdrasil.exe"

Comparison policy per case:
  strict - exact match after normalization (envelopes, list, gettun, errors)
  shape  - structure and static values match; volatile fields are masked
  skip   - documented gap (sintf binding is Milestone 4) or future work
"""
import argparse
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time

HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
VOLATILE_KEYS = {
    "uptime", "cost", "latency", "bytes_recvd", "bytes_sent",
    "rate_recvd", "rate_sent", "last_error_time", "routing_entries",
    "port",
}

POLICY = {
    "list_A": "strict",
    "getSelf_A": "shape",
    "GETPEERS_upper": "shape",
    "getPeers_sort_bogus": "shape",
    "getPeers_sort_cost": "shape",
    "getPeers_sort_uptime": "shape",
    "getTree_A": "shape",
    "getPaths_A": "shape",
    "getSessions_A": "shape",
    "gettun": "strict",
    "getmulticastinterfaces": "strict",
    "addPeer_ok": "strict",
    "addPeer_bad_uri": "strict",
    "addPeer_bogus_scheme": "strict",
    "addPeer_sintf": "skip",          # interface binding: Milestone 4
    "removePeer_ok": "strict",
    "removePeer_unknown": "strict",
    "getPeers_after_addPeer": "shape",
    "getPeers_A_up": "shape",
    "getPeers_B_inbound": "shape",
    "getnodeinfo_no_key": "shape",
    "getnodeinfo_self": "shape",
    "getnodeinfo_remote": "shape",
    "getnodeinfo_privacy_note": "shape",
    "getnodeinfo_bogus_key": "strict",
    "unknown_cmd": "strict",
    "empty_obj": "strict",
    "no_request": "strict",
    "malformed": "strict",
    "missing_arguments": "strict",
    "null_arguments": "strict",
    "unknown_top_field": "strict",
    "unknown_arg_field": "shape",
    "keepalive_multi": "shape",
    "pretty_probe": "strict",
    # debug_remoteget* is a separate remote-debug RPC: future work
    "debug_remotegetself": "skip",
    "debug_remotegetpeers": "skip",
    "debug_remotegettree": "skip",
}

# request texts replayed per fixture key (mirrors the live probe)
REQUESTS = {
    "list_A": '{"request":"list","arguments":{}}',
    "getSelf_A": '{"request":"getSelf","arguments":{}}',
    "pretty_probe": '{"request":"getSelf","arguments":{}}',
    "GETPEERS_upper": '{"request":"GETPEERS","arguments":{}}',
    "getPeers_sort_bogus": '{"request":"getPeers","arguments":{"sort":"bogus"}}',
    "getPeers_sort_cost": '{"request":"getPeers","arguments":{"sort":"cost"}}',
    "getPeers_sort_uptime": '{"request":"getPeers","arguments":{"sort":"uptime"}}',
    "getTree_A": '{"request":"getTree","arguments":{}}',
    "getPaths_A": '{"request":"getPaths","arguments":{}}',
    "getSessions_A": '{"request":"getSessions","arguments":{}}',
    "gettun": '{"request":"gettun","arguments":{}}',
    "getmulticastinterfaces": '{"request":"getmulticastinterfaces","arguments":{}}',
    "addPeer_ok": '{"request":"addPeer","arguments":{"uri":"tcp://127.0.0.1:1"}}',
    "addPeer_bad_uri": '{"request":"addPeer","arguments":{"uri":"://"}}',
    "addPeer_bogus_scheme": '{"request":"addPeer","arguments":{"uri":"bogus://x"}}',
    "addPeer_sintf": '{"request":"addPeer","arguments":{"uri":"tcp://127.0.0.1:59998","interface":"x"}}',
    "removePeer_ok": '{"request":"removePeer","arguments":{"uri":"tcp://127.0.0.1:1"}}',
    "removePeer_unknown": '{"request":"removePeer","arguments":{"uri":"tcp://127.0.0.1:2"}}',
    "getPeers_after_addPeer": '{"request":"getPeers","arguments":{}}',
    "getPeers_A_up": '{"request":"getPeers","arguments":{}}',
    "getPeers_B_inbound": '{"request":"getPeers","arguments":{}}',
    "getnodeinfo_no_key": '{"request":"getNodeInfo","arguments":{}}',
    "getnodeinfo_self": None,   # filled with the daemon key
    "getnodeinfo_remote": None,
    "getnodeinfo_privacy_note": None,
    "getnodeinfo_bogus_key": '{"request":"getNodeInfo","arguments":{"key":"0000000000000000000000000000000000000000000000000000000000000000"}}',
    "unknown_cmd": '{"request":"bogus","arguments":{}}',
    "empty_obj": '{}',
    "no_request": '{"request":"","arguments":{}}',
    "malformed": '{broken\n',
    "missing_arguments": '{"request":"getSelf"}',
    "null_arguments": '{"request":"getSelf","arguments":null}',
    "unknown_top_field": '{"request":"getSelf","arguments":{},"zzz":1}',
    "unknown_arg_field": '{"request":"getPeers","arguments":{"zzz":1}}',
    "keepalive_multi": '{"request":"getSelf","arguments":{},"keepalive":true}\n'
                       '{"request":"getPeers","arguments":{},"keepalive":true}\n'
                       '{"request":"list","arguments":{}}',
    "debug_remotegetself": None,
    "debug_remotegetpeers": None,
    "debug_remotegettree": None,
}


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def render_config(private_key, peers, listeners, admin_port, nodeinfo):
    return "\n".join([
        "{",
        "  PrivateKey: \"" + private_key + "\"",
        "  Peers: " + json.dumps(peers),
        "  InterfacePeers: {}",
        "  Listen: " + json.dumps(listeners),
        "  MulticastInterfaces: []",
        "  AllowedPublicKeys: []",
        '  GroupPassword: ""',
        '  AdminListen: "tcp://127.0.0.1:%d"' % admin_port,
        "  IfName: none",
        "  IfMTU: 65535",
        "  NodeInfo: " + nodeinfo,
        "}",
        "",
    ])


def derive_key(private_hex):
    """yggdrasil-c accepts 128-hex private scalars; the public key follows the
    standard Ed25519 derivation used by both implementations. For the fixture
    comparison we only need a stable key, so callers may pass keys explicitly."""
    return private_hex[:64] if len(private_hex) >= 64 else private_hex


def doc_count(text):
    depth = 0
    docs = 0
    for ch in text:
        if ch == "{":
            if depth == 0:
                docs += 1
            depth += 1
        elif ch == "}":
            depth -= 1
    return docs if depth == 0 else docs - 1


def admin_query(port, text, timeout=12.0, keepalive=False):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.settimeout(timeout)
        sock.sendall(text.encode("utf-8"))
        chunks = []
        want = 3 if keepalive else 1
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            joined = b"".join(chunks).decode("utf-8", "replace")
            if doc_count(joined) >= want:
                break
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        sock.close()


def normalize(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if HEX64.match(key):
                key = "<KEY>"
            if key in VOLATILE_KEYS:
                out[key] = "<V>" if not isinstance(item, (dict, list)) else normalize(item)
            else:
                out[key] = normalize(item)
        return out
    if isinstance(value, list):
        items = [normalize(v) for v in value]
        # peer/tree/path entry order can depend on timing ties: compare as sets
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, str):
        value = HEX64.sub("<KEY>", value)
        value = re.sub(r"\b[0-9a-f]{3}:[0-9a-f:]{4,}(/64)?", "<ADDR>", value)
        value = re.sub(r"tcp://[^\"/\s]+:\d+", "tcp://<HOST>:<PORT>", value)
        return value
    return value


def fixture_raw(entry):
    if isinstance(entry, dict):
        return entry.get("raw", json.dumps(entry.get("parsed", entry), indent=2) + "\n")
    return entry


def parse_response(text):
    text = text.strip()
    if not text:
        return None
    # keepalive streams hold several documents: split at top-level boundaries
    docs = []
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                docs.append(text[start:i + 1])
                start = None
    return [json.loads(d) for d in docs]


class Daemon:
    def __init__(self, binary, config_text, workdir, log_name):
        self.config_path = os.path.join(workdir, log_name + ".conf")
        self.log_path = os.path.join(workdir, log_name + ".log")
        with open(self.config_path, "w") as stream:
            stream.write(config_text)
        self.log = open(self.log_path, "w")
        flag = "-useconffile"
        help_text = ""
        try:
            help_text = subprocess.check_output([binary, "--help"],
                                                stderr=subprocess.STDOUT,
                                                universal_newlines=True)
        except (subprocess.CalledProcessError, OSError):
            pass
        if "--config" in help_text and "-useconffile" not in help_text:
            flag = "--config"
        self.proc = subprocess.Popen(
            [binary, flag, self.config_path],
            stdout=self.log, stderr=subprocess.STDOUT)
        self.admin_port = int(re.search(r"AdminListen: \"tcp://127.0.0.1:(\d+)\"",
                                        config_text).group(1))
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError("daemon exited early, see " + self.log_path)
            try:
                admin_query(self.admin_port, '{"request":"gettun","arguments":{}}',
                            timeout=2)
                return
            except (socket.error, OSError):
                time.sleep(0.2)
        raise RuntimeError("daemon admin socket never came up")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()


def run_scenario(port, key_a, key_b):
    out = {}
    for name, text in REQUESTS.items():
        if POLICY.get(name) == "skip":
            continue
        if name == "keepalive_multi":
            out[name] = admin_query(port, text, keepalive=True)
            continue
        if name in ("getnodeinfo_self", "getnodeinfo_privacy_note"):
            text = '{"request":"getNodeInfo","arguments":{"key":"%s"}}' % key_a
        elif name == "getnodeinfo_remote":
            text = '{"request":"getNodeInfo","arguments":{"key":"%s"}}' % key_b
        if name == "getnodeinfo_remote" and key_b is None:
            continue
        out[name] = admin_query(port, text)
    return out


def load_fixtures(paths):
    fixtures = {}
    for path in paths:
        if os.path.isfile(path):
            with open(path) as stream:
                fixtures.update(json.load(stream))
    return fixtures


OPTIONAL_KEYS = {"rate_recvd", "rate_sent", "latency", "last_error",
                 "last_error_time", "uptime", "cost", "bytes_recvd",
                 "bytes_sent", "port", "priority", "routing_entries"}


def skeleton(value):
    """Collect dict keys and static strings for subset checks. Volatile
    subtrees (rates, errors, timings) and booleans are presence-only and are
    skipped: the live probe captured them in states this scenario cannot
    reproduce (interface-error entries are a documented Milestone 4 gap)."""
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in OPTIONAL_KEYS:
                continue
            found.add("key:" + key)
            found |= skeleton(item)
    elif isinstance(value, list):
        for item in value:
            found |= skeleton(item)
    elif isinstance(value, str):
        if not value.startswith("<") and item_safe(value):
            found.add("val:" + value)
    return found


def item_safe(value):
    return value not in ("", "interface \"x\" not found") and not value.startswith(
        "dial tcp ")


def compare(name, live_text, fixture_text, mode="fixture"):
    try:
        live = parse_response(live_text)
        ref = parse_response(fixture_text)
    except ValueError as err:
        return False, "json error: %s" % err
    if live is None or ref is None:
        return False, "empty response"
    policy = POLICY.get(name, "shape")
    if mode == "live":
        # two runs of the same scenario: full normalized equality
        norm_live = normalize(live)
        norm_ref = normalize(ref)
        if json.dumps(norm_live, sort_keys=True) != json.dumps(norm_ref, sort_keys=True):
            return False, "live mismatch\n  a: %s\n  b: %s" % (
                json.dumps(norm_live, sort_keys=True)[:300],
                json.dumps(norm_ref, sort_keys=True)[:300])
        return True, "live-equal"
    if name == "list_A":
        # documented scope: 11 of 14 commands; debug_remoteget* is future work
        live_cmds = {e.get("command"): e for e in live[0]["response"]["list"]}
        ref_cmds = {e.get("command"): e for e in ref[0]["response"]["list"]}
        extra = set(ref_cmds) - set(live_cmds)
        if extra != {"debug_remotegetself", "debug_remotegetpeers",
                     "debug_remotegettree"}:
            return False, "unexpected command set delta: %s" % sorted(extra)
        for cmd, entry in live_cmds.items():
            if cmd not in ref_cmds:
                return False, "unknown command %s" % cmd
            if normalize(entry) != normalize(ref_cmds[cmd]):
                return False, "entry mismatch for %s: %s vs %s" % (
                    cmd, entry, ref_cmds[cmd])
        return True, "11/14 commands"
    if policy == "strict":
        if len(live) != len(ref):
            return False, "document count %d != %d" % (len(live), len(ref))
        norm_live = normalize(live)
        norm_ref = normalize(ref)
        if norm_live != norm_ref:
            return False, "strict mismatch\n  live: %s\n  ref:  %s" % (
                json.dumps(norm_live, sort_keys=True)[:400],
                json.dumps(norm_ref, sort_keys=True)[:400])
        return True, "exact"
    # fixture mode, stateful payload: the reference skeleton must be covered
    if len(ref) > len(live):
        return False, "document count %d < %d" % (len(live), len(ref))
    def strip_debug(node):
        if isinstance(node, dict):
            return {k: strip_debug(v) for k, v in node.items()}
        if isinstance(node, list):
            out = []
            for item in node:
                if isinstance(item, dict) and item.get("command", "").startswith(
                        "debug_remoteget"):
                    continue
                out.append(strip_debug(item))
            return out
        return node

    live_skel = skeleton(normalize(live))
    for doc in strip_debug(ref):
        missing = skeleton(normalize(doc)) - live_skel - {"val:null"}
        missing = {m for m in missing if not m.startswith("val:0")}
        if missing:
            return False, "missing skeleton elements: %s\n  live: %s" % (
                sorted(missing)[:6], json.dumps(live)[:400])
    return True, "skeleton"


def find_binary(explicit, names):
    if explicit:
        return explicit
    for name in names:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), name)
        if os.path.isfile(path):
            return path
        if os.path.isfile(name):
            return name
    return None


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", help="yggdrasil-c binary (default: auto)")
    parser.add_argument("--reference", default=os.environ.get(
        "YGGDRASIL_REFERENCE",
        r"C:\Program Files\Yggdrasil\yggdrasil.exe" if platform.system() == "Windows" else ""),
        help="Go reference binary; enables the live C-vs-Go diff")
    parser.add_argument("--fixtures", action="append",
                        default=None, help="fixture dump(s) (json)")
    parser.add_argument("--workdir", default=None)
    args = parser.parse_args()

    binary = find_binary(args.binary, ["yggdrasil-c.exe", "yggdrasil-c"])
    if not binary:
        print("SKIP: yggdrasil-c binary not found (build it first)")
        return 2

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    fixture_paths = args.fixtures or [
        os.path.join(root, "probe_admin_dump.json"),
        os.path.join(root, "probe_admin_dump2.json"),
        os.path.join(os.path.dirname(root), "probe_admin_dump.json"),
        os.path.join(os.path.dirname(root), "probe_admin_dump2.json"),
        os.path.join(root, "probe_admin_work", "probe_admin_dump.json"),
        os.path.join(root, "probe_admin_work", "probe_admin_dump2.json"),
    ]
    fixtures = load_fixtures(fixture_paths)
    if not fixtures:
        print("SKIP: no probe_admin_dump*.json fixtures found")
        return 2

    work = args.workdir or tempfile.mkdtemp(prefix="admin_interop_")
    def gen_key():
        text = subprocess.check_output([binary, "-genconf"],
                                       universal_newlines=True)
        match = re.search(r"PrivateKey:\s*\"?([0-9a-fA-F]{128})\"?", text)
        if not match:
            raise RuntimeError("could not read a private key from -genconf")
        return match.group(1).lower()

    key_a = gen_key()
    key_b = gen_key()
    nodeinfo_a = '{"nested":{"x":1},"probe":"admin-api-A"}'
    nodeinfo_b = '{"flag":true,"num":42,"probe":"admin-api-B","s":"h\\u00e9llo"}'

    daemons = []
    try:
        admin_a = free_port()
        cfg_a = render_config(key_a, [], ["tcp://127.0.0.1:%d" % free_port()],
                              admin_a, nodeinfo_a)
        d_a = Daemon(binary, cfg_a, work, "node_a")
        daemons.append(d_a)

        admin_b = free_port()
        listen_b = free_port()
        cfg_b = render_config(key_b, ["tcp://127.0.0.1:%d" % listen_b],
                              ["tcp://127.0.0.1:%d" % listen_b],
                              admin_b, nodeinfo_b)
        # node A must listen on the port node B dials
        admin_a2 = free_port()
        listen_a = free_port()
        cfg_a = render_config(key_a, [], ["tcp://127.0.0.1:%d" % listen_a],
                              admin_a2, nodeinfo_a)
        d_a.stop()
        daemons.remove(d_a)
        d_a = Daemon(binary, cfg_a, work, "node_a")
        daemons.append(d_a)
        cfg_b = render_config(key_b, ["tcp://127.0.0.1:%d" % listen_a],
                              ["tcp://127.0.0.1:%d" % listen_b],
                              admin_b, nodeinfo_b)
        d_b = Daemon(binary, cfg_b, work, "node_b")
        daemons.append(d_b)

        # real self keys via getSelf (crypto-free)
        self_a = admin_query(d_a.admin_port, '{"request":"getSelf","arguments":{}}')
        self_b = admin_query(d_b.admin_port, '{"request":"getSelf","arguments":{}}')
        key_a = json.loads(self_a)["response"]["key"]
        key_b = json.loads(self_b)["response"]["key"]

        # wait for the A-B session (needed by getnodeinfo_remote)
        deadline = time.time() + 20
        while time.time() < deadline:
            resp = admin_query(d_a.admin_port, '{"request":"getPeers","arguments":{}}')
            if '"up": true' in resp:
                break
            time.sleep(0.5)

        live = run_scenario(d_a.admin_port, key_a, key_b)

        passed = failed = skipped = 0
        for name in sorted(set(list(REQUESTS) + list(fixtures))):
            policy = POLICY.get(name, "shape")
            if policy == "skip" or name not in live or name not in fixtures:
                skipped += 1
                continue
            ok, detail = compare(name, live[name], fixture_raw(fixtures[name]))
            if ok:
                passed += 1
                print("PASS %s (%s)" % (name, detail))
            else:
                failed += 1
                print("FAIL %s: %s" % (name, detail))
        print("admin_api_interop: %d passed, %d failed, %d skipped" %
              (passed, failed, skipped))

        if args.reference and os.path.isfile(args.reference):
            # live C-vs-Go diff on the same scenario
            admin_g = free_port()
            listen_g = free_port()
            cfg_g = render_config(gen_key(), [],
                                  ["tcp://127.0.0.1:%d" % listen_g],
                                  admin_g, nodeinfo_a)
            d_g = Daemon(args.reference, cfg_g, work, "node_go")
            daemons.append(d_g)
            go_self = admin_query(d_g.admin_port,
                                  '{"request":"getSelf","arguments":{}}')
            go_key = json.loads(go_self)["response"]["key"]
            go_live = run_scenario(d_g.admin_port, go_key, None)
            cross_failed = 0
            for name in sorted(go_live):
                if name not in live:
                    continue
                ok, detail = compare(name, live[name], go_live[name], mode="live")
                status = "PASS" if ok else "FAIL"
                if not ok:
                    cross_failed += 1
                print("%s C-vs-Go %s%s" % (status, name,
                                           "" if ok else ": " + detail))
            if cross_failed:
                return 1
        return 1 if failed else 0
    finally:
        for daemon in daemons:
            daemon.stop()


if __name__ == "__main__":
    sys.exit(main())
