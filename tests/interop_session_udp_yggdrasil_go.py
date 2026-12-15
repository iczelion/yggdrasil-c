#!/usr/bin/env python3
"""Verify one direct C-to-Go IPv6/UDP payload reaches Go's session receive path.

The Go reference node runs with IfName=none. The test therefore proves only
that a valid IPv6/UDP datagram arrived as decrypted session payload bytes,
measured by the Go admin getSessions counter; it does not test TUN or host UDP
socket delivery, a UDP reply, multihop routing, or general data-plane support.

Build the C helper with `mingw32-make session-interop-probe`, then run:
  python tests/interop_session_udp_yggdrasil_go.py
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

GROUP_PASSWORD = "ironwood-session-interoperability"


def free_port():
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def extract_private_key(reference):
    text=subprocess.check_output([reference,"-genconf"],universal_newlines=True)
    for line in text.splitlines():
        if line.strip().startswith("PrivateKey:"):
            key=line.split(":",1)[1].strip().lower()
            if len(key)==128:
                return key
    raise RuntimeError("could not read an Ed25519 private key from -genconf")


def render_config(private_key,listen,admin_port):
    return "\n".join([
        "{",
        "  PrivateKey: "+private_key,
        "  Peers: []",
        "  InterfacePeers: {}",
        "  Listen: "+json.dumps(listen),
        "  MulticastInterfaces: []",
        "  AllowedPublicKeys: []",
        "  GroupPassword: "+json.dumps(GROUP_PASSWORD),
        "  NodeInfo: "+json.dumps({"interop":"yggdrasil-c-session-probe"}),
        "  NodeInfoPrivacy: true",
        '  AdminListen: "tcp://127.0.0.1:%d"'%admin_port,
        "  IfName: none",
        "  IfMTU: 65535",
        "}",
        "",
    ])


def query_admin(admin_port,request):
    message={"request":request,"arguments":{}}
    with socket.create_connection(("127.0.0.1",admin_port),timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall(json.dumps(message).encode("utf-8")+b"\n")
        response=sock.makefile("rb").read()
    if not response:
        raise RuntimeError("Go admin returned an empty response to "+request)
    data=json.loads(response.decode("utf-8"))
    if data.get("status")!="success":
        raise RuntimeError("Go admin "+request+" failed: "+repr(data))
    return data.get("response",{})


def query_peers(admin_port):
    return query_admin(admin_port,"getPeers").get("peers",[])


def find_session(admin_port,peer_key):
    sessions=query_admin(admin_port,"getSessions").get("sessions",[])
    return next((item for item in sessions
                 if item.get("key","").lower()==peer_key.lower()),None)


def read_text(path):
    try:
        with open(path,"r",encoding="utf-8",errors="replace") as stream:
            return stream.read()
    except OSError:
        return ""


def wait_for_marker(path,process,marker,deadline,diagnostic_paths):
    while time.time()<deadline:
        text=read_text(path)
        if marker in text:
            return text
        if process.poll() is not None:
            details="\n".join("--- %s ---\n%s"%(name,read_text(file_path))
                               for name,file_path in diagnostic_paths)
            raise RuntimeError("C probe exited before marker %s (rc=%d)\n%s"%
                               (marker,process.returncode,details))
        time.sleep(0.05)
    details="\n".join("--- %s ---\n%s"%(name,read_text(file_path))
                       for name,file_path in diagnostic_paths)
    raise RuntimeError("timed out waiting for C probe marker %s\n%s"%
                       (marker,details))


def stop(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run_case(reference,probe,work):
    port=free_port()
    admin=free_port()
    go_key=extract_private_key(reference)
    c_key=extract_private_key(reference)
    c_public=c_key[64:]
    uri="tcp://127.0.0.1:%d"%port
    conf=os.path.join(work,"go.hjson")
    go_log=os.path.join(work,"go.log")
    go_err=os.path.join(work,"go.err")
    probe_out=os.path.join(work,"probe.out")
    probe_err=os.path.join(work,"probe.err")
    with open(conf,"w") as stream:
        stream.write(render_config(go_key,[uri],admin))

    go=None
    c_process=None
    try:
        with open(go_log,"wb") as out,open(go_err,"wb") as error:
            go=subprocess.Popen([reference,"-useconffile",conf,
                                 "-loglevel","debug","-logto","stdout"],
                                stdout=out,stderr=error)
            deadline=time.time()+10.0
            while time.time()<deadline:
                if go.poll() is not None:
                    raise RuntimeError("reference yggdrasil process exited early\n"+
                                       read_text(go_log)+"\n"+read_text(go_err))
                try:
                    query_peers(admin)
                    break
                except (OSError,ValueError,RuntimeError):
                    time.sleep(0.1)
            else:
                raise RuntimeError("Go admin did not become ready\n"+
                                   read_text(go_log)+"\n"+read_text(go_err))

            diagnostics=[("probe stderr",probe_err),("Go log",go_log),
                         ("Go stderr",go_err)]
            with open(probe_out,"wb") as c_out,open(probe_err,"wb") as c_err:
                c_process=subprocess.Popen([probe,str(port),c_key,
                                            GROUP_PASSWORD,"--udp"],
                                           stdin=subprocess.PIPE,
                                           stdout=c_out,stderr=c_err)
                output=wait_for_marker(
                    probe_out,c_process,"SESSION_DATAPLANE_READY",
                    time.time()+35.0,diagnostics)
                required=("SESSION_READY","SESSION_PAYLOAD_BIDIRECTIONAL")
                if not all(marker in output for marker in required):
                    raise RuntimeError("NodeInfo/session precondition missing:\n"+output)
                ready_match=re.search(r"SESSION_DATAPLANE_READY bytes=(\d+)",output)
                if ready_match is None:
                    raise RuntimeError("probe did not report UDP frame length:\n"+output)
                packet_length=int(ready_match.group(1))

                # Let all preceding NodeInfo/session traffic drain, then take a
                # stable counter baseline for this specific packet.
                baseline=None
                last_value=None
                stable_samples=0
                peer_was_up=False
                deadline=time.time()+12.0
                while time.time()<deadline:
                    if c_process.poll() is not None:
                        raise RuntimeError("C probe exited before UDP send\n"+
                                           read_text(probe_out)+"\n"+
                                           read_text(probe_err))
                    try:
                        sessions=find_session(admin,c_public)
                        peer=next((item for item in query_peers(admin)
                                   if item.get("key","").lower()==c_public.lower()),None)
                        peer_was_up=bool(peer and peer.get("up"))
                        if sessions is not None and peer_was_up:
                            value=int(sessions.get("bytes_recvd",0))
                            if value==last_value:
                                stable_samples+=1
                            else:
                                last_value=value
                                stable_samples=0
                            if stable_samples>=6:
                                baseline=value
                                break
                    except (OSError,ValueError,RuntimeError,TypeError):
                        pass
                    time.sleep(0.1)
                if baseline is None:
                    raise RuntimeError("Go session receive counter did not stabilize\n"+
                                       read_text(probe_out)+"\n"+
                                       read_text(go_log))
                if c_process.stdin is None:
                    raise RuntimeError("C probe control pipe is unavailable")
                c_process.stdin.write(b"SEND_UDP\n")
                c_process.stdin.flush()

                output=wait_for_marker(
                    probe_out,c_process,"SESSION_DATAPLANE_UDP_SENT",
                    time.time()+5.0,diagnostics)
                sent_match=re.search(r"SESSION_DATAPLANE_UDP_SENT bytes=(\d+)",output)
                if sent_match is None or int(sent_match.group(1))!=packet_length:
                    raise RuntimeError("C probe sent an unexpected UDP frame length:\n"+
                                       output)
                target=baseline+packet_length
                observed=None
                deadline=time.time()+8.0
                while time.time()<deadline:
                    sessions=find_session(admin,c_public)
                    if sessions is not None:
                        value=int(sessions.get("bytes_recvd",0))
                        if value==target:
                            observed=value
                            break
                        if value>target:
                            raise RuntimeError(
                                "Go bytes_recvd advanced past the exact one-packet delta: "
                                "baseline=%d expected=%d observed=%d"%
                                (baseline,packet_length,value))
                    time.sleep(0.05)
                if observed is None:
                    raise RuntimeError(
                        "Go did not report the exact IPv6/UDP receive delta: "
                        "baseline=%d expected=%d last=%s\n%s\n%s"%
                        (baseline,packet_length,repr(sessions),
                         read_text(probe_out),read_text(go_log)))

                c_process.stdin.write(b"ACK\n")
                c_process.stdin.flush()
                c_process.stdin.close()
                c_process.wait(8)
                if c_process.returncode!=0:
                    raise RuntimeError("C probe failed after Go receive confirmation\n"+
                                       read_text(probe_out)+"\n"+
                                       read_text(probe_err))

        output=read_text(probe_out)
        if "SESSION_DATAPLANE_UDP_CONFIRMED" not in output:
            raise RuntimeError("probe did not record counter confirmation:\n"+output)
        print("PASS c-to-go-ipv6-udp: one valid %d-byte IPv6/UDP packet; Go "
              "bytes_recvd advanced by exactly %d bytes (session receive path only)"%
              (packet_length,packet_length))
    finally:
        if c_process is not None and c_process.stdin is not None:
            try:c_process.stdin.close()
            except OSError:pass
        stop(c_process)
        stop(go)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference",default=os.environ.get(
        "YGGDRASIL_REFERENCE",r"C:\Program Files\Yggdrasil\yggdrasil.exe"))
    parser.add_argument("--probe",default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "session_interop_probe.exe"))
    parser.add_argument("--keep",action="store_true",
                        help="keep generated configs and logs")
    args=parser.parse_args()
    if not os.path.isfile(args.reference):
        raise SystemExit("reference yggdrasil-go executable not found: "+args.reference)
    if not os.path.isfile(args.probe):
        raise SystemExit("session probe not found; build it with `mingw32-make session-interop-probe`")
    version=subprocess.check_output([args.reference,"-version"],
                                    universal_newlines=True,stderr=subprocess.STDOUT)
    if "0.5.15" not in version:
        raise SystemExit("reference binary must be yggdrasil-go 0.5.15; got: "+version)
    work=tempfile.mkdtemp(prefix="yggdrasil-c-session-udp-")
    try:
        run_case(args.reference,args.probe,work)
    except Exception:
        print("Artifacts kept at: "+work)
        raise
    else:
        if args.keep:
            print("Artifacts kept at: "+work)
        else:
            shutil.rmtree(work)


if __name__=="__main__":
    main()
