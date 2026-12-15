#!/usr/bin/env python3
"""Verify encrypted C/Go Ironwood session and NodeInfo payload interoperability.

Build the helper first with `mingw32-make session-interop-probe`, then run:
  python tests/interop_session_yggdrasil_go.py
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time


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


def render_config(private_key,listen,admin_port,group_password):
    return "\n".join([
        "{",
        "  PrivateKey: "+private_key,
        "  Peers: []",
        "  InterfacePeers: {}",
        "  Listen: "+json.dumps(listen),
        "  MulticastInterfaces: []",
        "  AllowedPublicKeys: []",
        "  GroupPassword: "+json.dumps(group_password),
        "  NodeInfo: "+json.dumps({"interop":"yggdrasil-c-session-probe"}),
        "  NodeInfoPrivacy: true",
        '  AdminListen: "tcp://127.0.0.1:%d"'%admin_port,
        "  IfName: none",
        "  IfMTU: 65535",
        "}",
        "",
    ])


def query_peers(admin_port):
    request={"request":"getPeers","arguments":{}}
    with socket.create_connection(("127.0.0.1",admin_port),timeout=2.0) as sock:
        sock.settimeout(2.0)
        sock.sendall(json.dumps(request).encode("utf-8")+b"\n")
        response=sock.makefile("rb").read()
    if not response:
        return []
    data=json.loads(response.decode("utf-8"))
    if data.get("status")!="success":
        raise RuntimeError("reference admin getPeers failed: "+repr(data))
    return data.get("response",{}).get("peers",[])


def run_case(reference,probe,work,label,go_password,c_password,expect_ready):
    port=free_port();admin=free_port()
    go_key=extract_private_key(reference)
    c_key=extract_private_key(reference)
    c_public=c_key[64:]
    uri="tcp://127.0.0.1:%d"%port
    conf=os.path.join(work,label+".hjson")
    log=os.path.join(work,label+".log")
    err=os.path.join(work,label+".err")
    with open(conf,"w") as stream:
        stream.write(render_config(go_key,[uri],admin,go_password))
    with open(log,"w") as out,open(err,"w") as error:
        go=subprocess.Popen([reference,"-useconffile",conf,
                             "-loglevel","debug","-logto","stdout"],
                            stdout=out,stderr=error)
        try:
            deadline=time.time()+10.0
            while time.time()<deadline:
                if go.poll() is not None:
                    raise RuntimeError("reference yggdrasil process exited early")
                try:
                    query_peers(admin)
                    break
                except (OSError,ValueError,RuntimeError):
                    time.sleep(0.1)
            probe_out=os.path.join(work,label+".probe.out")
            probe_err=os.path.join(work,label+".probe.err")
            peer_was_up=False
            with open(probe_out,"w") as out,open(probe_err,"w") as error:
                c_process=subprocess.Popen([probe,str(port),c_key,c_password],
                                           stdout=out,stderr=error)
                deadline=time.time()+40.0
                while c_process.poll() is None and time.time()<deadline:
                    try:
                        peers=query_peers(admin)
                        peer=next((item for item in peers
                                   if item.get("key","").lower()==c_public),None)
                        if peer is not None and peer.get("up"):
                            peer_was_up=True
                    except (OSError,ValueError,RuntimeError):
                        pass
                    time.sleep(0.1)
                if c_process.poll() is None:
                    c_process.terminate()
                    try:c_process.wait(3)
                    except subprocess.TimeoutExpired:c_process.kill();c_process.wait()
                result_code=c_process.returncode
            with open(probe_out,"r") as stream:probe_stdout=stream.read()
            with open(probe_err,"r") as stream:probe_stderr=stream.read()
            expected_code=0 if expect_ready else 3
            markers=("SESSION_READY", "SESSION_PAYLOAD_C_TO_GO",
                     "SESSION_PAYLOAD_GO_TO_C", "SESSION_PAYLOAD_BIDIRECTIONAL")
            if expect_ready:
                marker_ok=all(marker in probe_stdout for marker in markers)
            else:
                marker_ok=("SESSION_NOT_READY" in probe_stdout and
                           "SESSION_PAYLOAD_BIDIRECTIONAL" not in probe_stdout)
            if result_code!=expected_code or not marker_ok:
                raise RuntimeError("%s failed: rc=%d\nstdout:\n%s\nstderr:\n%s\nGo log:\n%s\nGo stderr:\n%s"%
                    (label,result_code,probe_stdout,probe_stderr,
                     open(log,"r").read(),open(err,"r").read()))
            if expect_ready:
                if not peer_was_up:
                    raise RuntimeError("encrypted session was ready but Go admin never reported the C peer up")
                print("PASS %s: signed session established; Go handled C's encrypted NodeInfo request, C decrypted Go's exact response, and peer was up"%label)
            else:
                print("PASS %s: differing GroupPassword prevented encrypted session establishment"%label)
        finally:
            if go.poll() is None:
                go.terminate()
            try:
                go.wait(5)
            except subprocess.TimeoutExpired:
                go.kill();go.wait()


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
        raise SystemExit("session probe not found; run `mingw32-make session-interop-probe`")
    version=subprocess.check_output([args.reference,"-version"],
                                    universal_newlines=True,stderr=subprocess.STDOUT)
    if "0.5.15" not in version:
        raise SystemExit("reference binary must be yggdrasil-go 0.5.15; got: "+version)
    work=tempfile.mkdtemp(prefix="yggdrasil-c-session-interop-")
    try:
        shared="ironwood-session-interoperability"
        run_case(args.reference,args.probe,work,"empty-group", "", "-",True)
        run_case(args.reference,args.probe,work,"shared-password",shared,shared,True)
        run_case(args.reference,args.probe,work,"wrong-password",shared,"incorrect-group",False)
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
