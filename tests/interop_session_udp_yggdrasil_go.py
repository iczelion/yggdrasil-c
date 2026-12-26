#!/usr/bin/env python3
"""Check a one-hop IPv6/UDP round-trip through Go 0.5.16 Core.ReadFrom/WriteTo.

A test-only Go Core responder (pinned in tests/session_udp_go/go.mod) reads and
validates one C-generated IPv6/UDP packet, then returns a checksummed UDP reply.
The Go node has no TUN or host UDP socket; this does not test SOCKS5, multihop,
or general data-plane compatibility.

The test builds the Go helper with the go-win7 SDK before running it:
  python tests/interop_session_udp_yggdrasil_go.py
"""
import argparse
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time

GROUP_PASSWORD = "ironwood-session-interoperability"
GO_WIN7_DEFAULT = r"C:\Users\Admin\tools\go-win7-1.27.5\bin\go.exe"
EXPECTED_REQUEST_BYTES = 74
EXPECTED_REPLY = b"go-core-udp-echo:yggdrasil-c-ipv6-udp-probe"
EXPECTED_REPLY_BYTES = 40 + 8 + len(EXPECTED_REPLY)


def free_port():
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def read_text(path):
    try:
        with open(path,"r",encoding="utf-8",errors="replace") as stream:
            return stream.read()
    except OSError:
        return ""


def stop(process):
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def diagnostics(paths):
    return "\n".join("--- %s ---\n%s"%(label,read_text(path))
                       for label,path in paths)


def wait_for_marker(path,process,marker,deadline,diag_paths):
    while time.time()<deadline:
        text=read_text(path)
        if marker in text:
            return text
        if process.poll() is not None:
            raise RuntimeError("process exited before marker %s (rc=%d)\n%s"%
                               (marker,process.returncode,diagnostics(diag_paths)))
        time.sleep(0.05)
    raise RuntimeError("timed out waiting for marker %s\n%s"%
                       (marker,diagnostics(diag_paths)))


def go_environment(go_exe):
    env=os.environ.copy()
    goroot=os.path.dirname(os.path.dirname(os.path.abspath(go_exe)))
    env["GOROOT"]=goroot
    env["GOTOOLCHAIN"]="local"
    env["PATH"]=os.path.dirname(os.path.abspath(go_exe))+";"+env.get("PATH","")
    return env


def build_go_helper(go_exe,module_dir,output_path):
    if not os.path.isfile(go_exe):
        raise RuntimeError("go-win7 SDK not found: "+go_exe)
    env=go_environment(go_exe)
    version=subprocess.check_output([go_exe,"version"],env=env,
                                    universal_newlines=True,
                                    stderr=subprocess.STDOUT).strip()
    if "go1.27.5" not in version or "windows/amd64" not in version:
        raise RuntimeError("expected go-win7 go1.27.5 windows/amd64; got: "+version)
    command=[go_exe,"build","-mod=readonly","-trimpath","-buildvcs=false",
             "-o",output_path,"."]
    result=subprocess.run(command,cwd=module_dir,env=env,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                          universal_newlines=True,timeout=480)
    if result.returncode:
        raise RuntimeError("Go Core helper build failed (using %s):\n%s"%
                           (version,result.stdout))
    return version


def run_case(go_exe,probe,work):
    port=free_port()
    root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    module_dir=os.path.join(root,"tests","session_udp_go")
    helper=os.path.join(work,"go-core-udp.exe")
    version=build_go_helper(go_exe,module_dir,helper)
    print("GO_TOOLCHAIN",version)

    go_out_path=os.path.join(work,"go-core.out")
    go_err_path=os.path.join(work,"go-core.err")
    c_out_path=os.path.join(work,"probe.out")
    c_err_path=os.path.join(work,"probe.err")
    go=None
    c_process=None
    go_out=open(go_out_path,"wb")
    go_err=open(go_err_path,"wb")
    try:
        go=subprocess.Popen([helper,"--listen","127.0.0.1:%d"%port,
                             "--password",GROUP_PASSWORD],
                            stdin=subprocess.PIPE,stdout=go_out,stderr=go_err)
        go_diags=[("Go stdout",go_out_path),("Go stderr",go_err_path)]
        go_text=wait_for_marker(go_out_path,go,"GO_CORE_READY",
                                time.time()+20.0,go_diags)
        ready_match=re.search(r"GO_CORE_READY key=([0-9a-f]{64}) address=([^ ]+) listen=([^\r\n]+)",go_text)
        if ready_match is None:
            raise RuntimeError("Go Core did not report its identity/listener:\n"+go_text)

        c_diags=[("C stdout",c_out_path),("C stderr",c_err_path),
                 ("Go stdout",go_out_path),("Go stderr",go_err_path)]
        with open(c_out_path,"wb") as c_out,open(c_err_path,"wb") as c_err:
            c_process=subprocess.Popen([probe,str(port),"--random",
                                        GROUP_PASSWORD,"--udp"],
                                       stdin=subprocess.DEVNULL,
                                       stdout=c_out,stderr=c_err)
            deadline=time.time()+45.0
            while c_process.poll() is None and time.time()<deadline:
                time.sleep(0.05)
            if c_process.poll() is None:
                stop(c_process)
                raise RuntimeError("C probe timed out\n"+diagnostics(c_diags))
            if c_process.returncode!=0:
                raise RuntimeError("C probe failed (rc=%d)\n%s"%
                                   (c_process.returncode,diagnostics(c_diags)))

        c_text=read_text(c_out_path)
        required=("SESSION_READY","SESSION_PAYLOAD_C_TO_GO",
                  "SESSION_PAYLOAD_GO_TO_C","SESSION_PAYLOAD_BIDIRECTIONAL",
                  "SESSION_DATAPLANE_UDP_REPLY_VERIFIED")
        if not all(marker in c_text for marker in required):
            raise RuntimeError("C probe markers missing\n"+diagnostics(c_diags))
        sent=re.search(r"SESSION_DATAPLANE_UDP_SENT bytes=(\d+)",c_text)
        reply=re.search(r"SESSION_DATAPLANE_UDP_REPLY_VERIFIED bytes=(\d+)",c_text)
        if sent is None or int(sent.group(1))!=EXPECTED_REQUEST_BYTES:
            raise RuntimeError("C sent an unexpected IPv6/UDP request length\n"+c_text)
        if reply is None or int(reply.group(1))!=EXPECTED_REPLY_BYTES:
            raise RuntimeError("C received an unexpected IPv6/UDP reply length\n"+c_text)

        go_text=wait_for_marker(go_out_path,go,"GO_CORE_UDP_REPLY_SENT",
                                time.time()+5.0,go_diags)
        if "GO_CORE_UDP_REQUEST_VERIFIED bytes=%d"%EXPECTED_REQUEST_BYTES not in go_text:
            raise RuntimeError("Go Core did not validate the request\n"+diagnostics(c_diags))
        if go.poll() is not None or go.stdin is None:
            raise RuntimeError("Go Core exited before harness ACK\n"+diagnostics(c_diags))
        go.stdin.write(b"ACK\n")
        go.stdin.flush()
        go.stdin.close()
        try:
            go.wait(15)
        except subprocess.TimeoutExpired:
            stop(go)
            raise RuntimeError("Go Core did not exit after ACK\n"+diagnostics(c_diags))
        if go.returncode!=0 or "GO_CORE_UDP_ROUNDTRIP_CONFIRMED" not in read_text(go_out_path):
            raise RuntimeError("Go Core failed to confirm UDP round-trip (rc=%s)\n%s"%
                               (repr(go.returncode),diagnostics(c_diags)))
        print("PASS ipv6-udp-core-roundtrip: Go Core.ReadFrom validated the %d-byte C packet; "
              "Core.WriteTo returned a %d-byte reply which C verified"%
              (EXPECTED_REQUEST_BYTES,EXPECTED_REPLY_BYTES))
    finally:
        if c_process is not None:
            stop(c_process)
        if go is not None and go.stdin is not None and not go.stdin.closed:
            try:go.stdin.close()
            except OSError:pass
        stop(go)
        go_out.close()
        go_err.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go",default=os.environ.get("GO_WIN7",GO_WIN7_DEFAULT),
                        help="path to go-win7 go.exe (default: installed 1.27.5 SDK)")
    parser.add_argument("--probe",default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "session_interop_probe.exe"))
    parser.add_argument("--keep",action="store_true",
                        help="keep the temporary helper binary and logs")
    args=parser.parse_args()
    if not os.path.isfile(args.probe):
        raise SystemExit("session probe not found; build it with `mingw32-make session-interop-probe`")
    work=tempfile.mkdtemp(prefix="yggdrasil-c-session-udp-core-")
    try:
        run_case(args.go,args.probe,work)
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
