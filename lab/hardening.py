"""Local 0.5.2 checks. Disposable identities. Only child processes pause."""
import argparse, contextlib, hashlib, json, os, signal, socket, subprocess, tempfile, time
from pathlib import Path
from types import SimpleNamespace
from run import Lab, Network, LOCAL, Process, wait, require, port_at, exchange, finish
from pki import issue

def suspend(child):
    if os.name=="nt":
        import psutil
        p=psutil.Process(child.pid)
        p.suspend()
        return p.resume
    os.kill(child.pid,signal.SIGSTOP)
    return lambda:os.kill(child.pid,signal.SIGCONT)

def local(args,root,cleanup,out):
    net=Network(False)
    cleanup.callback(net.close)
    cfg=SimpleNamespace(bin=args.bin,profile="balanced")
    lab=Lab(cfg,root,net,cleanup)
    with lab.connect("capacity","tcp") as f:
        addr=f.getpeername()
        with contextlib.ExitStack() as stack:
            exchange(f,b"a")
            for _ in range(23):
                a=stack.enter_context(socket.create_connection(addr,timeout=4))
                exchange(a,b"ok")
            count=lab.echo.connections
            with socket.create_connection(addr,timeout=3) as excess:
                try:
                    excess.sendall(b"no")
                    require(not excess.recv(8),"limit ignored")
                except ConnectionError:
                    pass
            require(lab.echo.connections==count==24,"unexpected backend count")
            with lab.connect("still-allowed","tcp","backup") as other:
                exchange(other,b"separate grant")
                finish(other)
            require("code=capacity" in lab.service.events(),"capacity diagnostic missing")
            out["fairness"]=True
            exchange(f,b"still here")
            finish(f)
    for mode in ["tcp","quic","h2"]:
        if mode=="h2":
            lab=Lab(cfg,root,net,cleanup,https=True)
        with lab.connect("pause-"+mode,mode) as s:
            exchange(s,b"before")
            n=lab.echo.connections
            resume=suspend(lab.active.child)
            try:
                time.sleep(2.2)
            finally:
                resume()
            exchange(s,b"after")
            finish(s)
            require(lab.echo.connections==n,"target changed after pause")
            out["pause_"+mode]=True
    for name in ["ca.pem","cert.pem","key.pem"]:
        path=root/"client"/name
        saved=path.read_bytes()
        try:
            with lab.connect("rotate-"+name,"h2") as s:
                exchange(s,b"before")
                a=lab.active
                if name=="ca.pem":
                    path.unlink()
                else:
                    path.write_bytes((root/"backup"/name).read_bytes())
                start=time.monotonic()
                code=a.child.wait(timeout=6)
                msg=a.log.read_text()
                require(code!=0 and "identity_changed_restart_required" in msg,"not closed")
                require(str(root) not in msg and "BEGIN " not in msg and "PRIVATE" not in msg,"sensitive data logged")
                out["identity_"+name]=round(time.monotonic()-start,3)
        finally:
            path.write_bytes(saved)
            path.chmod(0o600)
        with lab.connect("fresh-"+name,"h2") as s:
            exchange(s,b"after")
            finish(s)
    missing=root/"private-username-cannot-appear-in-log"
    fail=subprocess.run([args.bin,"client","--listen","127.0.0.1:1223","--server","127.0.0.1:1224",
            "--identity",missing],capture_output=True,timeout=5)
    require(fail.returncode and b"file_missing" in fail.stderr and b"private-username" not in fail.stderr,"raw error")
    out["redaction"]=True

def bench(exe,root,cleanup,out):
    for tls in [False,True]:
        endpoint=f"127.0.0.1:{port_at(LOCAL)}"
        cmd=[exe,"bench-server","--listen",endpoint,"--only-peer",LOCAL,"--identity",root/"server","--allow",root/"allow","--seconds","90"]
        if tls:cmd+=["--h2"]
        server=Process("probe"+str(tls),cmd,root)
        cleanup.callback(server.close)
        wait(lambda:"server ready" in server.events(),"listener")
        def trial(mode,task,who="client"):
            cmd=[exe,"bench-client","--server",endpoint,"--identity",root/who,"--source",LOCAL,"--transport",mode,
                 "--exercise",task,"--mib","2","--seconds","10"]
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=23)
            if who!="client":
                require(p.returncode!=0 and not p.stdout.strip(),"unauthorized success")
            else:
                require(p.returncode==0 and "verified_ok" in p.stdout, f"measurement {mode} {task} {p.stderr[-280:]}")
                if task=="switch":
                    require("path=tcp epoch=1" in p.stderr and "path=quic epoch=2" in p.stderr,"no handover")
            out[f"bench_{mode}_{task}_{who}"]=True
        for mode in (['h2'] if tls else ['tcp','quic']):
            for task in ['download','upload']:
                trial(mode,task)
            for bad in ['denied','untrusted']:
                trial(mode,"download",bad)
        if not tls:
            trial("auto","switch")
        server.alive()
    # Wrong source must never enter TLS.
    port=port_at(LOCAL)
    endpoint=f"{LOCAL}:{port}"
    deny=Process("only-peer",[exe,"bench-server","--listen",endpoint,"--only-peer","127.0.0.2",
        "--identity",root/"server","--allow",root/"allow","--seconds","6"],root)
    cleanup.callback(deny.close)
    wait(lambda:"server ready" in deny.events(),"peer guard")
    trial("tcp","download","backup")
    require(deny.child.wait(timeout=9)==0 and "test_deadline" in deny.log.read_text(),"no deadline")
    out["source_and_deadline"]=True

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bin",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True)
    args=ap.parse_args()
    args.bin=args.bin.resolve(strict=True)
    report={"binary_sha256":hashlib.sha256(args.bin.read_bytes()).hexdigest()}
    for task in (bench,local):
        with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as cleanup:
            root=Path(td)
            issue(root)
            task(args,root,cleanup,report) if task is local else task(args.bin,root,cleanup,report)
        print("PASS", task.__name__, flush=True)
    report["ok"]=True
    print(report)
    args.out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
if __name__=="__main__":
    main()
