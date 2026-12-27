"""Controlled TCP response stalls. Only the first loopback connection stalls."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
from run import Lab, Network, dual_port_socket, exchange, finish, issue, require, LOCAL

@contextlib.contextmanager
def paused_return(server, hold):
    host, port=server.rsplit(":",1)
    require(host==LOCAL, "loopback path required")
    arm=threading.Event()
    held=threading.Event()
    stop=threading.Event()
    def pump(a,b,first):
        with contextlib.suppress(OSError):
            while block:=a.recv(65536):
                if first and arm.is_set() and not held.is_set():
                    held.set()
                    stop.wait(hold)
                b.sendall(block)
            b.shutdown(socket.SHUT_WR)
    def bridge(c,first):
        with c,contextlib.suppress(OSError),socket.create_connection((LOCAL,int(port)),timeout=5) as d:
            c.settimeout(5)
            for s in (c,d):
                s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            threading.Thread(target=pump,args=(c,d,False),daemon=True).start()
            pump(d,c,first)
    with dual_port_socket(LOCAL) as listener:
        listener.listen()
        listener.settimeout(.25)
        def accept():
            first=True
            while not stop.is_set():
                try:
                    c,_=listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                threading.Thread(target=bridge,args=(c,first),daemon=True).start()
                first=False
        threading.Thread(target=accept,daemon=True).start()
        try:
            yield f"{LOCAL}:{listener.getsockname()[1]}",arm,held
        finally:
            stop.set()

def trial(lab,ms,index):
    n,total=lab.echo.connections,lab.echo.total
    with paused_return(lab.server,ms/1000) as (endpoint,arm,held):
        with lab.connect("jitter-"+str(index),"tcp",endpoint=endpoint) as s:
            exchange(s,b"ready")
            time.sleep(.055)
            arm.set()
            start=time.monotonic()
            exchange(s,os.urandom(4096))
            duration=round((time.monotonic()-start)*1000,1)
            require(held.is_set(),"pause not applied")
            exchange(s,b"done")
            finish(s)
            epochs=lab.active.events().count("connected path=tcp")
    require(lab.echo.connections==n+1 and lab.echo.total-total==4105,"duplicate delivery")
    require(epochs in (1,2),"unexpected reconnect loop")
    return dict(pause_ms=ms,reconnects=epochs-1,echo_ms=duration,backend_connections=1,verified_bytes=4105)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bin",required=True,type=Path)
    ap.add_argument("--out",required=True,type=Path)
    ap.add_argument("--baseline",action="store_true")
    args=ap.parse_args()
    exe=args.bin.resolve(strict=True)
    with tempfile.TemporaryDirectory() as td,contextlib.ExitStack() as cleanup:
        root=Path(td)
        issue(root)
        net=Network(False)
        cleanup.callback(net.close)
        lab=Lab(SimpleNamespace(bin=exe),root,net,cleanup)
        rows=[trial(lab,ms,i) for i,ms in enumerate([420,420,420,1800,1800,1800])]
        result=dict(sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),trials=rows)
        args.out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
        print([(r["pause_ms"],r["reconnects"],r["echo_ms"]) for r in rows])
        if not args.baseline:
            require([r["reconnects"] for r in rows]==[0,0,0,1,1,1],"wrong stall behavior")
if __name__=="__main__":
    main()
