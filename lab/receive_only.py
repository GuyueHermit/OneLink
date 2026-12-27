"""Download-only path loss after the last application request. Loopback only."""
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

import run
from run import require, LOCAL


def trial(exe, cut):
    head, tail = os.urandom(512 * 1024), os.urandom(1024 * 1024)
    ready = threading.Event()
    finished = threading.Event()

    class Producer(run.Echo):
        def reply(self, target):
            with target:
                target.settimeout(20)
                target.sendall(head)
                if not ready.wait(15):
                    return
                target.sendall(tail)
                target.shutdown(socket.SHUT_WR)
                if target.recv(1) == b"":
                    finished.set()

    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as ctx:
        root = Path(td)
        run.issue(root)
        net = run.Network(False)
        ctx.callback(net.close)
        settings = SimpleNamespace(bin=exe, target_factory=Producer, profile="balanced")
        lab = run.Lab(settings, root, net, ctx)
        addr = ctx.enter_context(run.tcp_only(lab.server))
        path = ctx.enter_context(contextlib.closing(run.UdpPath(addr, lab.server)))
        path.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024**2)
        with lab.connect("passive", "auto", endpoint=addr) as app:
            run.receive(app, head)
            lab.check_path("quic")
            # There are no request bytes and the reader has not sent FIN.
            start = run.clock()
            if cut:
                path.up.set()
                path.down.set()
            else:
                time.sleep(3.5)
            ready.set()
            run.receive(app, tail)
            elapsed = run.millis(start)
            require(app.recv(1) == b"", "missing final FIN")
            app.shutdown(socket.SHUT_WR)
            require(finished.wait(5), "unexpected upstream data or missing shutdown")
            events = lab.active.events()
            require(lab.echo.connections == 1, "target changed")
            require(events.count("connected path=") == 1 + int(cut), "unexpected path change")
            if cut:
                require("path=tcp epoch=1" in events and path.dropped_down, "missing TCP fallback")
        return dict(case="cut" if cut else "pause", verified_bytes=len(head)+len(tail),
                    target_connections=1, elapsed_ms=elapsed, ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    exe = args.bin.resolve(strict=True)
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.touch(exist_ok=False)
    result = dict(binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                  ok=False, network="loopback", rows=[])
    for cut in (False, True, True, True):
        try:
            row = trial(exe, cut)
        except Exception as exc:
            row = dict(ok=False, error=type(exc).__name__, case="cut" if cut else "pause")
        print(row, flush=True)
        result["rows"].append(row)
        args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    result["ok"] = all(r["ok"] for r in result["rows"])
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
