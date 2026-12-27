"""Continuous 12 Mbit/s model with two independent downstream outages.

Use only loopback or the isolated playback guest. Bytes are generated locally,
not fetched over the Internet. The model has no codec, rate estimator or CDN.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import statistics
import tempfile
import threading
import time
from types import SimpleNamespace

from playback import bridge, playback_network
from run import Echo, Lab, UdpPath, issue, require, receive


def run(exe, peer, seconds, delayed):
    arm, ended = threading.Event(), threading.Event()
    size, period, reserve = 375_000, .25, 3.
    total = seconds * 4
    cuts = (total // 3, total * 2 // 3)
    head = os.urandom(4_500_000)
    payload = os.urandom(size - 8)

    def block(i):
        return i.to_bytes(8, "big") + payload

    class Source(Echo):
        def reply(self, conn):
            with conn, contextlib.suppress(OSError):
                conn.settimeout(20)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if conn.recv(1) != b"v":
                    return
                conn.sendall(head)
                if not arm.wait(20):
                    return
                start = time.monotonic()
                for i in range(total):
                    time.sleep(max(0., start + i * period - time.monotonic()))
                    conn.sendall(block(i))
                conn.shutdown(socket.SHUT_WR)
                if conn.recv(1) == b"":
                    ended.set()

    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as ctx:
        root = Path(td)
        issue(root)
        net, idle = playback_network(ctx, delayed)
        lab = Lab(SimpleNamespace(bin=peer, client_bin=exe, target_factory=Source,
                                  profile="balanced"), root, net, ctx)
        addr, freeze, held = ctx.enter_context(bridge(lab.server))

        def forwarder():
            route = ctx.enter_context(contextlib.closing(UdpPath(addr, lab.server)))
            route.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 << 20)
            return route

        route = forwarder()
        with lab.connect("continuous", "auto", endpoint=addr) as app:
            app.sendall(b"v")
            receive(app, head)
            lab.check_path("quic")
            start = last = time.monotonic()
            arm.set()
            horizon = start + reserve
            waits, gaps, outages = [], [], []
            for i in range(total):
                if i == cuts[0]:
                    route.down.set()
                elif i == cuts[0] + 4:
                    require(route.dropped_down > 0, "QUIC gate not exercised")
                    lab.check_path("tcp")
                    # The original one-peer UDP forwarder is now retired. Only
                    # the new authenticated connection can use the next one.
                    route.close()
                    route = forwarder()
                elif i == cuts[1]:
                    freeze.set()
                receive(app, block(i))
                now = time.monotonic()
                late = max(0., now - horizon)
                if late:
                    waits.append(late)
                horizon = max(horizon, now) + period
                gaps.append(now - last)
                if i in cuts:
                    outages.append(round(1000 * gaps[-1], 1))
                last = now
                if i in cuts or (i + 1) % 120 == 0:
                    print("blocks", i+1, "elapsed_s", round(now-start,1),
                          "gap_ms", round(1000 * gaps[-1], 1), flush=True)
            require(held.is_set(), "TCP gate not exercised")
            require(app.recv(1) == b"", "missing FIN or additional payload")
            app.shutdown(socket.SHUT_WR)
            require(ended.wait(5), "source remained open")
            events = re.findall(r"connected path=(tcp|quic) epoch=(\d+)", lab.active.events())
            require(events == [("quic", "0"), ("tcp", "1"), ("quic", "2")], "unexpected sequence")
            require(lab.echo.connections == 1, "reopened target")
    return dict(target_seconds=seconds, elapsed_s=round(last-start, 2), guest_idle_ms=idle,
                verified_bytes=len(head)+size*total, blocks=total, backend_connections=1,
                transitions=len(events)-1, gap_at_quic_and_tcp_cut_ms=outages,
                max_gap_ms=round(1000 * max(gaps), 1),
                median_gap_ms=round(1000 * statistics.median(gaps), 1),
                modeled_stalls=len(waits), modeled_wait_ms=round(1000 * sum(waits), 1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--peer", type=Path)
    ap.add_argument("--seconds", type=int, default=180, help="from 60 through 900 seconds")
    ap.add_argument("--delayed", action="store_true")
    args = ap.parse_args()
    require(60 <= args.seconds <= 900, "invalid duration")
    if args.delayed:
        require(os.getenv("ONELINK_ISOLATED") == "1" and socket.gethostname() == "onelink-lab",
                "--delayed requires the isolated onelink-lab VM")
    print(json.dumps(run(args.bin.resolve(strict=True), (args.peer or args.bin).resolve(strict=True),
                         args.seconds, args.delayed)))
