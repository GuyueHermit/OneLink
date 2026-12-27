"""Verify receive-only recovery during segmented playback.

The receiver consumes full blocks in order. The reported player is a model with a
fixed initial reserve, not a browser, a decoder or a public bandwidth measurement.
Default is loopback only. The optional delayed case needs a disposable Linux VM.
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

from run import (Lab, Network, Echo, UdpPath, LOCAL, dual_port_socket, issue,
                 require, receive, shell, wait)


def verify_feedback(client, cut, fast):
    # Process.events returns lowercase text. No endpoint or peer values may be
    # mixed into the fixed numeric message consumed by the desktop application.
    row = re.compile(r"event=link_stats quic=(\d+) tcp=(\d+) h2=0 recovering=(\d+) recovered=(\d+) "
                     r"failed=0 q_bps=(\d+) t_bps=(\d+) h_bps=0 resume_ms=(\d+)")
    def check():
        lines = [s for s in client.events().splitlines() if s.startswith("event=link_stats ")]
        if not lines or not row.fullmatch(lines[-1]):
            return False
        require(all(row.fullmatch(s) for s in lines), "invalid or unexpected activity message")
        samples = [tuple(map(int, row.fullmatch(s).groups())) for s in lines]
        require(all(q+t+pending <= 1 for q,t,pending,*_ in samples), "double-counted stream")
        q,t,pending,ok,_,_,elapsed = samples[-1]
        if q+t+pending or ok != int(cut):
            return False
        seen = {i for i in (4, 5) if any(r[i] for r in samples)}
        require(seen == ({4,5} if cut else {4 if fast else 5}), "incorrect carrier accounting")
        require(not elapsed or cut, "spurious recovery duration")
        return True
    wait(check, "incomplete activity report", 3)


@contextlib.contextmanager
def bridge(server):
    """Only the first TCP downstream may stop. Never inspect the TLS stream."""
    host, port = server.rsplit(":", 1)
    require(host in (LOCAL, "10.203.0.1"), "lab network required")
    stop = threading.Event()
    freeze = threading.Event()
    held = threading.Event()

    def pump(a, b, first):
        with contextlib.suppress(OSError):
            while block := a.recv(65536):
                if first and freeze.is_set():
                    held.set()
                    if stop.wait(20):
                        return
                b.sendall(block)
            b.shutdown(socket.SHUT_WR)

    def serve(c, first):
        with c, contextlib.suppress(OSError), socket.create_connection((host, int(port)), timeout=20) as d:
            c.settimeout(20)
            for s in (c, d):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=pump, args=(c, d, False), daemon=True).start()
            pump(d, c, first)

    with dual_port_socket(host) as listener:
        listener.listen()
        listener.settimeout(.2)

        def accept():
            first = True
            while not stop.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    return
                threading.Thread(target=serve, args=(client, first), daemon=True).start()
                first = False
        worker = threading.Thread(target=accept, daemon=True)
        worker.start()
        try:
            yield f"{host}:{listener.getsockname()[1]}", freeze, held
        finally:
            stop.set()
            worker.join(1)


def playback_network(ctx, delayed):
    net = Network(delayed, rtt_ms=160 if delayed else 0)
    ctx.callback(net.close)
    if delayed:
        require(net.ns and net.details.get("added_rtt_ms") == 160 and
                "unavailable" not in net.details["netem"], "guest netem unavailable")
        for prefix, dev in [([], "olv0"), (net.child, "olv1")]:
            shell(*prefix, "ethtool", "-K", dev, "tso", "off", "gso", "off", "gro", "off")
            shell(*prefix, "tc", "qdisc", "replace", "dev", dev, "root",
                  "netem", "limit", "900", "delay", "80ms", "rate", "50mbit")
        # Populate the new namespace's ARP entry first. Its exchange also
        # goes through both delayed qdiscs, adding a whole RTT to ping #1.
        shell(*net.child, "ping", "-n", "-c", "1", "-W", "2", net.server)
        ping = shell(*net.child, "ping", "-n", "-q", "-c", "3", "-i", "0.2", net.server)
        idle_ms = float(ping.split(" = ")[-1].split("/")[1])
        require(155 <= idle_ms <= 185, "unexpected guest RTT")
    else:
        idle_ms = None
    return net, idle_ms


def play(exe, peer, case, number, delayed, stats=False):
    # 12 Mbit/s model. Each 375,000-byte block represents 250 ms of playback.
    # A single request gives the server a bounded stream. No client payload
    # follows the prebuffer, so only the receive-side watchdog can detect loss.
    reserve = 3.0
    period = .25
    head = os.urandom(4_500_000)
    tail = [os.urandom(375_000) for _ in range(16)]
    arm = threading.Event()
    ended = threading.Event()
    first_tcp = not case.startswith("quic-")
    cut = case.endswith("-cut")

    class Producer(Echo):
        def reply(self, conn):
            with conn, contextlib.suppress(OSError):
                conn.settimeout(18)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if conn.recv(1) != b"v":
                    return
                conn.sendall(head)
                if not arm.wait(15):
                    return
                for block in tail:
                    conn.sendall(block)
                    time.sleep(.08)
                conn.shutdown(socket.SHUT_WR)
                if conn.recv(1) == b"":
                    ended.set()

    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as ctx:
        root = Path(td)
        issue(root)
        net, idle_ms = playback_network(ctx, delayed)
        options = SimpleNamespace(bin=peer, client_bin=exe, target_factory=Producer, profile="balanced")
        lab = Lab(options, root, net, ctx)
        addr, freeze, held = ctx.enter_context(bridge(lab.server))
        # Start without a QUIC forwarder to exercise the auto TCP path.
        # Its later creation does not disturb the first authenticated session.
        def udp():
            route = ctx.enter_context(contextlib.closing(UdpPath(addr, lab.server)))
            route.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 << 20)
            return route
        route = None if first_tcp else udp()
        with lab.connect(f"play-{case}-{number}", "auto", endpoint=addr) as app:
            app.sendall(b"v")
            receive(app, head)
            lab.check_path("tcp" if first_tcp else "quic")
            if first_tcp:
                route = udp()
                if cut:
                    freeze.set()
            elif cut:
                route.down.set()
            if case.endswith("pause"):
                # An idle but reachable sender still sends its regular heartbeat.
                time.sleep(4.6)
            elif case == "quic-gap":
                # Lose the first response during a brief outage, then resume
                # normally. Do not force a switch just for a lost packet.
                route.down.set()
                time.sleep(.82)
                route.down.clear()
            start = time.monotonic()
            arm.set()
            arrivals = []
            for chunk in tail:
                receive(app, chunk)
                arrivals.append(time.monotonic() - start)
            require(app.recv(1) == b"", "missing FIN or extra bytes")
            app.shutdown(socket.SHUT_WR)
            require(ended.wait(5), "backend did not see final FIN")
            require(lab.echo.connections == 1, "unexpected second backend connection")
            if cut:
                require(held.is_set() if first_tcp else route.dropped_down > 0, "cut not exercised")
            elif case == "quic-gap":
                require(route.dropped_down > 0, "short outage was not exercised")
            events = lab.active.events()
            epochs = re.findall(r"connected path=(tcp|quic) epoch=(\d+)", events)
            first = "tcp" if first_tcp else "quic"
            second = "quic" if first_tcp else "tcp"
            expected = [(first, "0")] + ([(second, "1")] if cut else [])
            require(epochs == expected, "unexpected carrier change")
            if stats:
                verify_feedback(lab.active, cut, not first_tcp)
    # Playback can resume as soon as the next block is complete.
    horizon, stalls, waiting = reserve, 0, 0.
    for arrival in arrivals:
        if arrival > horizon:
            waiting += arrival - horizon
            stalls += 1
            horizon = arrival
        horizon += period
    return dict(case=case, trial=number, guest_idle_ms=idle_ms, checked_bytes=len(head) + sum(map(len, tail)),
                backend_connections=1, transitions=len(epochs)-1, modeled_stalls=stalls,
                first_block_ms=round(1000 * arrivals[0], 2), modeled_wait_ms=round(1000 * waiting, 2))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--peer", type=Path)
    ap.add_argument("--delayed", action="store_true", help="disposable VM only: 50 Mbit/s, 160 ms RTT")
    ap.add_argument("--stats", action="store_true", help="also verify the opt-in desktop counters")
    ap.add_argument("--repeat", type=int, default=3, choices=range(1, 11))
    cases = ("tcp-cut", "quic-cut", "pause", "quic-pause", "quic-gap")
    ap.add_argument("--case", choices=cases, action="append")
    ap.add_argument("--check", action="store_true", help="require next block before 4 s")
    args = ap.parse_args()
    if args.stats:
        os.environ["ONELINK_SESSION_STATS"] = "1"
    if args.delayed:
        require(os.getenv("ONELINK_ISOLATED") == "1" and socket.gethostname() == "onelink-lab",
                "--delayed requires the isolated onelink-lab VM")
    rows = []
    for n in range(1, args.repeat + 1):
        for case in args.case or cases:
            result = play(args.bin.resolve(strict=True), (args.peer or args.bin).resolve(strict=True),
                          case, n, args.delayed, args.stats)
            print(json.dumps(result), flush=True)
            rows.append(result)
    for name in sorted(set(r['case'] for r in rows)):
        group = [r for r in rows if r['case'] == name]
        first = statistics.median(r['first_block_ms'] for r in group)
        print(name, "n", len(group), "median first block ms", first, "modeled rebuffer events",
              sum(r['modeled_stalls'] for r in group), flush=True)
    if args.check:
        require(all(r["first_block_ms"] < 4000 for r in rows), "recovery exceeded 4 s")


if __name__ == "__main__":
    main()
