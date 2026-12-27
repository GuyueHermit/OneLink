"""Check public TLS metadata and idle byte counts on disposable loopback sessions.

Requires Python's standard library, OpenSSL 3 and a local OneLink binary.
The relay only counts the TCP payload in each direction. Reported rates
include the Python relay and local echo service on this host.
No traffic, test identities, session logs or socket addresses are exported.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import socket
import tempfile
import time

from pki import issue
from run import (LOCAL, Lab, Network, Process, clock, dual_port_socket, exchange,
                 finish, millis, port_at, require, wait)
from webcheck import Meter, NAME

STREAMS = 3
PAYLOAD_BYTES = 128 * 1024


class Observer:
    """Accept exactly the expected TCP carriers. Any extra TCP or UDP is an error."""
    def __init__(self, stack, lab):
        self.stack = stack
        self.server_port = int(lab.server.rsplit(":", 1)[1])
        self.listener = stack.enter_context(dual_port_socket(LOCAL))
        self.listener.listen(STREAMS)
        self.listener.settimeout(6)
        self.udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.udp.bind(self.listener.getsockname())
        self.endpoint = f"{LOCAL}:{self.listener.getsockname()[1]}"
        self.flows = []

    def expect_one(self):
        meter = Meter(self.server_port, self.listener)
        self.stack.callback(meter.close)
        self.flows.append(meter)

    def totals(self):
        return sum(len(m.up) for m in self.flows), sum(len(m.down) for m in self.flows)

    def verify(self, mode, marker):
        for m in self.flows:
            m.close()
        pending = select.select([self.listener, self.udp], [], [], .1)[0]
        require(not pending, "unexpected extra TCP or UDP attempt")
        name, alpn = (NAME, ["h2"]) if mode == "h2" else ("onelink.test", ["onelink/1"])
        return [dict(m.check(name, alpn, marker), duration_ms=m.duration_ms,
                     tls_up_bytes=len(m.up), tls_down_bytes=len(m.down)) for m in self.flows]


def reject_downgrade(lab):
    """An H2 client with a trusted server offering only native TLS must refuse it."""
    marker = os.urandom(64)
    before = lab.echo.connections, lab.echo.total
    with contextlib.ExitStack() as stack:
        observer = Observer(stack, lab)
        observer.expect_one()
        with lab.connect("h2_mismatch", "h2", endpoint=observer.endpoint) as app:
            app.settimeout(10)
            try:
                app.sendall(marker)
                app.recv(1)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
            else:
                raise AssertionError("ALPN mismatch was not reported as a reset")
            events = lab.active.events()
            require("connected path=" not in events and "retrying authenticated alternative" not in events,
                    "unexpected fallback on ALPN mismatch")
            hello = observer.verify("h2", marker)
        lab.service.alive()
        require((lab.echo.connections, lab.echo.total) == before, "ALPN mismatch reached target")
        return dict(reset=True, target_connections=0, extra_attempts=0, attempts=hello)


def exercise(mode, lab):
    marker = os.urandom(64)
    with contextlib.ExitStack() as stack:
        observer = Observer(stack, lab)
        address = LOCAL, port_at(LOCAL)
        flags = ["--https-name", NAME] if mode == "h2" else []
        client = Process(mode+"_client", [lab.args.bin, "client", "--listen", f"{LOCAL}:{address[1]}",
                         "--server", observer.endpoint, "--identity", lab.root/"client",
                         "--transport", mode, *flags], lab.root)
        stack.callback(client.close)
        wait(lambda: "client ready" in client.events(), "missing client")
        apps, setup = [], []
        # Open in order and hold all streams concurrently. HTTP/2 must
        # complete them through the first TLS socket alone.
        for i in range(STREAMS):
            if i == 0 or mode == "tcp":
                observer.expect_one()
            start = clock()
            app = stack.enter_context(socket.create_connection(address, timeout=10))
            app.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            apps.append(app)
            exchange(app, marker)
            setup.append(millis(start))
        time.sleep(.5)  # allow post-echo acknowledgements to drain
        up0, down0 = observer.totals()
        start = clock()
        time.sleep(6.2)
        elapsed = millis(start)
        up1, down1 = observer.totals()
        if mode == "h2":
            require((up1, down1) == (up0, down0), "HTTP/2 emitted idle TLS data")

        # Verify every original stream still works after quiescence, then
        # measure sequential, bounded echoes across the three open streams.
        start = clock()
        for app in apps:
            exchange(app, marker)
        resumed = millis(start)
        payloads = [os.urandom(PAYLOAD_BYTES) for _ in apps]
        start = clock()
        for app, data in zip(apps, payloads):
            exchange(app, data)
        seconds = clock() - start
        for app in apps:
            finish(app)
        events = client.events()
        require(events.count("connected path=") == events.count(f"connected path={mode} epoch=0 ")
                == STREAMS and "retrying authenticated alternative" not in events,
                "unexpected carrier path or recovery")
        flows = observer.verify(mode, marker)
        require(all(m["duration_ms"] is not None and m["duration_ms"] >= elapsed for m in flows),
                "TLS socket did not span the idle interval")
        lab.service.alive()
        total = STREAMS * PAYLOAD_BYTES
        require(lab.echo.connections == STREAMS and lab.echo.total == total + 2*STREAMS*len(marker),
                "target count mismatch")
        return dict(streams=STREAMS, tls_connections=len(flows), carriers=flows,
                    first_echo_ms=setup, idle_ms=elapsed, idle_tls_up_bytes=up1-up0,
                    idle_tls_down_bytes=down1-down0, post_idle_echo_all_ms=resumed,
                    payload_bytes_each_direction=total, echo_mbps=round(total*8/seconds/1e6, 3),
                    target_connections=lab.echo.connections, verified_fin=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.out.exists():
        parser.error("output already exists")
    report = dict(network="IPv4 loopback", platform=platform.system(),
                  binary_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        issue(root)
        for mode in ("tcp", "h2"):
            with contextlib.ExitStack() as stack:
                net = Network(False)
                stack.callback(net.close)
                lab = Lab(args, root, net, stack, https=mode == "h2")
                report[mode] = exercise(mode, lab)
                if mode == "tcp":
                    report["h2_no_downgrade"] = reject_downgrade(lab)
    report["ok"] = True
    text = json.dumps(report, indent=2)
    with args.out.open("x", encoding="utf-8") as output:
        output.write(text+"\n")
    print(text)


if __name__ == "__main__":
    main()
