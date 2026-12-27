"""Private, fixed-destination datagram tests. No system network changes on the host."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import select
import shutil
import socket
import statistics
import struct
import tempfile
import threading
import time

from pki import issue
from run import LOCAL, Network, Process, clock, millis, port_at, require, wait


class DatagramEcho:
    """Observe delivery independently of both tunnel endpoints, including empty packets."""

    def __init__(self):
        self.sock = socket.socket(type=socket.SOCK_DGRAM)
        self.sock.bind((LOCAL, 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.1)
        self.events = []
        self.error = None
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                block, addr = self.sock.recvfrom(65535)
                self.events.append((addr, block))
                self.sock.sendto(block, addr)
            except socket.timeout:
                continue
            except OSError as e:
                self.error = e
                return

    def close(self):
        self.stop.set()
        self.worker.join(1)
        self.sock.close()


def send(sock, data):
    # Zero-length datagrams are legitimate and must still reach the destination.
    require(sock.send(data) == len(data), "UDP send failed")


def exchange(sock, data):
    begin = clock()
    send(sock, data)
    require(sock.recv(65535) == data, "UDP content, length or destination mismatch")
    return millis(begin)


def quiet(sock, seconds):
    require(not select.select([sock], [], [], seconds)[0], "unexpected UDP response")


class UdpLab:
    def __init__(self, args, root, net, cleanup):
        self.args, self.root, self.net = args, root, net
        self.echo = DatagramEcho()
        cleanup.callback(self.echo.close)
        self.allow = root / "udp-allowed"
        self.allow.mkdir(mode=0o700)
        for name in ("client", "backup"):
            shutil.copyfile(root / name / "cert.pem", self.allow / (name + ".pem"))
        self.remote = f"{net.server}:{port_at(net.server)}"
        self.server = Process("datagram-server", [
            args.bin, "udp-server", "--listen", self.remote, "--target", f"{LOCAL}:{self.echo.port}",
            "--identity", root / "server", "--allow", self.allow,
        ], root)
        cleanup.callback(self.server.close)
        wait(lambda: "udp server ready" in self.server.events(), "UDP server not ready")

    @contextlib.contextmanager
    def client(self, label, who="client", sources=1):
        with contextlib.ExitStack() as cleanup:
            with self.net.client_net():
                port = port_at(LOCAL)
            agent = Process(label, [
                *self.net.child, self.args.bin, "udp-client", "--listen", f"{LOCAL}:{port}",
                "--server", self.remote, "--identity", self.root / who,
            ], self.root)
            cleanup.callback(agent.close)
            wait(lambda: "udp client ready" in agent.events(), "UDP client not ready")
            apps = []
            with self.net.client_net():
                for _ in range(sources):
                    sock = cleanup.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                    sock.bind((LOCAL, 0))
                    sock.connect((LOCAL, port))
                    sock.settimeout(5)
                    apps.append(sock)
            yield apps[0] if sources == 1 else apps
            agent.alive()
            self.server.alive()
            require(not self.echo.error and self.echo.worker.is_alive(), "UDP target exited")

    def boundaries(self, row):
        with self.client(row["case"]) as sock:
            before = len(self.echo.events)
            blocks = [b"ready", b"", b"A", bytes(32), bytes(1151), bytes(1152)]
            elapsed = [exchange(sock, b) for b in blocks]
            for size in (1153, 4096):
                send(sock, b"X"*size)
            quiet(sock, 0.35)
            exchange(sock, b"still active")
            observed = [data for _, data in self.echo.events[before:]]
            require(observed == blocks + [b"still active"], "missing, duplicated or truncated packet")
            row.update(lengths=[len(b) for b in blocks], first_response_ms=elapsed[0],
                       echo_ms=elapsed[1:], rejected_lengths=[1153, 4096],
                       target_packets=len(observed))

    def isolation(self, row):
        with self.client(row["case"], sources=2) as apps:
            before = len(self.echo.events)
            for i in range(8):
                for prefix, sock in zip((b"A", b"B"), apps):
                    send(sock, prefix + bytes([i]))
                for prefix, sock in zip((b"A", b"B"), apps):
                    require(sock.recv(65535) == prefix + bytes([i]), "UDP sources crossed")
            observed = self.echo.events[before:]
            sources = [{addr for addr, data in observed if data.startswith(p)} for p in (b"A", b"B")]
            require(len(observed) == 16 and all(len(s) == 1 for s in sources)
                    and sources[0].isdisjoint(sources[1]), "upstream socket sharing")
            row.update(local_sources=2, distinct_target_sources=2, target_packets=len(observed))

    def refused(self, row, who):
        before = len(self.echo.events)
        with self.client(row["case"], who) as sock:
            for _ in range(2):
                send(sock, b"not authorized")
                quiet(sock, 0.6)
        row.update(sent=2, target_packets=len(self.echo.events)-before)
        require(not row["target_packets"], "unexpected target access")

    def revoke(self, row):
        leaf = self.allow / "client.pem"
        moved = self.root / "udp-removed.pem"
        with self.client(row["case"]) as sock:
            exchange(sock, b"active")
            before = len(self.echo.events)
            try:
                leaf.replace(moved)
                time.sleep(1.0)
                for _ in range(2):
                    send(sock, b"after revoke")
                    quiet(sock, 0.45)
                row.update(settle_ms=1000, sent_after_revoke=2,
                           target_after_revoke=len(self.echo.events)-before)
                require(not row["target_after_revoke"], "revoked device still connected")
                with self.client("udp_backup", "backup") as other:
                    exchange(other, b"backup")
                    row["backup_still_works"] = True
                require([b for _, b in self.echo.events[before:]] == [b"backup"],
                        "late packet from revoked client")
            finally:
                if moved.exists():
                    moved.replace(leaf)

    def loss(self, row):
        """Count packet IDs at both application endpoints, independently of tc counters."""
        require(self.net.ns and self.args.vm, "loss test requires the private guest")
        count, length, interval = 160, 512, 0.008
        packets = [struct.pack(">I", i) + bytes([i])*(length-4) for i in range(count)]
        identifiers = {packet: i for i, packet in enumerate(packets)}
        with self.client(row["case"]) as sock:
            exchange(sock, b"warmup")
            before = len(self.echo.events)
            received, sent, elapsed = [], [], []

            def drain_until(deadline):
                while (remaining := deadline - clock()) > 0:
                    if not select.select([sock], [], [], remaining)[0]:
                        break
                    packet = sock.recv(65535)
                    require(packet in identifiers, "invalid echoed datagram")
                    i = identifiers[packet]
                    received.append(i)
                    elapsed.append(millis(sent[i]))

            self.net.impair()
            try:
                for packet in packets:
                    sent.append(clock())
                    send(sock, packet)
                    drain_until(sent[-1] + interval)
                drain_until(clock()+1.0)
                stats = self.net.counters()
            finally:
                self.net.restore()
            at_target = [identifiers[packet] for _, packet in self.echo.events[before:]]
            row.update(sent=count, bytes_per_packet=length, interval_ms=1000*interval,
                       grace_ms=1000, target_ids=at_target, echoed_ids=received, echo_ms=elapsed,
                       missing_ids=sorted(set(range(count))-set(at_target)), tc=stats)
            match = re.search(r"(\d+)\s+pkt\s+\(dropped\s+(\d+)", stats)
            require(match, "missing tc counters")
            tx, dropped = map(int, match.groups())
            require(tx > 0 and dropped > 0, "no packet dropped on the test link")
            require(0 < len(at_target) < count, "no useful datagram loss sample")
            require(len(set(at_target)) == len(at_target), "duplicate datagram at target")
            require(sorted(at_target) == sorted(received), "return-path mismatch")
            row.update(tc_sent=tx, tc_dropped=dropped, tc_loss_pct=round(100*dropped/(tx+dropped), 3),
                       app_loss_pct=round(100*(count-len(at_target))/count, 3),
                       median_ms=round(statistics.median(elapsed), 3))


def run_datagrams(args, root, net, run):
    with contextlib.ExitStack() as cleanup:
        lab = UdpLab(args, root, net, cleanup)
        run("udp_boundaries", lab.boundaries)
        run("udp_source_isolation", lab.isolation)
        run("udp_denied", lab.refused, "denied")
        run("udp_wrong_root", lab.refused, "untrusted")
        run("udp_revocation", lab.revoke)
        if args.vm and net.ns and net.details["netem"].startswith("client veth"):
            # Allow the next permission refresh after restoring the test certificate.
            time.sleep(0.7)
            run("udp_loss5", lab.loss)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.vm = False
    args.out.mkdir(parents=True, exist_ok=False)
    result = {"binary_sha256": hashlib.sha256(args.bin.read_bytes()).hexdigest(), "cases": []}
    with tempfile.TemporaryDirectory(prefix="ol-datagrams-") as td:
        root = Path(td)
        issue(root)
        net = Network(False)

        def run(name, fn, *params):
            row = {"case": name, "ok": False}
            result["cases"].append(row)
            try:
                fn(row, *params)
                row["ok"] = True
            except Exception as e:
                row["error"] = str(e).replace(td, "<temp>")
            print(name, "PASS" if row["ok"] else "FAIL", row.get("error", ""), flush=True)

        try:
            run_datagrams(args, root, net, run)
        finally:
            net.close()
            for log in root.glob("*.log"):
                text = log.read_text(encoding="utf8", errors="replace").replace(td, "<temp>")
                (args.out / log.name).write_text(text[-8192:], encoding="utf8")
    result["ok"] = all(row["ok"] for row in result["cases"])
    (args.out / "datagrams.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf8")
    raise SystemExit(0 if result["ok"] else 1)
