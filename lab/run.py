"""OneLink's offline end-to-end experiment. Run from the project root.

Host: python lab/run.py --bin path/to/onelink
Guest: python3 lab/run.py --vm   (the disposable QEMU runner sets ONELINK_ISOLATED)
No traffic is sent to real services. Only the isolated guest may create a veth pair.
"""
import argparse
import contextlib
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from pki import issue


LOCAL = "127.0.0.1"
clock = time.perf_counter


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def wait(test, desc, timeout=10):
    end = clock() + timeout
    while clock() < end:
        result = test()
        if result:
            return result
        time.sleep(0.01)
    raise TimeoutError(desc)


def millis(start):
    return round((clock() - start) * 1000, 3)


def shell(*cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
    if r.returncode:
        raise RuntimeError(f"{cmd[0]} exited {r.returncode}: {r.stderr.strip()[:220]}")
    return r.stdout


class Network:
    """Server and echo reside in the guest's initial namespace.

    Only the client and app sockets use the extra namespace. Namespace selection
    is local to the calling thread. The echo thread stays on the server side.
    """
    server = LOCAL
    ns = None
    child = []
    details = None

    def __init__(self, vm, seed=1001, rtt_ms=0):
        self.seed = str(seed)
        self.delay = ["delay", f"{rtt_ms//2}ms"] if rtt_ms else []
        self.details = {"topology": "loopback", "netem": "unavailable"}
        if not (vm and sys.platform == "linux" and os.getenv("ONELINK_ISOLATED") == "1"):
            self.details["netem"] = "disabled outside disposable VM"
            return
        if not hasattr(os, "setns"):
            self.details["netem"] = "Python os.setns is unavailable"
            return
        ns = "olc" + str(os.getpid())
        try:
            shell("ip", "netns", "add", ns)
            self.ns = ns
            shell("ip", "link", "add", "olv0", "type", "veth", "peer", "name", "olv1")
            self.link = True
            shell("ip", "link", "set", "olv1", "netns", ns)
            shell("ip", "addr", "add", "10.203.0.1/30", "dev", "olv0")
            shell("ip", "link", "set", "olv0", "up")
            self.child = ["ip", "netns", "exec", ns]
            shell(*self.child, "ip", "link", "set", "lo", "up")
            shell(*self.child, "ip", "addr", "add", "10.203.0.2/30", "dev", "olv1")
            shell(*self.child, "ip", "link", "set", "olv1", "up")
            with self.client_net():
                with socket.socket() as probe:
                    probe.bind(("10.203.0.2", 0))
            self.server = "10.203.0.1"
            self.details["topology"] = "guest veth, separate client and server netns"
            # Otherwise a 64 KiB superpacket can be discarded under a single draw.
            shell(*self.child, "ip", "link", "set", "dev", "olv1", "gso_max_size", "1500",
                  "gso_max_segs", "1")
            self.details["client_gso_max_segs"] = 1
            if self.delay:
                shell("tc", "qdisc", "replace", "dev", "olv0", "root", "netem", *self.delay)
            self.details["added_rtt_ms"] = rtt_ms
            self.impair()
            self.restore()
            self.details["netem"] = "client veth egress, independent random loss 5%, seed " + self.seed
        except (OSError, subprocess.SubprocessError, RuntimeError) as e:
            if self.server == LOCAL:
                self.close()
            self.details["netem"] = "unavailable: " + str(e)

    @contextlib.contextmanager
    def client_net(self):
        if not self.ns:
            yield
            return
        with open("/proc/thread-self/ns/net", "rb") as old, open("/var/run/netns/" + self.ns, "rb") as new:
            os.setns(new.fileno())
            try:
                yield
            finally:
                os.setns(old.fileno())

    def impair(self):
        # Replacing an existing netem instance can retain all earlier packet
        # counters. Recreate it to measure only the impaired transfer.
        if self.delay and getattr(self, "_delay_installed", False):
            shell(*self.child, "tc", "qdisc", "del", "dev", "olv1", "root")
            self._delay_installed = False
        shell(*self.child, "tc", "qdisc", "add", "dev", "olv1", "root", "netem", *self.delay,"loss", "5%",
              "seed", self.seed)

    def counters(self):
        return shell(*self.child, "tc", "-s", "qdisc", "show", "dev", "olv1").strip()

    def byte_counts(self):
        if not self.ns:
            return None
        base = Path("/sys/class/net/olv0/statistics")
        return [int((base / (direction + "_bytes")).read_text()) for direction in ("rx","tx")]

    def restore(self):
        shell(*self.child, "tc", "qdisc", "del", "dev", "olv1", "root")
        if self.delay:
            shell(*self.child, "tc", "qdisc", "add", "dev", "olv1", "root", "netem", *self.delay)
            self._delay_installed = True

    def close(self):
        if getattr(self, "link", False):
            shell("ip", "link", "del", "olv0")
            self.link = False
        if self.ns:
            shell("ip", "netns", "del", self.ns)
        self.ns = None
        self.child = []


def dual_port_socket(address):
    """The OS may choose a free TCP port that is already busy for UDP."""
    for attempt in range(32):
        s = socket.socket()
        try:
            # Windows can return a long consecutive run of TCP ports
            # reserved for UDP. Pick independent candidates after a conflict.
            port = 49152 + secrets.randbelow(16384) if os.name == "nt" and attempt else 0
            s.bind((address, port))
            with socket.socket(type=socket.SOCK_DGRAM) as udp:
                udp.bind(s.getsockname())
            return s
        except OSError as exc:
            s.close()
            # A TCP port assigned by Windows can be excluded for UDP.
            # Only retry local port reservation, never an actual transfer.
            if exc.errno not in (errno.EADDRINUSE, 10048) and getattr(exc,"winerror",None)!=10013:
                raise
    raise OSError(errno.EADDRINUSE, "could not reserve TCP and UDP on one port")


def request_switch(source, target):
    """Windows may briefly deny replacement while the control file is open."""
    for attempt in range(12):
        try:
            source.replace(target)
            return
        except PermissionError as error:
            if (getattr(error, "winerror", None) not in (5, 32, 33)
                    or attempt == 11 or not source.exists()):
                raise
            # Only retry the local rename; never retry an acknowledged switch.
            time.sleep(.01)


def port_at(address):
    with dual_port_socket(address) as s:
        return s.getsockname()[1]


def receive(sock, data):
    got = bytearray()
    while len(got) < len(data):
        chunk = sock.recv(min(len(data) - len(got), 65536))
        require(chunk, f"unexpected EOF at {len(got)} / {len(data)}")
        got.extend(chunk)
    require(data == got, "corrupted or reordered echo")


def exchange(sock, data):
    # Keep the number of outstanding bytes bounded, independent of OS send buffers.
    for start in range(0, len(data), 131072):
        chunk = data[start:start+131072]
        sock.sendall(chunk)
        receive(sock, chunk)


def finish(sock):
    sock.shutdown(socket.SHUT_WR)
    require(sock.recv(1) == b"", "extra bytes or missing FIN")


class Echo:
    """The destination counts real connections and bytes, independently of tunnel logs."""
    def __init__(self, addr):
        self.listener = socket.socket()
        self.listener.bind((addr, 0))
        self.listener.listen(16)
        self.listener.settimeout(0.4)
        self.port = self.listener.getsockname()[1]
        self.connections = self.total = 0
        self.counter_lock = threading.Lock()
        self.release = threading.Event()
        self.release.set()
        self.held = threading.Event()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.reply, args=(sock,), daemon=True).start()

    def reply(self, sock):
        with sock, contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(45)
            while data := sock.recv(65536):
                with self.counter_lock:
                    self.total += len(data)
                if not self.release.is_set():
                    self.held.set()
                    if not self.release.wait(25):
                        return
                sock.sendall(data)

    def close(self):
        self.release.set()
        self.listener.close()


class Process:
    def __init__(self, name, cmd, directory):
        self.name = name
        self.log = directory / (name + ".log")
        with self.log.open("wb") as f:
            self.child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)

    def alive(self):
        require(self.child.poll() is None, f"{self.name} exited {self.child.returncode}")

    def events(self):
        self.alive()
        return self.log.read_text(encoding="utf-8", errors="replace").lower()

    def close(self):
        if self.child.poll() is None:
            self.child.terminate()
        try:
            self.child.wait(4)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait(4)


@contextlib.contextmanager
def tcp_only(address):
    """A local TCP-only link to the real lab listener. No UDP socket, no TLS termination."""
    host, port = address.rsplit(":", 1)
    with dual_port_socket(host) as listener:
        listener.listen(2)
        listener.settimeout(10)

        def pump(a, b):
            with contextlib.suppress(OSError):
                while block := a.recv(65536):
                    b.sendall(block)
                b.shutdown(socket.SHUT_WR)

        def run():
            with contextlib.suppress(OSError):
                conn, _ = listener.accept()
                with conn, socket.create_connection((host, int(port)), timeout=10) as dest:
                    conn.settimeout(10)
                    for stream in (conn, dest):
                        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    forward = threading.Thread(target=pump, args=(conn, dest), daemon=True)
                    forward.start()
                    pump(dest, conn)
                    forward.join(2)
        threading.Thread(target=run, daemon=True).start()
        yield f"{host}:{listener.getsockname()[1]}"


class UdpPath:
    """Transparent point-to-point relay for a single lab session; can stop either direction."""
    def __init__(self, listen, server):
        host, port = listen.rsplit(":", 1)
        s_host, s_port = server.rsplit(":", 1)
        self.server = s_host, int(s_port)
        self.sock = socket.socket(type=socket.SOCK_DGRAM)
        self.sock.bind((host, int(port)))
        self.sock.settimeout(0.25)
        self.down, self.up = threading.Event(), threading.Event()
        self.dropped_down = self.dropped_up = 0
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        client = None
        while not self.stopped.is_set():
            try:
                buf, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if addr == self.server:
                if self.down.is_set():
                    self.dropped_down += 1
                elif client:
                    self.sock.sendto(buf, client)
            elif addr[0] in (LOCAL, "10.203.0.2") and client in (None, addr):
                client = addr
                if self.up.is_set():
                    self.dropped_up += 1
                else:
                    self.sock.sendto(buf, self.server)

    def close(self):
        self.stopped.set()
        self.thread.join(1)
        self.sock.close()


class Lab:
    def __init__(self, args, root, net, cleanup, https=False):
        self.args, self.root, self.net = args, root, net
        self.echo = getattr(args, "target_factory", Echo)(LOCAL)
        cleanup.callback(self.echo.close)
        self.direct = Echo(net.server)
        cleanup.callback(self.direct.close)
        self.server = "%s:%d" % (net.server, port_at(net.server))
        self.service = Process("h2server" if https else "server", [
            args.bin, "server", "--listen", self.server, "--target", f"{LOCAL}:{self.echo.port}",
            "--identity", root / "server", "--allow", root / "allow",
            "--profile", getattr(args, "profile", "balanced"),
            *(["--https-name","relay.lab.test"] if https else [])
        ], root)
        cleanup.callback(self.service.close)
        self.switch = root / "switch"
        self.active = None
        wait(lambda: "server ready" in self.service.events(), "server not ready")

    @contextlib.contextmanager
    def connect(self, label, path, who="client", endpoint=None, https_name="relay.lab.test"):
        self.switch.unlink(missing_ok=True)
        with contextlib.ExitStack() as stack:
            if path == "direct":
                addr = self.net.server, self.direct.port
            else:
                with self.net.client_net():
                    addr = LOCAL, port_at(LOCAL)
                self.active = Process(label, [*self.net.child, getattr(self.args, "client_bin", self.args.bin), "client",
                    "--listen", f"{LOCAL}:{addr[1]}", "--server", endpoint or self.server,
                    "--identity", self.root / who, "--transport", path,
                    "--profile", getattr(self.args, "profile", "balanced"),
                    *(["--https-name",https_name] if path=="h2" else ["--switch-file", self.switch])
                ], self.root)
                stack.callback(self.active.close)
                wait(lambda: "client ready" in self.active.events(), "client not ready")
            def start():
                if path != "direct":
                    self.active.alive()
                try:
                    with self.net.client_net():
                        self.connect_started = clock()
                        return socket.create_connection(addr, timeout=1)
                except ConnectionRefusedError:
                    return False
            sock = stack.enter_context(wait(start, f"client not ready on {addr}"))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(25)
            yield sock

    def check_path(self, path, prior=0):
        if path != "direct":
            key = "path=" + path
            wait(lambda: self.active.events().count(key) > prior, "missing client event " + key)

    def benchmark(self, record, path, impaired):
        size = 512 * 1024 if impaired else 1024 * 1024
        data = os.urandom(size)
        r = record.update
        target = self.direct if path == "direct" else self.echo
        before = target.connections, target.total
        with self.connect(record["case"], path) as sock:
            exchange(sock, b"hello")
            r(first_echo_ms=millis(self.connect_started))
            self.check_path(path)
            rates, elapsed = [], []
            r(payload_bytes=size, elapsed_ms=elapsed, goodput_mbps=rates)
            if impaired:
                self.net.impair()
            try:
                counts = self.net.byte_counts()
                for _ in range(self.args.repeats):
                    t = clock()
                    exchange(sock, data)
                    seconds = clock() - t
                    elapsed.append(round(seconds * 1000, 3))
                    rates.append(round(8 * size / seconds / 1e6, 3))
                r(median_mbps=statistics.median(rates))
                if counts is not None:
                    rx, tx = [b-a for a, b in zip(counts, self.net.byte_counts())]
                    require(min(rx, tx) > 0, "missing virtual link counters")
                    r(veth_rx_bytes=rx, veth_tx_bytes=tx,
                      veth_bytes_per_echo_byte=(rx+tx)/(2*self.args.repeats*size))
            finally:
                if impaired:
                    try:
                        r(tc=self.net.counters())
                        stats = re.search(r"(\d+) pkt \(dropped (\d+)", record["tc"])
                        require(stats is not None, "missing tc packet counts")
                        sent, dropped = map(int, stats.groups())
                        require(dropped > 0, "no drops observed with netem")
                        r(packets_sent=sent, packets_dropped=dropped,
                          observed_loss_pct=round(100*dropped/(sent+dropped), 3))
                    finally:
                        self.net.restore()
            finish(sock)
        require(target.connections == before[0] + 1, "expected exactly one target TCP connection")
        require(target.total - before[1] == 5 + len(rates) * size, "target byte count mismatch")

    def fallback(self, record):
        before = self.echo.connections, self.echo.total
        marker = b"automatic selection"
        with tcp_only(self.server) as addr, self.connect(record["case"], "auto", endpoint=addr) as sock:
            exchange(sock, marker)
            record["first_echo_ms"] = millis(self.connect_started)
            self.check_path("tcp")
            finish(sock)
        require((self.echo.connections, self.echo.total) == (before[0]+1, before[1]+len(marker)),
                "unexpected automatic selection target access")

    def outage(self, record):
        """Lose an ACK and then data. No file request is made for this transition."""
        before = self.echo.connections, self.echo.total
        with tcp_only(self.server) as addr, contextlib.closing(UdpPath(addr, self.server)) as udp, \
                self.connect(record["case"], "auto", endpoint=addr) as sock:
            exchange(sock, b"ready")
            self.check_path("quic")
            first, second = os.urandom(4096), os.urandom(16384)
            start = clock()
            udp.down.set()
            sock.sendall(first)
            wait(lambda: self.echo.total == before[1] + 5 + len(first) and udp.dropped_down,
                 "first payload did not reach the target before UDP was stopped", 2)
            udp.up.set()
            sock.sendall(second)
            wait(lambda: udp.dropped_up, "no datagram dropped on the uplink", 2)
            receive(sock, first + second)
            record["recovery_ms"] = millis(start)
            self.check_path("tcp")
            record.update(dropped_down=udp.dropped_down, dropped_up=udp.dropped_up)
            finish(sock)
        record.update(target_connections=self.echo.connections-before[0], bytes_at_target=self.echo.total-before[1],
                      bytes_sent=5 + len(first) + len(second), app_connections=1)
        require(record["target_connections"] == 1, "unexpected target reconnect")
        require(record["bytes_sent"] == record["bytes_at_target"], "delivery gap or duplicate after outage")

    def switch_test(self, record):
        before = self.echo.connections, self.echo.total
        with self.connect("handover", "quic") as sock:
            exchange(sock, b"opening")
            self.check_path("quic")
            samples = record["samples"] = []
            sent = 7
            try:
                for i in range(self.args.switches):
                    path = ("tcp", "quic")[i % 2]
                    prior = self.active.events().count("path=" + path)
                    # Force a pending target response to span the transport change.
                    self.echo.held.clear()
                    self.echo.release.clear()
                    marker = os.urandom(128)
                    sock.sendall(marker)
                    require(self.echo.held.wait(8), "target did not receive pre-switch bytes")
                    temp = self.root / "next"
                    temp.write_text(path, encoding="ascii")
                    t = clock()
                    request_switch(temp, self.switch)
                    self.check_path(path, prior)
                    self.echo.release.set()
                    receive(sock, marker)
                    samples.append({"to": path, "recovery_ms": millis(t)})
                    exchange(sock, os.urandom(65536))
                    sent += len(marker) + 65536
            finally:
                self.echo.release.set()
            # The target still owes a final response when the app closes its send direction.
            tail = os.urandom(4096)
            sent += len(tail)
            sock.sendall(tail)
            sock.shutdown(socket.SHUT_WR)
            receive(sock, tail)
            require(sock.recv(1) == b"", "extra bytes after half-close")
        values = sorted(item["recovery_ms"] for item in samples)
        record.update(n=len(values), median_ms=statistics.median(values),
                      p95_ms=values[math.ceil(len(values) * 0.95)-1],
                      app_connections=1, target_connections=self.echo.connections-before[0],
                      bytes_sent=sent, bytes_at_target=self.echo.total-before[1])
        require(record["target_connections"] == 1, "target reconnected")
        require(record["bytes_at_target"] == sent, "duplicate or missing target bytes")

    def refused(self, record, who, path="auto", offline=False):
        self.service.alive()
        before = self.echo.connections, self.echo.total
        endpoint = None
        if offline:
            endpoint = f"{self.net.server}:{port_at(self.net.server)}"
        with self.connect(record["case"], path, who, endpoint) as sock:
            sock.settimeout(8)
            start = clock()
            try:
                sock.sendall(b"must never arrive")
                require(sock.recv(1) == b"", "unexpected traffic for denied identity")
                record["observation"] = "EOF"
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                record["observation"] = "reset"
            except socket.timeout:
                if not offline:
                    raise
                record["observation"] = "no reply in 8 s"
            record["elapsed_ms"] = millis(start)
            self.active.alive()
            require("path=" not in self.active.events(), "unauthorised session marked as established")
            record["retry"] = "retrying authenticated alternative" in self.active.events()
            if not offline:
                require(not record["retry"], "authentication failure triggered a transport retry")
        self.service.alive()
        record.update(target_connections=self.echo.connections-before[0], bytes_at_target=self.echo.total-before[1])
        require((self.echo.connections, self.echo.total) == before, "unexpected target access")

    def revoke(self, record):
        cert = self.root / "allow/client.pem"
        removed = self.root / "removed.pem"
        with self.connect("revoke", "auto") as sock:
            exchange(sock, b"active")
            self.check_path("quic")
            before = self.echo.connections, self.echo.total
            try:
                t = clock()
                cert.replace(removed)
                sock.settimeout(6)
                try:
                    require(sock.recv(1) == b"", "unexpected data after removal")
                except (ConnectionResetError, ConnectionAbortedError):
                    pass
                record["disconnected_ms"] = millis(t)
                self.service.alive()
                self.active.alive()
                require((self.echo.connections, self.echo.total) == before, "unexpected reconnect after revocation")
                self.refused(record.setdefault("reconnect", {"case": "revoked_reconnect"}), "client", "tcp")
                with self.connect("backup", "tcp", "backup") as other:
                    exchange(other, b"unaffected")
                    finish(other)
                    record["backup_still_works"] = True
            finally:
                if removed.exists():
                    removed.replace(cert)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", action="store_true")
    parser.add_argument("--bin", type=Path, default=Path("onelink.exe" if os.name == "nt" else "onelink"))
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--switches", type=int, default=20)
    parser.add_argument("--outages", type=int, default=8)
    parser.add_argument("--seed", type=int, default=1001)
    args = parser.parse_args()
    if args.vm and Path("seed.txt").is_file():
        args.seed = int(Path("seed.txt").read_text(encoding="ascii").strip())
    rtt_ms = int(Path("rtt.txt").read_text(encoding="ascii")) if args.vm and Path("rtt.txt").is_file() else 0
    require(rtt_ms in (0, 80), "unexpected simulated RTT")
    require(0 < args.seed < 2**32 and args.outages >= 1, "invalid trial parameters")
    args.bin = args.bin.resolve(strict=True)
    require(args.switches >= 2 and args.repeats >= 1, "invalid iteration counts")
    args.out.mkdir(exist_ok=True, parents=True)
    results = {"platform": platform.system(), "kernel": platform.release(), "arch": platform.machine(),
               "python": platform.python_version(), "binary_sha256": hashlib.sha256(args.bin.read_bytes()).hexdigest(),
               "vm_flag": args.vm, "cases": [], "ok": False}
    start = clock()
    with tempfile.TemporaryDirectory(prefix="onelink-") as td, contextlib.ExitStack() as cleanup:
        root = Path(td)

        def save():
            results["duration_s"] = round(clock()-start, 2)
            (args.out / "lab.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

        def run(name, fn, *params):
            item = {"case": name}
            results["cases"].append(item)
            try:
                fn(item, *params)
                item["ok"] = True
            except Exception as e:
                item.update(ok=False, error=f"{type(e).__name__}: {e}".replace(td, "<temp>"))
            print(name, "PASS" if item["ok"] else "FAIL", item.get("error", item.get("median_mbps", "")), flush=True)
            save()

        try:
            issue(root)
            net = Network(args.vm, args.seed, rtt_ms)
            cleanup.callback(net.close)
            results["network"] = net.details
            print("Network:", net.details, flush=True)
            if args.vm:
                require(net.details["netem"].startswith("client veth"), "VM netem setup required")
            lab = Lab(args, root, net, cleanup)
            secure=Lab(args,root,net,cleanup,https=True)
            secure.legacy_server=lab.server
            secure.legacy_echo=lab.echo
            secure.legacy_service=lab.service
            from h2lab import run_h2
            run("clean_h2",secure.benchmark,"h2",False)
            run("denied_h2",secure.refused,"denied","h2")
            run("wrong_trust_root_h2",secure.refused,"untrusted","h2")
            run_h2(args,root,net,run,secure)
            for path in ("direct", "tcp", "quic"):
                run("clean_" + path, lab.benchmark, path, False)
            run("handover", lab.switch_test)
            run("auto_tcp_only", lab.fallback)
            for i in range(args.outages):
                run("auto_udp_outage" + (f"_{i+1}" if i else ""), lab.outage)
            run("denied_tcp", lab.refused, "denied", "tcp")
            run("denied_quic", lab.refused, "denied", "quic")
            run("wrong_trust_root", lab.refused, "untrusted")
            run("wrong_trust_root_tcp", lab.refused, "untrusted", "tcp")
            run("revocation", lab.revoke)
            run("unavailable_server", lab.refused, "client", "auto", True)
            from access import run_access
            from recovery import run_recovery
            from datagrams import run_datagrams
            run_access(args, root, net, run, lab)
            run_recovery(args, root, net, run, lab)
            run_datagrams(args, root, net, run)
            if net.details["netem"].startswith("client veth"):
                run("loss5_h2",secure.benchmark,"h2",True)
                for path in ("direct", "tcp", "quic"):
                    run("loss5_" + path, lab.benchmark, path, True)
            if args.vm and Path("hysteria-linux-amd64").is_file():
                from hybaseline import run_hysteria
                run_hysteria(args, root, net, run)
            results["ok"] = all(i["ok"] for i in results["cases"])
        finally:
            cleanup.close()
            for log in root.glob("*.log"):
                text = log.read_text(encoding="utf-8", errors="replace").replace(td, "<temp>")
                (args.out / log.name).write_text(text[-8192:], encoding="utf-8")
            save()
    print("Lab finished", results["duration_s"], "s", flush=True)
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
