"""Offline TCP recovery tests for the lab's fixed loopback echo service.

The relay transports only encrypted bytes. Removing the relay cuts the
only route without altering host networking or restarting either endpoint.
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
import struct
import tempfile
import threading
import time

from pki import issue
from run import (LOCAL, Lab, Network, clock, dual_port_socket, exchange, finish,
                 millis, receive, require)


class Carrier:
    """A disposable TCP-only hop, same listen address across a simulated cut."""

    def __init__(self, address, port=0):
        host, upstream = address.rsplit(":", 1)
        require(host in (LOCAL, "10.203.0.1"), "not a lab address")
        self.target = host, int(upstream)
        if port:
            self.listener = socket.socket()
            if os.name != "nt":
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((host, port))
        else:
            self.listener = dual_port_socket(host)
            if os.name != "nt":
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.port = self.listener.getsockname()[1]
        self.endpoint = f"{host}:{self.port}"
        self.listener.listen(2)
        self.listener.settimeout(0.1)
        self.closed = threading.Event()
        self.accepted = threading.Event()
        self.sockets = []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    @staticmethod
    def copy(a, b):
        with contextlib.suppress(OSError):
            while data := a.recv(65536):
                b.sendall(data)
            b.shutdown(socket.SHUT_WR)

    def run(self):
        with contextlib.suppress(OSError):
            while not self.closed.is_set():
                try:
                    client, _ = self.listener.accept()
                except socket.timeout:
                    continue
                self.sockets.append(client)
                self.listener.close()
                server = socket.create_connection(self.target, timeout=2)
                self.sockets.append(server)
                for s in self.sockets:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    s.settimeout(15)
                self.accepted.set()
                worker = threading.Thread(target=self.copy, args=(client, server), daemon=True)
                worker.start()
                self.copy(server, client)
                worker.join(1)
                return

    def close(self):
        self.closed.set()
        self.listener.close()
        # Abort only the test's own two sockets. Avoid retaining a TIME_WAIT
        # listener when the relay reopens on the very same port on Windows.
        for s in self.sockets:
            with contextlib.suppress(OSError):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack("HH" if os.name == "nt" else "ii", 1, 0))
            s.close()
        self.thread.join(0.5)


def closed(sock):
    try:
        require(sock.recv(1) == b"", "unexpected application data after denial")
        return "EOF"
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return "reset"


def interrupt(row, lab, mode, duration, reason=None):
    expected_path="h2" if mode=="h2" else "tcp"
    warm, queued, live = b"warm", os.urandom(65536), os.urandom(4096)
    row.update(mode=mode, planned_cut_ms=int(duration*1000), queued_bytes=len(queued))
    initial, initial_bytes = lab.echo.connections, lab.echo.total
    cert = lab.root / "allow/client.pem"
    away = lab.root / "recovery-removed.pem"
    try:
        with contextlib.closing(Carrier(lab.server)) as first, \
                lab.connect(row["case"], mode, endpoint=first.endpoint) as sock:
            exchange(sock, warm)
            lab.check_path(expected_path)
            require(first.accepted.is_set(), "relay did not carry the first connection")
            require(lab.echo.connections == initial+1, "unexpected initial destination count")
            sock.settimeout(12)
            t0 = clock()
            first.close()
            if reason == "revoke":
                cert.replace(away)
            sock.sendall(queued)
            if reason == "expire":
                row["observation"] = closed(sock)
                row["disconnect_ms"] = millis(t0)
                require(row["observation"] == "reset", "expiry was reported as clean EOF")
                require(7300 <= row["disconnect_ms"] <= 10500,
                        "client did not honour the 8 s recovery budget")
            else:
                # A remote endpoint should have no way to acknowledge this
                # payload until the exact TCP port is opened again.
                if select.select([sock], [], [], max(0, duration-(clock()-t0)))[0]:
                    row["observation"] = closed(sock)
                    row["disconnect_ms"] = millis(t0)
                    raise AssertionError("application closed before relay was restored")
                require(lab.echo.total == initial_bytes+len(warm),
                        "queued bytes reached the destination while disconnected")
                with contextlib.closing(Carrier(lab.server, first.port)) as second:
                    opened = clock()
                    row["cut_ms"] = round((opened-t0)*1000, 3)
                    if reason == "revoke":
                        row["observation"] = closed(sock)
                        row["disconnect_ms"] = millis(t0)
                        require(second.accepted.is_set(), "revoked device did not attempt re-entry")
                        require(lab.active.events().count("path="+expected_path) == 1,
                                "revoked device resumed a session")
                    else:
                        receive(sock, queued)
                        row["after_restore_ms"] = millis(opened)
                        row["recovery_ms"] = millis(t0)
                        require(second.accepted.is_set(), "restored relay was not used")
                        lab.check_path(expected_path, 1)
                        exchange(sock, live)
                        finish(sock)
            lab.service.alive()
            lab.active.alive()
            expected = len(warm) + (0 if reason else len(queued)+len(live))
            row["expected_target_bytes"] = expected
            require(lab.echo.connections == initial+1, "target connection was recreated")
            require(lab.echo.total == initial_bytes+expected, "unexpected destination bytes")
    finally:
        row.update(target_connections=lab.echo.connections-initial,
                   bytes_at_target=lab.echo.total-initial_bytes)
        if away.exists():
            away.replace(cert)
            # Let the asynchronous certificate snapshot observe restoration.
            time.sleep(0.6)


def run_recovery(args, root, net, run, lab):
    run("recovery_tcp_2s", interrupt, lab, "tcp", 2)
    run("recovery_auto_5s", interrupt, lab, "auto", 5)
    run("recovery_expired", interrupt, lab, "tcp", 8, "expire")
    run("recovery_revoked", interrupt, lab, "tcp", 2, "revoke")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--bin", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.out.mkdir(parents=True, exist_ok=False)
    results = {"binary_sha256": hashlib.sha256(args.bin.read_bytes()).hexdigest(),
               "platform": platform.system(), "cases": []}
    with tempfile.TemporaryDirectory(dir=args.out.resolve()) as directory, contextlib.ExitStack() as stack:
        root = Path(directory)
        issue(root)
        net = Network(False)
        stack.callback(net.close)
        lab = Lab(args, root, net, stack)

        def run(name, fn, *params):
            row = {"case": name, "ok": False}
            try:
                fn(row, *params)
                row["ok"] = True
            except Exception as e:
                row["error"] = f"{type(e).__name__}: {e}".replace(directory, "<temp>")
            results["cases"].append(row)
            print(row, flush=True)

        run_recovery(args, root, net, run, lab)
        stack.close()
        for file in root.glob("*.log"):
            text = file.read_text(encoding="utf-8", errors="replace").replace(directory, "<temp>")
            (args.out/file.name).write_text(text[-8192:], encoding="utf-8")
    results["ok"] = all(c["ok"] for c in results["cases"])
    (args.out/"recovery.json").write_text(json.dumps(results, indent=2)+"\n", encoding="utf-8")
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
