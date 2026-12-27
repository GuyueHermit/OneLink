"""Passive selection test with two open native flows on loopback.

The origin supplies two different *application* rates in a fixed order. These
are deliberate observations, not a measurement of public network capacity.
"""
import argparse
import contextlib
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace

from run import Echo, Lab, LOCAL, Network, finish, issue, receive, require, wait


class Origin(Echo):
    @staticmethod
    def payload(busy):
        return (b'F' if busy else b'S') * (65536 if busy else 12288)

    def reply(self, sock):
        with sock, contextlib.suppress(OSError):
            sock.settimeout(20)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            code = sock.recv(1)
            if code in (b'Q', b'T'):
                # 40 releases/s, with at least two 900 ms observation windows.
                body = self.payload(code == b'T')
                start = time.monotonic()
                for i in range(100):
                    time.sleep(max(0, start + i / 40 - time.monotonic()))
                    sock.sendall(body)
            elif code == b'!':
                sock.sendall(b'!')
            else:
                return
            tail = sock.recv(1)
            if tail:
                sock.sendall(tail)
            require(sock.recv(1) == b'', 'unexpected trailing bytes')
            sock.shutdown(socket.SHUT_WR)


def trial(binary, peer, baseline):
    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
        root = Path(td)
        issue(root)
        net = Network(False)
        stack.callback(net.close)
        lab = Lab(SimpleNamespace(bin=peer, client_bin=binary, profile="balanced",
                                  target_factory=Origin), root, net, stack)
        with lab.connect("paths", "auto") as first:
            addr = first.getpeername()

            def opened(code, stream, nth):
                import re
                stream.sendall(code)
                if code == b'!':
                    receive(stream, b'!')
                else:
                    for _ in range(100):
                        receive(stream, Origin.payload(code == b'T'))
                def recorded():
                    matches = re.findall("connected path=(quic|tcp) epoch=0", lab.active.events())
                    return matches[nth] if len(matches) > nth else None
                return wait(recorded, "missing handshake")

            require(opened(b'Q', first, 0) == "quic", "first path")
            with socket.create_connection(addr, timeout=12) as second:
                require(opened(b'T', second, 1) == "tcp", "alternate path")
                with socket.create_connection(addr, timeout=12) as follow:
                    selected = opened(b'!', follow, 2)
                    print("following path", selected, "with both original streams still open", flush=True)
                    if not baseline:
                        require(selected == "tcp", "sustained delivery did not influence choice")
                    for sock in (first, second, follow):
                        sock.sendall(b'x')
                        receive(sock, b'x')
                        finish(sock)
                    require(lab.echo.connections == 3, "unexpected backend change")
                    require(lab.active.events().count("connected path=") == 3, "carrier changed")
                    print("PASS three original backends, all bytes and FIN")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--peer", type=Path)
    ap.add_argument("--baseline", action="store_true")
    args = ap.parse_args()
    trial(args.bin.resolve(strict=True), (args.peer or args.bin).resolve(strict=True), args.baseline)
