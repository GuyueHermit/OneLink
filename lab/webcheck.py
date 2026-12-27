"""Independent Windows loopback interoperability checks with hyper-h2 4.3.0.

All sockets and identities belong to this test. The byte meter does not
terminate TLS. Only the initial host, ALPN list, ClientHello length and
marker checks survive process exit. No traffic captures or keys are saved.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import struct
import tempfile
import threading
import time

from pki import issue
from run import Echo, LOCAL, Process, exchange, finish, port_at, require, wait


NAME = "relay.lab.test"
PATH = "/v1/stream"
MEDIA = "application/octet-stream"


def client_hello(raw):
    """Only inspect the public ClientHello emitted by our two lab clients."""
    data = bytearray()
    at = 0
    while len(data) < 4 or len(data) < 4 + int.from_bytes(data[1:4], "big"):
        require(len(raw) >= at+5 and raw[at] == 22, "missing TLS handshake")
        size = int.from_bytes(raw[at+3:at+5], "big")
        at += 5
        require(0 < size <= 16384 and at+size <= len(raw), "short TLS record")
        data.extend(raw[at:at+size])
        at += size
    n = 4 + int.from_bytes(data[1:4], "big")
    require(data[0] == 1 and n >= 38, "missing ClientHello")
    # Only consume lengths needed to find the host and ALPN extensions.
    rest = memoryview(data)[38:n]

    def take(count):
        nonlocal rest
        require(count <= len(rest), "short ClientHello")
        out = rest[:count]
        rest = rest[count:]
        return out

    def field(width):
        return take(int.from_bytes(take(width), "big"))

    field(1)
    field(2)
    field(1)
    require(int.from_bytes(take(2), "big") == len(rest), "bad extension length")
    host, protocols = None, []
    while rest:
        tag = int.from_bytes(take(2), "big")
        value = bytes(field(2))
        if tag == 0:
            require(value[2] == 0 and int.from_bytes(value[3:5], "big") == len(value)-5,
                    "unexpected test server name")
            host = value[5:].decode("ascii")
        if tag == 16:
            require(int.from_bytes(value[:2], "big") == len(value)-2, "bad ALPN length")
            value = value[2:]
            while value:
                size = value[0]
                require(0 < size < len(value), "bad ALPN entry")
                protocols.append(value[1:1+size].decode("ascii"))
                value = value[1+size:]
    return {"client_hello_bytes": n, "sni": host, "alpn": protocols}


class Meter:
    """Forward one connection on 127.0.0.1, retaining only bounded temporary buffers."""
    def __init__(self, port, listener=None):
        self.port = port
        self.up, self.down = bytearray(), bytearray()
        self.owned = listener is None
        self.duration_ms = None
        if self.owned:
            listener = socket.socket()
            listener.bind((LOCAL, 0))
            listener.listen(1)
            listener.settimeout(4)
        self.listener = listener
        self.address = listener.getsockname()
        require(self.address[0] == LOCAL, "expected a loopback meter")
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    @staticmethod
    def copy(src, dst, buf):
        with contextlib.suppress(OSError):
            while block := src.recv(32768):
                if len(buf) + len(block) > 512*1024:
                    break
                buf.extend(block)
                dst.sendall(block)
            dst.shutdown(socket.SHUT_WR)

    def serve(self):
        with contextlib.suppress(OSError):
            app, _ = self.listener.accept()
            start = time.perf_counter()
            with app, socket.create_connection((LOCAL, self.port), timeout=5) as service:
                for sock in (app, service):
                    sock.settimeout(20)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                up = threading.Thread(target=self.copy, args=(app, service, self.up), daemon=True)
                up.start()
                self.copy(service, app, self.down)
                up.join(5)
                if not up.is_alive():
                    self.duration_ms = round((time.perf_counter()-start)*1000, 3)

    def close(self):
        if self.owned:
            self.listener.close()
        self.worker.join(6)
        require(not self.worker.is_alive(), "local byte meter did not close")

    def check(self, name, protocols, marker=None):
        result = client_hello(self.up)
        require(result["sni"] == name and result["alpn"] == protocols, "unexpected test metadata")
        require(len(self.up) > result["client_hello_bytes"] and self.down, "empty exchange")
        if marker is not None:
            found = marker in self.up or marker in self.down
            require(not found, "unprotected application marker")
            result["marker_bytes"] = len(marker)
            result["marker_visible"] = found
        return result


def frame(tag, seq, ack=0, data=b""):
    return struct.pack("!BQQH", tag, seq, ack, len(data))+data


def open_request(marker):
    # Independent serialization of an ordinary new OL01 session, one small
    # DATA record and a half-close. Never contains a destination address.
    return b"OL01"+os.urandom(32)+bytes(16)+frame(1, 0, data=marker)+frame(2, 1)


def returned(body, marker):
    if len(body) < 12:
        return None
    require(body[:12] == b"OL01"+bytes(8), "unexpected server confirmation")
    pos, seq = 12, 0
    payload = bytearray()
    while len(body)-pos >= 19:
        tag, offset, ack, size = struct.unpack_from("!BQQH", body, pos)
        pos += 19
        if pos+size > len(body):
            return None
        require(ack <= 2 and tag in (1, 2, 3), "unexpected record")
        if tag == 3:
            require(offset == size == 0, "unexpected ACK")
            continue
        require(offset == seq, "unexpected record order")
        seq += 1
        if tag == 2:
            require(size == 0 and payload == marker, "unexpected final echo")
            return seq
        payload.extend(body[pos:pos+size])
        pos += size
    return None


def request(root, address, marker=None, *, path=PATH, authority=NAME, identity="client", name=NAME,
            alpn="h2", media=MEDIA, extra_headers=(), rejected=False):
    """One independent HTTPS request per mTLS connection."""
    import h2.connection
    import h2.events

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=root/"client/ca.pem")
    if identity:
        ctx.load_cert_chain(root/identity/"cert.pem", root/identity/"key.pem")
    if alpn:
        ctx.set_alpn_protocols([alpn])
    status = None
    try:
        with socket.create_connection(address, timeout=4) as raw, \
                ctx.wrap_socket(raw, server_hostname=name) as sock:
            require(sock.version() == "TLSv1.3", "unexpected TLS version")
            if sock.selected_alpn_protocol() != "h2":
                require(rejected and alpn != "h2", "unexpected ALPN")
                require(sock.recv(1) == b"", "unexpected response without HTTP/2")
                return "closed"
            conn = h2.connection.H2Connection()
            conn.initiate_connection()
            headers = [(":method", "GET" if marker is None else "POST"), (":scheme", "https"),
                       (":authority", authority), (":path", path)]
            if marker is not None:
                headers.append(("content-type", media))
            headers.extend(extra_headers)
            conn.send_headers(1, headers, end_stream=marker is None)
            if marker is not None:
                conn.send_data(1, open_request(marker))
            sock.sendall(conn.data_to_send())
            body = bytearray()
            for _ in range(64):
                block = sock.recv(32768)
                if not block:
                    break
                for event in conn.receive_data(block):
                    if isinstance(event, h2.events.ResponseReceived):
                        headers = dict(event.headers)
                        status = int(headers[b":status"])
                        require(headers.get(b"cache-control") == b"no-store", "missing no-store")
                        if rejected:
                            require(400 <= status <= 499, "non-error HTTP response to rejected request")
                            return status
                        require(status == (204 if marker is None else 200), "wrong response status")
                        if marker is not None:
                            require(headers.get(b"content-type") == MEDIA.encode(),
                                    "wrong HTTP response media type")
                    if isinstance(event, h2.events.DataReceived):
                        body.extend(event.data)
                        conn.acknowledge_received_data(event.flow_controlled_length, 1)
                    if isinstance(event, h2.events.StreamEnded) and marker is None:
                        require(status == 204 and not body, "invalid health response")
                        return status
                    if isinstance(event, h2.events.StreamReset) and rejected:
                        return "stream_reset"
                if marker is not None and status == 200:
                    final = returned(body, marker)
                    if final is not None:
                        conn.send_data(1, frame(3, 0, final), end_stream=True)
                        sock.sendall(conn.data_to_send())
                        return status
                if pending := conn.data_to_send():
                    sock.sendall(pending)
    except ssl.SSLCertVerificationError:
        raise
    except (ssl.SSLError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        if rejected and status is None:
            return "transport_rejected"
        raise
    require(rejected and status is None, "incomplete response")
    return "closed"


def run(exe, root, result):
    issue(root)
    marker = os.urandom(64)
    with contextlib.ExitStack() as stack:
        echo = Echo(LOCAL)
        stack.callback(echo.close)

        def launch(label, args, ready):
            p = Process(label, [exe, *args], root)
            stack.callback(p.close)
            wait(lambda: ready in p.events(), "no readiness for "+label)
            return p

        def server(mode, flags):
            port = port_at(LOCAL)
            process = launch(mode+"_server", ["server", "--listen", f"{LOCAL}:{port}",
                             "--target", f"{LOCAL}:{echo.port}", "--identity", root/"server",
                             "--allow", root/"allow", *flags], "server ready")
            return port, process

        https = ["--https-name", NAME]
        port, service = server("h2", https)
        expected = result["hellos"] = {}
        with contextlib.closing(Meter(port)) as meter:
            result["health_status"] = request(root, meter.address, path="/healthz")
        expected["python_health"] = meter.check(NAME, ["h2"])
        require(echo.connections == 0, "health request accessed application")
        tests = result["rejections"] = {}
        for label, kwargs in [
            ("unknown_route", dict(path="/unknown")),
            ("wrong_authority", dict(authority="other.lab.test")),
            ("wrong_media", dict(media="text/plain")),
            ("fixed_length", dict(extra_headers=[("content-length", str(len(open_request(marker))))])),
            ("content_encoding", dict(extra_headers=[("content-encoding", "identity")])),
            ("not_authorized", dict(identity="denied")),
            # Also a valid SAN on the server certificate, but not this HTTP origin.
            ("wrong_sni", dict(name="onelink.test")),
            ("no_certificate", dict(identity=None)),
            ("not_h2", dict(alpn="http/1.1")),
            ("no_alpn", dict(alpn=None)),
        ]:
            status = request(root, (LOCAL, port), marker, rejected=True, **kwargs)
            time.sleep(.05)
            tests[label] = dict(response=status, target_connections=echo.connections,
                                target_bytes=echo.total)
            if label == "wrong_authority":
                require(status == 421, "expected a misdirected request response")
            if label in ("unknown_route", "wrong_media", "fixed_length", "content_encoding"):
                require(status == 404, "expected a nonmatching resource response")
            require(echo.connections == echo.total == 0, "unexpected backend access for "+label)
            service.alive()
        with contextlib.closing(Meter(port)) as meter:
            result["stream_status"] = request(root, meter.address, marker)
        expected["python_stream"] = meter.check(NAME, ["h2"], marker)
        require(echo.connections == 1 and echo.total == len(marker), "independent client mismatch")

        legacy_port, legacy = server("tcp", [])
        for count, (mode, target, flags, domain, protocols) in enumerate([
            ("tcp", legacy_port, [], "onelink.test", ["onelink/1"]),
            ("h2", port, https, NAME, ["h2"])
        ], start=2):
            with contextlib.closing(Meter(target)) as meter:
                address = LOCAL, port_at(LOCAL)
                client = launch(mode+"_client", ["client", "--listen", f"{LOCAL}:{address[1]}",
                                "--server", f"{LOCAL}:{meter.address[1]}", "--transport", mode,
                                "--identity", root/"client", *flags], "client ready")
                with socket.create_connection(address, timeout=5) as sock:
                    exchange(sock, marker)
                    finish(sock)
                client.alive()
            expected["onelink_"+mode] = meter.check(domain, protocols, marker)
            require(echo.connections == count and echo.total == count*len(marker), "echo mismatch")
        service.alive()
        legacy.alive()
        result.update(target_connections=echo.connections, target_bytes=echo.total, ok=True)


def main():
    import h2
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--bin", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    exe = args.bin.resolve(strict=True)
    args.out.mkdir(parents=True, exist_ok=False)
    result = dict(ok=False, binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                  platform=platform.system(), network="IPv4 loopback", python=platform.python_version(),
                  h2=h2.__version__, openssl=ssl.OPENSSL_VERSION)
    try:
        with tempfile.TemporaryDirectory(dir=args.out.resolve()) as tmp:
            run(exe, Path(tmp), result)
    finally:
        text = json.dumps(result, indent=2)
        (args.out/"webcheck.json").write_text(text+"\n", encoding="utf8")
        print(text)


if __name__ == "__main__":
    main()
