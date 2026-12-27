"""Optional baseline for the offline Linux guest only.

Put the verified upstream release asset next to onelink in the disposable
payload. Never include the asset or generated credentials in a distribution.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile

from run import Echo, Lab, LOCAL, Process, clock, port_at, require, wait

RELEASE = "app/v2.14.1"
BINARY = Path("hysteria-linux-amd64")
URL = "https://github.com/HyNetworks/hysteria/releases/download/" + RELEASE + "/" + BINARY.name
SHA256 = "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"


class HysteriaLab(Lab):
    """Use Lab.benchmark unchanged, replacing only the carrier under test."""

    def __init__(self, args, root, net, cleanup):
        require(sys.platform == "linux" and args.vm and os.getenv("ONELINK_ISOLATED") == "1",
                "requires offline lab VM")
        require(net.ns and net.server == "10.203.0.1"
                and set(os.listdir("/sys/class/net")) == {"lo", "olv0"},
                "requires isolated VM with private veth only")
        with BINARY.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA256,
                    "unexpected Hysteria release asset")
        self.args, self.net = args, net
        self.echo = getattr(args, "target_factory", Echo)(LOCAL)
        cleanup.callback(self.echo.close)
        self.tmp = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=root)))
        self.endpoint = f"{net.server}:{port_at(net.server)}"
        self.secret = secrets.token_hex(32)
        self.server = self.spawn("server", {
            "listen": self.endpoint,
            "tls": {"cert": str(root / "server/cert.pem"), "key": str(root / "server/key.pem"),
                    "clientCA": str(root / "server/ca.pem"), "sniGuard": "strict"},
            "auth": {"type": "password", "password": self.secret},
            "disableUDP": True,
            "acl": {"inline": [f"direct({LOCAL}, tcp/{self.echo.port})", "reject(all)"]},
        })
        cleanup.callback(self.server.close)
        wait(lambda: "server up" in self.server.events(), "Hysteria server not ready")

    def spawn(self, role, config):
        conf = self.tmp / (role + ".json")
        conf.write_text(json.dumps(config), encoding="utf-8")
        conf.chmod(0o600)
        # Keep credentials and process logs under a private disposable subdirectory.
        prefix = self.net.child if role == "client" else []
        return Process("hy-" + role, [*prefix, "env", "QUIC_GO_DISABLE_GSO=true",
                       "HYSTERIA_DISABLE_UPDATE_CHECK=1", str(BINARY.resolve()), role,
                       "-c", str(conf)], self.tmp)

    @contextlib.contextmanager
    def connect(self, label, path):
        root = self.tmp.parent
        with self.net.client_net():
            port = port_at(LOCAL)
        self.client = self.spawn("client", {
            "server": self.endpoint, "auth": self.secret, "lazy": True, "fastOpen": False,
            "tls": {"ca": str(root / "client/ca.pem"), "sni": "onelink.test",
                    "clientCertificate": str(root / "client/cert.pem"),
                    "clientKey": str(root / "client/key.pem"), "insecure": False},
            "tcpForwarding": [{"listen": f"{LOCAL}:{port}", "remote": f"{LOCAL}:{self.echo.port}"}],
        })

        def start():
            self.client.alive()
            try:
                with self.net.client_net():
                    self.connect_started = clock()
                    return socket.create_connection((LOCAL, port), timeout=1)
            except ConnectionRefusedError:
                return False

        try:
            with wait(start, "Hysteria client not ready") as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(25)
                yield sock
        finally:
            self.client.close()

    def check_path(self, path):
        self.server.alive()
        self.client.alive()

    def measure(self, record, impaired):
        record.update(release=RELEASE, sha256=SHA256, url=URL,
                      quic_go_disable_gso=True, mode="mTLS, password, one TCP forward, lazy connect")
        self.benchmark(record, "hysteria2", impaired)


def run_hysteria(args, root, net, run):
    with contextlib.ExitStack() as cleanup:
        lab = HysteriaLab(args, root, net, cleanup)
        run("clean_hysteria2", lab.measure, False)
        if net.details["netem"].startswith("client veth"):
            run("loss5_hysteria2", lab.measure, True)
