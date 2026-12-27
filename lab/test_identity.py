"""Offline enrollment tests. Pass --bin for an additional live loopback run."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import io
import os
from pathlib import Path
import secrets
import socket
import ssl
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import identity
import pki
from run import Lab, Network, exchange, finish


BINARY = None


def command(*args):
    with contextlib.redirect_stdout(io.StringIO()):
        return identity.cli([str(a) for a in args])


class DiscoveryTests(unittest.TestCase):
    def test_dns_name_policy(self):
        longest = ".".join(["a" * 63] * 3 + ["b" * 61])
        self.assertEqual(len(longest), 253)
        self.assertEqual(identity.server_name("server", longest), longest)
        self.assertEqual(identity.server_name("server", "1.Web-2.Example.ORG"), "1.web-2.example.org")
        self.assertEqual(identity.server_name("server", None), "onelink.test")
        self.assertIsNone(identity.server_name("client", None))
        for invalid in ["", "localhost", "onelink.test", "x.LOCAL", "x.invalid", "x.localhost", "x.onion",
                        "x.internal", "x.arpa", "x.example", ".org", "a..org", "a.org.", "127.0.0.1", "::1",
                        "a.123", "a.0", "a_b.org", "-a.org", "a-.org", "*.a.org", "a.org:443", " a.org",
                        "a.org ", "a.org,DNS:b.org", "a.org\nkeyUsage=keyCertSign", "a.co\x00m", "K.org",
                        "a" * 64 + ".org", longest + "b"]:
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                identity.server_name("server", invalid)

    def test_skip_unrelated_major_version(self):
        with tempfile.TemporaryDirectory() as work:
            paths = [Path(work) / name for name in ("first", "second")]
            name = "openssl.exe" if os.name == "nt" else "openssl"
            for path in paths:
                path.mkdir()
                (path / name).touch()
            versions = [SimpleNamespace(returncode=0, stdout=v)
                        for v in (b"OpenSSL 4.0.0", b"OpenSSL 3.6.0")]
            with patch.dict(os.environ, {"ProgramFiles": work}), patch("os.get_exec_path", return_value=list(map(str, paths))), \
                    patch("subprocess.run", side_effect=versions):
                self.assertEqual(pki.openssl(), str((paths[1] / name).resolve()))


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ca = self.root / "authority"
        self.allow = self.root / "allow"
        self.server = self.root / "server"
        self.client = self.root / "client"
        self.pem = self.root / "client.pem"
        prompt = patch("getpass.getpass", return_value=secrets.token_hex(20))
        prompt.start()
        self.addCleanup(prompt.stop)
        self.pin = command("ca", self.ca)

    def issue(self, role, *flags):
        folder = self.root / role
        cert = self.root / (role + ".pem")
        csr = command("request", role, folder)
        digest = command("sign", role, self.ca, folder / "request.csr", cert, "--confirm", csr, *flags)
        installed = command("install", role, folder, self.ca / "ca.pem", cert, "--confirm", self.pin, *flags)
        self.assertEqual(digest, installed)
        self.assertEqual(digest, command("check", role, folder, *flags))
        return digest

    def test_enrollment_and_permissions(self):
        self.issue("server")
        client_id = self.issue("client")
        self.assertTrue((self.ca / "key.pem").read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        if os.name == "posix":
            for d in (self.ca, self.server, self.client):
                self.assertEqual(d.stat().st_mode & 0o777, 0o700)
                self.assertEqual((d / "key.pem").stat().st_mode & 0o777, 0o600)
        command("grant", self.server, self.allow, self.pem, "--confirm", client_id)
        self.assertEqual((self.allow / (client_id + ".pem")).read_bytes(), self.pem.read_bytes())
        with self.assertRaises(ValueError):
            command("grant", self.server, self.allow, self.pem, "--confirm", client_id)
        other = self.allow / "other.pem"
        other.write_bytes(self.pem.read_bytes())
        with self.assertRaises(ValueError):
            command("revoke", self.allow, "--confirm", client_id)
        other.unlink()
        command("revoke", self.allow, "--confirm", client_id)
        self.assertEqual(list(self.allow.iterdir()), [])

    def test_https_enrollment(self):
        command("request", "server", self.server)
        csr, cert = self.server / "request.csr", self.root / "server.pem"
        # The applicant cannot choose extra subject alternative names.
        tool = identity.Enrollment(self.root)
        tool.run("req", "-new", "-key", self.server / "key.pem", "-subj", "/CN=onelink.test",
                 "-addext", "subjectAltName=DNS:unapproved.example.org", "-out", csr)
        pin = identity.public(csr, csr=True)[1]
        sign = ("sign", "server", self.ca, csr, cert, "--confirm", pin)
        with self.assertRaises(ValueError):
            command(*sign, "--https-name", "a.org,DNS:b.org")
        self.assertFalse(cert.exists())
        dns = "service.example.org"
        digest = command(*sign, "--https-name", dns.upper())
        san = tool.run("x509", "-in", cert, "-noout", "-ext", "subjectAltName").strip().splitlines()
        self.assertEqual(len(san), 2)
        self.assertEqual(san[1].strip(), b"DNS:service.example.org")
        self.assertNotIn(b"onelink.test", tool.run("x509", "-in", cert, "-noout", "-subject"))
        install = ("install", "server", self.server, self.ca / "ca.pem", cert, "--confirm", self.pin)
        for bad in ((), ("--https-name", "unapproved.example.org")):
            with self.assertRaises(ValueError):
                command(*install, *bad)
        self.assertFalse((self.server / "ca.pem").exists())
        self.assertEqual(command(*install, "--https-name", dns), digest)
        self.assertEqual(command("check", "server", self.server, "--https-name", dns.upper()), digest)
        with self.assertRaises(ValueError):
            command("check", "server", self.server)
        client_id = self.issue("client")
        command("grant", self.server, self.allow, self.pem, "--confirm", client_id)
        command("revoke", self.allow, "--confirm", client_id)

    def test_no_https_name_for_client(self):
        csr = command("request", "client", self.client)
        sign = ("sign", "client", self.ca, self.client / "request.csr", self.pem, "--confirm", csr)
        install = ("install", "client", self.client, self.ca / "ca.pem", self.pem, "--confirm", self.pin)
        for args in (sign, install, ("check", "client", self.client)):
            with self.assertRaisesRegex(ValueError, "only to a server"):
                command(*args, "--https-name", "service.example.org")
            command(*args)

    def test_https_mtls_on_loopback(self):
        # The DNS value is only SNI and a certificate reference. Never resolve it.
        dns = "service.example.org"
        server_id = self.issue("server", "--https-name", dns)
        client_id = self.issue("client")
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        for ctx, folder in ((server, self.server), (client, self.client)):
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=folder / "ca.pem")
            ctx.load_cert_chain(folder / "cert.pem", folder / "key.pem")
            ctx.set_alpn_protocols(["h2"])
        server.num_tickets = 0
        client.hostname_checks_common_name = False

        def accept():
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                with server.wrap_socket(conn, server_side=True) as tls:
                    digest = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    return tls.version(), tls.selected_alpn_protocol(), digest

        with socket.socket(socket.AF_INET) as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            peer = pool.submit(accept)
            with socket.create_connection(listener.getsockname(), timeout=5) as raw, \
                    client.wrap_socket(raw, server_hostname=dns) as tls:
                self.assertEqual(tls.getpeercert()["subjectAltName"], (("DNS", dns),))
                self.assertEqual(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(), server_id)
                self.assertEqual(peer.result(timeout=6), ("TLSv1.3", "h2", client_id))
            peer = pool.submit(accept)
            with socket.create_connection(listener.getsockname(), timeout=5) as raw, \
                    self.assertRaises(ssl.SSLCertVerificationError):
                client.wrap_socket(raw, server_hostname="onelink.test").close()
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                peer.result(timeout=6)

    def check_wrong_server_name(self, paths, *server_flags):
        # The lab listener deliberately accepts a mismatched cert so the real
        # client must reject it before opening even a single backend socket.
        if not BINARY:
            self.skipTest("pass --bin to run integration")
        self.issue("server", *server_flags)
        digest = self.issue("client")
        command("grant", self.server, self.allow, self.pem, "--confirm", digest)
        with contextlib.ExitStack() as cleanup:
            net = Network(False)
            cleanup.callback(net.close)
            lab = Lab(SimpleNamespace(bin=BINARY), self.root, net, cleanup, https="h2" in paths)
            for path in paths:
                lab.refused({"case": "wrong_san_" + path}, "client", path)
            self.assertEqual(lab.echo.connections, 0)

    def test_live_https_identity_rejects_native_client(self):
        self.check_wrong_server_name(("tcp", "quic"), "--https-name", "service.example.org")

    def test_live_native_identity_rejects_https_client(self):
        self.check_wrong_server_name(("h2",))

    def test_unapproved_request_and_wrong_role(self):
        digest = command("request", "client", self.client)
        csr = self.client / "request.csr"
        for role, pin in (("server", digest), ("client", "0" * 64)):
            with self.assertRaises(ValueError):
                command("sign", role, self.ca, csr, self.pem, "--confirm", pin)
        with self.assertRaises(ValueError):
            command("sign", "client", self.ca, csr, self.pem, "--days", "91", "--confirm", digest)
        self.assertFalse(self.pem.exists())

    def test_wrong_root_wrong_key_and_overwrite(self):
        self.issue("client")
        fresh = self.root / "fresh"
        command("request", "client", fresh)
        for pin in ("0" * 64, self.pin):
            with self.assertRaises(ValueError):
                command("install", "client", fresh, self.ca / "ca.pem", self.pem, "--confirm", pin)
        self.assertFalse((fresh / "ca.pem").exists())
        other = self.root / "other"
        other_pin = command("ca", other)
        with self.assertRaises(ValueError):
            command("install", "client", fresh, other / "ca.pem", self.pem, "--confirm", other_pin)
        with self.assertRaises(FileExistsError):
            command("request", "client", self.client)
        with self.assertRaises(ValueError):
            command("install", "client", self.client, self.ca / "ca.pem", self.pem, "--confirm", self.pin)

    def test_grant_requires_approved_client(self):
        server_id = self.issue("server")
        self.issue("client")
        with self.assertRaises(ValueError):
            command("grant", self.server, self.allow, self.server / "cert.pem", "--confirm", server_id)
        with self.assertRaises(ValueError):
            command("grant", self.server, self.allow, self.pem, "--confirm", server_id)
        self.pem.write_bytes(self.pem.read_bytes() * 2)
        with self.assertRaises(ValueError):
            command("grant", self.server, self.allow, self.pem, "--confirm", server_id)
        self.assertFalse(self.allow.exists())

    @unittest.skipUnless(os.name == "posix", "Unix mode and link checks")
    def test_unsafe_key(self):
        self.issue("client")
        key = self.client / "key.pem"
        key.chmod(0o644)
        with self.assertRaises(ValueError):
            command("check", "client", self.client)
        key.chmod(0o600)
        os.link(key, self.root / "extra")
        with self.assertRaises(ValueError):
            command("check", "client", self.client)

    def test_live_grant(self):
        if not BINARY:
            self.skipTest("pass --bin to run integration")
        self.issue("server")
        digest = self.issue("client")
        command("grant", self.server, self.allow, self.pem, "--confirm", digest)
        with contextlib.ExitStack() as cleanup:
            net = Network(False)
            cleanup.callback(net.close)
            lab = Lab(SimpleNamespace(bin=BINARY), self.root, net, cleanup)
            with lab.connect("tcp", "tcp") as peer:
                exchange(peer, secrets.token_bytes(16384))
                finish(peer)
            with lab.connect("quic", "quic") as peer:
                exchange(peer, b"active")
                command("revoke", self.allow, "--confirm", digest)
                peer.settimeout(5)
                try:
                    self.assertEqual(peer.recv(1), b"")
                except (ConnectionResetError, ConnectionAbortedError):
                    pass
            lab.refused({"case": "revoked_enrollment"}, "client", "tcp")
            command("grant", self.server, self.allow, self.pem, "--confirm", digest)
            with lab.connect("reissued", "tcp") as peer:
                exchange(peer, b"reissued")
                finish(peer)
            self.assertEqual(lab.echo.connections, 3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path)
    args = parser.parse_args()
    if args.bin:
        BINARY = args.bin.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
