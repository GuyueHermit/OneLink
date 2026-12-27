"""Offline enrollment tests. Pass --bin for an additional live loopback run."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import secrets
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

    def issue(self, role):
        folder = self.root / role
        cert = self.root / (role + ".pem")
        csr = command("request", role, folder)
        digest = command("sign", role, self.ca, folder / "request.csr", cert, "--confirm", csr)
        self.assertEqual(digest, command("install", role, folder, self.ca / "ca.pem", cert, "--confirm", self.pin))
        self.assertEqual(digest, command("check", role, folder))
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
