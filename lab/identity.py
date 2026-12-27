"""Offline identity enrollment for OneLink. Python 3.11+, OpenSSL 3. See docs/Identity.md."""
import argparse
import base64
import getpass
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import warnings

from pki import openssl


SUBJECT = {"server": "onelink.test", "client": "OneLink client"}
LIMIT = 32 * 1024
RESERVED_TLDS = {"test", "local", "invalid", "localhost", "onion", "internal", "arpa", "example"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def server_name(role, https_name):
    """Only the signer supplies the DNS identity. Never use a requested CSR extension."""
    if https_name is None:
        return SUBJECT["server"] if role == "server" else None
    require(role == "server", "--https-name applies only to a server identity")
    require(https_name.isascii() and len(https_name) <= 253, "expected an ASCII DNS name")
    name = https_name.lower()
    labels = name.split(".")
    require(len(labels) >= 2 and not labels[-1].isdigit() and labels[-1] not in RESERVED_TLDS
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels),
            "expected a DNS name under your control, without a port, wildcard or trailing dot")
    return name


def metadata(path, *, directory=False, key=False):
    info = path.lstat()
    require(not (getattr(info, "st_file_attributes", 0) & 0x400), "reparse points not allowed")
    require((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode), "real directory or regular file required")
    if key:
        require(info.st_nlink == 1, "private key must have one link")
    if (directory or key) and os.name == "posix":
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                "use your own private directory (0700) and key file (0600)")
    return info


def trusted_parent(path):
    # Credential trees must live beneath a parent controlled by the operator.
    info = path.parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 0x400),
            "use a real, trusted parent directory")
    if os.name == "posix":
        require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022,
                "parent must not be writable by other users")


def public(path, *, csr=False):
    """Read a single PEM into a stable snapshot before checking any fingerprint."""
    metadata(path)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    label = b"CERTIFICATE REQUEST" if csr else b"CERTIFICATE"
    lines = data.strip().splitlines()
    require(len(data) <= LIMIT and len(lines) > 2 and
            lines[0] == b"-----BEGIN " + label + b"-----" and
            lines[-1] == b"-----END " + label + b"-----", "expected a single certificate or CSR")
    der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    require(der, "empty PEM file")
    return data, hashlib.sha256(der).hexdigest()


def match(actual, confirmed):
    require(actual == confirmed, "SHA-256 mismatch: check the fingerprint over a trusted channel")


def output(path, data):
    """Publish only complete, public files. Never overwrite an existing entry."""
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "new"
        staged.write_bytes(data)
        if os.name == "nt":
            staged.rename(path)  # Windows rename fails if destination exists.
        else:
            os.link(staged, path)


def password(new=False):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        text = getpass.getpass("Offline CA passphrase: ")
        require(16 <= len(text.encode()) <= 256 and not any(c in text for c in "\r\n\0"),
                "use a passphrase of 16 to 256 UTF-8 bytes")
        if new:
            require(text == getpass.getpass("Repeat passphrase: "), "passphrases differ")
    return text.encode() + b"\n"


class Enrollment:
    def __init__(self, tmp):
        self.work = Path(tmp)
        self.exe = str(Path(openssl()).resolve())
        self.config = self.work / "openssl.cnf"
        self.config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
        require(self.run("version").startswith(b"OpenSSL 3."), "OpenSSL 3 is required")

    def run(self, *args, stdin=b""):
        proc = subprocess.run([self.exe, *args], input=stdin, capture_output=True, timeout=30,
                              env={**os.environ, "OPENSSL_CONF": str(self.config)})
        require(proc.returncode == 0, f"OpenSSL {args[0]} failed. Check credentials, validity and role.")
        return proc.stdout

    def create(self, folder, role=None):
        trusted_parent(folder)
        folder.mkdir(mode=0o700)
        metadata(folder, directory=True)
        key = folder / "key.pem"
        options = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", key,
                   "-batch", "-new", "-sha256")
        if role is None:
            data = self.run("req", *options, "-x509", "-days", "730", "-passout", "stdin",
                            "-subj", "/CN=OneLink offline CA",
                            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                            "-addext", "subjectKeyIdentifier=hash", stdin=password(new=True))
            dest = folder / "ca.pem"
            require(key.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"),
                    "CA private key encryption required")
        else:
            data = self.run("req", *options, "-noenc", "-subj", "/CN=" + SUBJECT[role])
            dest = folder / "request.csr"
        key.chmod(0o600)
        metadata(key, key=True)
        output(dest, data)
        return public(dest, csr=role is not None)[1]

    def snapshot(self, path, name, *, csr=False):
        data, digest = public(path, csr=csr)
        copy = self.work / name
        copy.write_bytes(data)
        parsed = self.work / "parsed.der"
        self.run("req" if csr else "x509", "-in", copy, "-outform", "DER", "-out", parsed)
        require(hashlib.sha256(parsed.read_bytes()).hexdigest() == digest, "noncanonical input")
        return copy, digest

    def verify(self, role, ca, leaf, key=None, *, https_name=None, installed_server=False):
        opts = ()
        if role == "server":
            # OpenSSL hostname verification alone can also match wildcards, a CN or one of
            # many names. Require the exact single SAN issued by this enrollment tool.
            san = self.run("x509", "-in", leaf, "-noout", "-ext", "subjectAltName").strip().splitlines()
            require(len(san) == 2 and san[1].strip().startswith(b"DNS:"), "expected one server DNS SAN")
            actual = san[1].strip()[4:].decode("ascii")
            # Grant revalidates an already installed local identity, not a remote request.
            if installed_server and actual != SUBJECT["server"]:
                https_name = actual
            require(actual == server_name(role, https_name), "unexpected server DNS name")
            opts = ("-verify_hostname", actual)
        else:
            require(https_name is None, "--https-name applies only to a server identity")
        self.run("verify", "-trusted", ca, "-x509_strict", "-check_ss_sig", "-auth_level", "2",
                 "-verify_depth", "0", "-purpose", "ssl" + role, *opts, leaf)
        purpose = self.run("x509", "-in", leaf, "-noout", "-ext", "extendedKeyUsage")
        expected = b"TLS Web Server Authentication" if role == "server" else b"TLS Web Client Authentication"
        require(purpose.strip() and purpose.strip().splitlines()[-1].strip() == expected,
                "expected a single matching TLS role")
        require(b"CA:FALSE" in self.run("x509", "-in", leaf, "-noout", "-ext", "basicConstraints"),
                "end-entity certificate required")
        if key:
            metadata(key, key=True)
            self.run("pkey", "-in", key, "-check", "-noout")
            derived = self.run("pkey", "-in", key, "-pubout")
            expected_key = self.run("x509", "-in", leaf, "-noout", "-pubkey")
            require(derived.strip().splitlines() == expected_key.strip().splitlines(),
                    "certificate does not match local private key")

    def sign(self, args):
        require(1 <= args.days <= 90, "leaf lifetime must be 1 to 90 days")
        dns = server_name(args.role, args.https_name)
        trusted_parent(args.ca_dir)
        metadata(args.ca_dir, directory=True)
        key = args.ca_dir / "key.pem"
        metadata(key, key=True)
        with key.open("rb") as stream:
            require(stream.readline(80).strip() == b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
                    "expected encrypted offline CA key")
        ca, _ = self.snapshot(args.ca_dir / "ca.pem", "root.pem")
        self.run("x509", "-in", ca, "-noout", "-checkend", str(args.days * 86400))
        req, digest = self.snapshot(args.csr, "request.csr", csr=True)
        match(digest, args.confirm)
        subject = self.run("req", "-in", req, "-noout", "-verify", "-subject", "-nameopt", "RFC2253")
        names = [line.partition(b"=")[2].strip() for line in subject.splitlines() if line.startswith(b"subject=")]
        require(names == [("CN=" + SUBJECT[args.role]).encode()], "wrong CSR role")
        pub = self.run("req", "-in", req, "-noout", "-pubkey")
        details = self.run("pkey", "-pubin", "-pubcheck", "-text_pub", "-noout", stdin=pub)
        require(b"ASN1 OID: prime256v1" in details, "expected a P-256 enrollment request")
        ext = self.work / "leaf.cnf"
        names = f"subjectAltName=DNS:{dns}\n" if dns else ""
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       f"extendedKeyUsage={args.role}Auth\n{names}"
                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n", encoding="ascii")
        # Sign only the selected role. In particular, no extensions come from the CSR.
        leaf = self.work / "issued.pem"
        # The legacy CSR subject identifies the role. Do not carry its test name into HTTPS.
        subject = ("-subj", "/OU=server") if args.https_name is not None else ()
        self.run("x509", "-req", "-in", req, "-CA", ca, "-CAkey", key, "-passin", "stdin",
                 "-copy_extensions", "none", *subject, "-extfile", ext, "-sha256", "-days", str(args.days),
                 "-set_serial", str(secrets.randbits(159) or 1), "-out", leaf, stdin=password())
        self.verify(args.role, ca, leaf, https_name=args.https_name)
        output(args.out, leaf.read_bytes())
        return public(leaf)[1]

    def enroll(self, args):
        trusted_parent(args.directory)
        metadata(args.directory, directory=True)
        root = args.directory / "ca.pem"
        cert = args.directory / "cert.pem"
        installing = args.command == "install"
        ca, root_id = self.snapshot(args.root if installing else root, "ca.pem")
        if installing:
            match(root_id, args.confirm)
        leaf, digest = self.snapshot(args.cert if installing else cert, "cert.pem")
        self.verify(args.role, ca, leaf, args.directory / "key.pem", https_name=args.https_name)
        if installing:
            require(not os.path.lexists(root) and not os.path.lexists(cert), "identity already installed")
            output(root, ca.read_bytes())
            output(cert, leaf.read_bytes())
        print(self.run("x509", "-in", leaf, "-noout", "-enddate").decode().strip())
        return digest

    def permission(self, args):
        trusted_parent(args.allow)
        grant = args.command == "grant"
        if grant:
            trusted_parent(args.server_dir)
            metadata(args.server_dir, directory=True)
            ca, _ = self.snapshot(args.server_dir / "ca.pem", "root.pem")
            server, _ = self.snapshot(args.server_dir / "cert.pem", "server.pem")
            self.verify("server", ca, server, args.server_dir / "key.pem", installed_server=True)
            leaf, digest = self.snapshot(args.cert, "client.pem")
            match(digest, args.confirm)
            self.verify("client", ca, leaf)
            args.allow.mkdir(mode=0o700, exist_ok=True)
        metadata(args.allow, directory=True)
        entries = [p for p in args.allow.iterdir() if p.suffix == ".pem"]
        target = args.allow / (args.confirm + ".pem")
        require(not any(p.name in ("ca.pem", "cert.pem", "key.pem") for p in entries),
                "use a dedicated allow directory")
        copies = [entry for entry in entries if public(entry)[1] == args.confirm]
        if grant:
            require(not copies and len(entries) < 128, "already granted or allow directory full")
            output(target, leaf.read_bytes())
        else:
            require(copies == [target], "expected a single managed grant. Check for renamed or duplicate copies.")
            target.unlink()
        return args.confirm


def fingerprint(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected 64 hex digits from a trusted channel")
    return value.lower()


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    specs = {
        "ca": ("directory",),
        "request": ("role", "directory"),
        "sign": ("role", "ca_dir", "csr", "out"),
        "install": ("role", "directory", "root", "cert"),
        "check": ("role", "directory"),
        "grant": ("server_dir", "allow", "cert"),
        "revoke": ("allow",),
    }
    for name, fields in specs.items():
        sub = commands.add_parser(name, allow_abbrev=False)
        for field in fields:
            if field == "role":
                sub.add_argument("role", choices=SUBJECT)
            else:
                sub.add_argument(field, type=lambda x: Path(x).absolute())
        if name == "sign":
            sub.add_argument("--days", type=int, default=30)
        if name in ("sign", "install", "check"):
            sub.add_argument("--https-name", help="server only: DNS name you control for personal HTTPS")
        if name in ("sign", "install", "grant", "revoke"):
            sub.add_argument("--confirm", type=fingerprint, required=True,
                             help="SHA-256 of CSR (sign), root certificate (install) or client leaf (grant/revoke)")
    args = parser.parse_args(argv)
    if os.name == "nt":
        print("Use private Windows ACLs for all credential and allow directories.", file=sys.stderr)
    with tempfile.TemporaryDirectory() as tmp:
        tool = Enrollment(tmp)
        if args.command in ("ca", "request"):
            value = tool.create(args.directory, getattr(args, "role", None))
        elif args.command == "sign":
            value = tool.sign(args)
        elif args.command in ("install", "check"):
            value = tool.enroll(args)
        else:
            value = tool.permission(args)
    print(f"{args.command} sha256={value}")
    return value


if __name__ == "__main__":
    try:
        cli()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, getpass.GetPassWarning, EOFError) as exc:
        reason = type(exc).__name__ if isinstance(exc, (OSError, subprocess.SubprocessError)) else str(exc)
        sys.exit("Enrollment failed: " + reason)
