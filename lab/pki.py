"""Issue disposable mTLS identities for the offline OneLink lab. Uses OpenSSL 3."""
import os
from pathlib import Path
import shutil
import subprocess


def openssl():
    # Keep a bundled, different major version from shadowing OpenSSL 3.
    # Probe only explicit installations and the operator's executable PATH.
    candidates = []
    if os.name == "nt":
        base = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        candidates.extend(base / name / "bin" / "openssl.exe" for name in
                          ("OpenSSL-Win64", "OpenSSL", "Git/ucrt64", "Git/mingw64"))
    for part in os.get_exec_path():
        if not part or not Path(part).is_absolute() or Path(part).resolve() == Path.cwd().resolve():
            continue
        binary = Path(part) / ("openssl.exe" if os.name == "nt" else "openssl")
        if binary.is_file():
            candidates.append(binary)
    for p in dict.fromkeys(candidates):
        if not p.is_file():
            continue
        try:
            result = subprocess.run([str(p.resolve()), "version"], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=6,
                                    env={**os.environ, "OPENSSL_CONF": os.devnull})
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0 and result.stdout.startswith(b"OpenSSL 3."):
            return str(p.resolve())
    raise RuntimeError("OpenSSL 3 is required. Check the installation and executable PATH.")


def issue(root, *, days=2, service=False):
    """Create in an empty, private temporary directory. Never use for deployment."""
    if type(days) is not int or not 1 <= days <= 10:
        raise ValueError("expected 1–10 days for disposable lab identities")
    root = Path(root).resolve()
    if any(root.iterdir()):
        raise ValueError("lab PKI requires an empty directory")
    binary = openssl()
    config = root / "req.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")

    def call(*args):
        r = subprocess.run([binary, *args], cwd=root, capture_output=True, timeout=30,
                           env={**os.environ, "OPENSSL_CONF": str(config)})
        if r.returncode:
            raise RuntimeError("OpenSSL %s failed: %s" % (args[0], r.stderr.decode(errors="replace")[-600:]))

    def req(name, subject, *extra):
        call("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-noenc", "-keyout", name + "/key.pem", "-sha256", "-subj", "/CN=" + subject, *extra)
        (root / name / "key.pem").chmod(0o600)

    for ca in ("ca", "other-ca"):
        (root / ca).mkdir(mode=0o700)
        req(ca, "OneLink disposable " + ca, "-x509", "-days", str(days), "-out", ca + "/cert.pem",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
    for serial, name in enumerate(("server", "client", "denied", "backup"), start=1):
        (root / name).mkdir(mode=0o700)
        role = "serverAuth" if name == "server" else "clientAuth"
        subject = "onelink.test" if name == "server" else name + ".lab.test"
        san = subject + (",DNS:relay.lab.test" if name=="server" else "")
        if service and name == "server":
            subject = san = "service.example.org"
        ext = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
               f"extendedKeyUsage={role}\nsubjectAltName=DNS:{san}\n"
               "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        (root / "ext.cnf").write_text(ext, encoding="ascii")
        req(name, subject, "-out", "req.csr")
        call("x509", "-req", "-in", "req.csr", "-CA", "ca/cert.pem", "-CAkey", "ca/key.pem",
             "-set_serial", str(serial), "-days", str(days), "-sha256", "-extfile", "ext.cnf",
             "-out", name + "/cert.pem")
        shutil.copyfile(root / "ca/cert.pem", root / name / "ca.pem")
    # Same authorised leaf, unrelated trust root: this device must reject the real server.
    shutil.copytree(root / "client", root / "untrusted")
    shutil.copyfile(root / "other-ca/cert.pem", root / "untrusted/ca.pem")
    (root / "allow").mkdir(mode=0o700)
    for name in ("client", "backup"):
        shutil.copyfile(root / name / "cert.pem", root / "allow" / (name + ".pem"))
    for ca in ("ca", "other-ca"):
        (root / ca / "key.pem").unlink()
