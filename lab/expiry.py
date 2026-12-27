"""Exercise both certificate directions on busy, already authenticated links.
Optional test dependency: cryptography >= 42. Uses no external network or clock changes.
"""
import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from run import Lab, Network, port_at, require, LOCAL
from datagrams import UdpLab

def make_pki(root, short):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expiry = now + timedelta(seconds=12)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    def name(subject):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    ca_name = name("OneLink ephemeral QA")
    def issue(subject, key, days, role=None):
        cert = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(ca_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=days) if days else expiry)
                .add_extension(x509.BasicConstraints(ca=role is None, path_length=None), critical=True))
        if role:
            cert = cert.add_extension(x509.ExtendedKeyUsage([role]), critical=False)
        if role == ExtendedKeyUsageOID.SERVER_AUTH:
            cert = cert.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("onelink.test"), x509.DNSName("relay.lab.test")]), critical=False)
        return cert.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    ca = issue("OneLink ephemeral QA", ca_key, 1)
    (root/"allow").mkdir(mode=0o700)
    for n in ("server", "client", "backup"):
        d = root/n
        d.mkdir(mode=0o700)
        key = ec.generate_private_key(ec.SECP256R1())
        role = ExtendedKeyUsageOID.SERVER_AUTH if n=="server" else ExtendedKeyUsageOID.CLIENT_AUTH
        cert = issue(n, key, int(n!=short), role)
        (d/"ca.pem").write_bytes(ca)
        (d/"cert.pem").write_bytes(cert)
        with os.fdopen(os.open(d/"key.pem", os.O_EXCL|os.O_CREAT|os.O_WRONLY, 0o600), "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        if n!="server":
            (root/"allow"/(n+".pem")).write_bytes(cert)
    return expiry.timestamp()

def check_files(exe):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        make_pki(root,None)
        ident=root/"server"
        key=ident/"key.pem"
        allow=root/"allow"
        cmd=[exe,"server","--listen",f"{LOCAL}:{port_at(LOCAL)}","--target",f"{LOCAL}:{port_at(LOCAL)}",
             "--identity",ident,"--allow",allow]
        result=[]
        def deny(label,fragment):
            p=subprocess.run(cmd,capture_output=True,timeout=3)
            require(p.returncode and fragment in p.stderr, "unexpected credential check: "+label)
            result.append(label)
        if os.name=="posix":
            for path,bits,label in [(key,0o644,"readable-key"), (ident/"ca.pem",0o666,"writable-ca"),
                         (ident/"cert.pem",0o666,"writable-leaf"),(ident,0o770,"writable-identity"),
                         (allow,0o777,"writable-policy"),(allow/"client.pem",0o664,"writable-grant")]:
                current=path.stat().st_mode
                path.chmod(bits)
                deny(label,b"owner-only" if path==key else b"writable")
                path.chmod(current)
            os.link(key,root/"linked")
            deny("hardlinked-key",b"single link")
            (root/"linked").unlink()
            key.rename(root/"real-key")
            key.symlink_to(root/"real-key")
            deny("symlink-key",b"regular file")
            key.unlink()
            (root/"real-key").rename(key)
        key.write_bytes(key.read_bytes()*2)
        deny("duplicate-key",b"multiple keys")
        key.write_bytes(bytes(256*1024+1))
        deny("oversize-key",b"file size")
        return result

def test(exe, short):
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as cleanup:
        root=Path(temp)
        end=make_pki(root,short)
        net=Network(False)
        cleanup.callback(net.close)
        args=SimpleNamespace(bin=exe)
        streams={}
        servers={}
        for mode in ("tcp","quic","h2","udp"):
            if mode=="udp":
                server=UdpLab(args,root,net,cleanup)
                channel=server.client("busy-"+mode)
            else:
                server=Lab(args,root,net,cleanup,https=mode=="h2")
                channel=server.connect("busy-"+mode,mode)
            streams[mode]=cleanup.enter_context(channel)
            streams[mode].settimeout(0.38)
            servers[mode]=server
        require(time.time()<end-7,"startup too slow, increase setup time")
        counts=dict.fromkeys(streams,0)
        ended={}
        # rustls uses whole seconds. A notAfter timestamp is inclusive.
        while time.time()<end+8 and len(ended)<4:
            for mode,s in streams.items():
                if mode in ended:
                    continue
                block=os.urandom(48)
                started=time.time()
                try:
                    s.sendall(block)
                    got=s.recv(256)
                except (TimeoutError, ConnectionError):
                    got=b""
                if not got:
                    require(started>=end and counts[mode]>=30,"loss before expiry: "+mode)
                    ended[mode]=round(time.time()-end,3)
                else:
                    require(got==block and started<=end+6.6,"corruption or late delivery")
                    counts[mode]+=1
            time.sleep(.08)
        require(len(ended)==4,"active link survived expiry")
        # Reject another application packet after expiry. Verify at the backend too.
        def delivered(k):
            return len(servers[k].echo.events) if k=="udp" else servers[k].echo.total
        before={k:delivered(k) for k in streams}
        for k,s in streams.items():
            try:
                s.sendall(os.urandom(48))
                require(s.recv(256)==b"", "expired session returned new data")
            except (TimeoutError,ConnectionError):
                pass
            require(delivered(k)==before[k],"expired link reached backend")
            if k!="udp":
                servers[k].service.alive()
                servers[k].active.alive()
                require(servers[k].echo.connections==1,"reopened backend")
        return dict(expired=short,verified_echoes=counts,first_missing_s_after_notAfter=ended,
                    late_backend_deliveries=0)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--bin",type=Path,required=True)
    ap.add_argument("--out",type=Path)
    opts=ap.parse_args()
    exe=opts.bin.resolve(strict=True)
    result=dict(sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),permissions=check_files(exe),cases=[])
    print("PASS credential files",result["permissions"],flush=True)
    for side in ("client","server"):
        case=test(exe,side)
        print("PASS",case,flush=True)
        result["cases"].append(case)
    if opts.out:
        opts.out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")

if __name__=="__main__":
    main()
