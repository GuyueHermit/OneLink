"""Controlled rotation, rejection and recovery of a local device permit set."""
import contextlib
import socket

from run import clock, exchange, finish, millis, require


def interruption(sock, start):
    sock.settimeout(4.0)
    try:
        data = sock.recv(1)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return millis(start)
    raise AssertionError("revocation reported normal EOF" if not data else "unexpected post-revoke data")


def rotate(record, lab):
    """Allow another CA-valid key, retire the first, keep the backup stream open."""
    root = lab.root
    old = root / "allow/client.pem"
    original = old.read_bytes()
    stage = root / "next-device.tmp"
    before = lab.echo.connections
    try:
        with lab.connect("old_key", "tcp") as old_sock, lab.connect("unchanged", "quic", "backup") as backup:
            exchange(old_sock, b"old")
            exchange(backup, b"keep")
            stage.write_bytes((root / "denied/cert.pem").read_bytes())
            start = clock()
            stage.replace(old)
            record["disconnect_ms"] = interruption(old_sock, start)
            lab.refused(record.setdefault("retired", {"case":"retired_key"}), "client", "tcp")
            with lab.connect("new_key", "quic", "denied") as new_sock:
                exchange(new_sock, b"replacement")
                finish(new_sock)
            exchange(backup, b"survived")
            finish(backup)
            record.update(backup_continuous=True, new_key_accepted=True,
                          target_connections=lab.echo.connections-before)
            require(record["target_connections"]==3, "rotation disturbed an unrelated session")
    finally:
        stage.write_bytes(original)
        stage.replace(old)


def broken(record, lab):
    """A malformed file must suspend service; no last-good authorization fallback."""
    bad = lab.root / "allow/partial.pem"
    before = lab.echo.connections
    try:
        with lab.connect("original_policy", "tcp") as sock:
            exchange(sock, b"probe")
            start = clock()
            bad.write_bytes(b"not a PEM file")
            record["disconnect_ms"] = interruption(sock, start)
            lab.refused(record.setdefault("recheck", {"case":"bad_policy"}), "backup", "tcp")
            require(lab.echo.connections == before + 1, "accepted a client under bad policy")
    finally:
        bad.unlink(missing_ok=True)
    with lab.connect("restored_policy", "tcp") as sock:
        exchange(sock,b"restored")
        finish(sock)
        lab.service.alive()
        record.update(recovered=True, target_connections=lab.echo.connections-before)
        require(record["target_connections"] == 2, "unexpected restore state")


def run_access(args, root, net, run, lab):
    run("access_rotation", rotate, lab)
    run("access_malformed", broken, lab)
