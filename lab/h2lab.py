"""Local-only HTTP/2 regression cases using the existing listener and echo service."""
import re
import socket

from run import clock, exchange, finish, millis, receive, require


def _connections(client):
    # The client process may have exited by the time interrupt() returns.
    log = client.log.read_text(encoding="utf-8", errors="replace").lower()
    require("retrying authenticated alternative" not in log, "unexpected fallback attempt")
    return re.findall(r"connected path=(\w+) epoch=(\d+)\b", log)


def recovery_case(row, lab, revoked):
    from recovery import interrupt
    interrupt(row, lab, "h2", 2, "revoke" if revoked else None)
    events = _connections(lab.active)
    row["client_epochs"] = events
    expected = [("h2", "0")] if revoked else [("h2", "0"), ("h2", "1")]
    require(events == expected, "unexpected transport or recovery epoch")
    if revoked:
        require(row["observation"] == "reset" and row["bytes_at_target"] == 4,
                "revoked recovery did not fail closed")


def revoke(row, lab):
    from access import interruption
    src = lab.root / "allow/client.pem"
    removed = lab.root / "h2-removed.pem"
    before = lab.echo.connections, lab.echo.total
    warm, keep, after = b"client active", b"backup active", b"backup still here"
    try:
        with lab.connect("h2_retiring", "h2") as first:
            first_client = lab.active
            exchange(first, warm)
            lab.check_path("h2")
            with lab.connect("h2_continuous", "h2", "backup") as second:
                backup = lab.active
                exchange(second, keep)
                lab.check_path("h2")
                start = clock()
                src.replace(removed)
                row["disconnect_ms"] = interruption(first, start)
                first_client.alive()
                require(_connections(first_client) == [("h2", "0")], "revoked client migrated")
                lab.refused(row.setdefault("reconnect", {"case": "h2_revoked_reconnect"}),
                            "client", "h2")
                exchange(second, after)
                finish(second)
                require(_connections(backup) == [("h2", "0")], "backup connection replaced")
                row["backup_continuous"] = True
    finally:
        if removed.exists():
            removed.replace(src)
        row.update(target_connections=lab.echo.connections-before[0],
                   bytes_at_target=lab.echo.total-before[1])
    require(row["target_connections"] == 2 and row["bytes_at_target"] == len(warm+keep+after),
            "access after revocation or disrupted backup")


def reject(row, lab, legacy):
    """Refuse a protocol mismatch or an unverified DNS name, even with a valid CA."""
    params = ({"endpoint": lab.legacy_server} if legacy else {"https_name": "wrong.lab.test"})
    targets = (lab.echo, lab.legacy_echo)
    before = [(t.connections, t.total) for t in targets]
    lab.service.alive()
    lab.legacy_service.alive()
    with lab.connect(row["case"], "h2", **params) as app:
        app.settimeout(6)
        start = clock()
        try:
            app.sendall(b"must never reach either echo service")
            data = app.recv(1)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            row.update(observation="reset", elapsed_ms=millis(start))
        else:
            raise AssertionError("unexpected response" if data else "uncertain outcome reported as EOF")
        lab.active.alive()
        require(not _connections(lab.active), "unexpected transport established")
        row["retry"] = False
    lab.service.alive()
    lab.legacy_service.alive()
    row.update(target_connections=sum(t.connections-n for t, (n, _) in zip(targets, before)),
               bytes_at_target=sum(t.total-size for t, (_, size) in zip(targets, before)))
    require(row["target_connections"] == 0 and row["bytes_at_target"] == 0,
            "rejected connection reached a target")


def half_close(row, lab):
    """Exercise a bare FIN and delayed final replies across HTTP/2 flow-control windows."""
    samples = row["samples"] = []
    for i, size in enumerate((0, 1, 131073)):
        before = lab.echo.connections, lab.echo.total
        payload = (bytes(range(256)) * (size // 256 + 1))[:size]
        device = "backup" if i == 1 else "client"
        with lab.connect(f"h2_fin_{i}", "h2", device) as app:
            lab.echo.held.clear()
            lab.echo.release.clear()
            try:
                app.sendall(payload)
                app.shutdown(socket.SHUT_WR)
                if size:
                    require(lab.echo.held.wait(8), "target has not received the pending request")
            finally:
                lab.echo.release.set()
            receive(app, payload)
            require(app.recv(1) == b"", "expected an ordered FIN")
            lab.check_path("h2")
            require(_connections(lab.active) == [("h2", "0")], "unexpected handover")
            sample = dict(payload_bytes=size, bytes_at_target=lab.echo.total-before[1],
                          target_connections=lab.echo.connections-before[0], fin_received=True)
            samples.append(sample)
            require(sample["target_connections"] == 1 and sample["bytes_at_target"] == size,
                    "half-close delivery mismatch")


def run_h2(args, root, net, run, lab):
    run("h2_recovery_2s", recovery_case, lab, False)
    run("h2_recovery_revoked", recovery_case, lab, True)
    run("h2_revocation", revoke, lab)
    run("h2_no_fallback", reject, lab, True)
    run("h2_wrong_name", reject, lab, False)
    run("h2_half_close", half_close, lab)
