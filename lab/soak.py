"""One continuous authenticated loopback stream. No external endpoints or persistent keys."""
import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import sys
import tempfile
import time

from pki import issue
from run import Lab, Network, clock, exchange, finish, receive, request_switch, require, wait

MIB = 1 << 20
CHUNK = 64 * 1024


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rss(process):
    process.alive()
    pid = process.child.pid
    if sys.platform.startswith("linux"):
        # Resident pages of this child only. VmRSS can be approximate.
        pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    import psutil
    return psutil.Process(pid).memory_info().rss


def checkpoint(out, state):
    temp = out / "summary.tmp"
    with temp.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    request_switch(temp, out / "summary.json")


def sample(args, state, lab, started):
    current = dict(elapsed_s=round(clock() - started, 3), switches=state["switches"],
                   echoes=state["echoes"], verified_bytes=state["verified_bytes"],
                   backend_connections=lab.echo.connections, backend_bytes=lab.echo.total)
    require(current["backend_connections"] == 1, "backend changed")
    require(current["verified_bytes"] == current["backend_bytes"], "backend byte count")
    for side, proc in (("client", lab.active), ("server", lab.service)):
        size = current[side + "_rss_bytes"] = rss(proc)
        require(size > 0, "RSS unavailable")
        mem = state["memory"].setdefault(side, dict(first_bytes=size, peak_bytes=size))
        mem.update(last_bytes=size, peak_bytes=max(size, mem["peak_bytes"]),
                   change_bytes=size - mem["first_bytes"])
    with (args.out / "samples.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(current, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    state.update(samples=state["samples"] + 1, elapsed_s=current["elapsed_s"],
                 backend_connections=current["backend_connections"], backend_bytes=current["backend_bytes"])
    checkpoint(args.out, state)
    if args.max_growth_mib is not None:
        require(all(mem["change_bytes"] <= args.max_growth_mib * MIB
                    for mem in state["memory"].values()), "RSS exceeded threshold")


def handover(lab, sock, epoch):
    # Make sure an application reply travels over the replacement connection.
    path = "tcp" if epoch % 2 else "quic"
    marker = os.urandom(128)
    lab.echo.held.clear()
    lab.echo.release.clear()
    try:
        sock.sendall(marker)
        require(lab.echo.held.wait(8), "no pre-switch payload")
        temp = lab.root / "switch.next"
        temp.write_text(path, encoding="ascii")
        start = clock()
        request_switch(temp, lab.switch)

        def connected():
            lab.active.alive()
            with lab.active.log.open("rb") as log:
                log.seek(max(0, log.seek(0, os.SEEK_END) - 4096))
                return f"connected path={path} epoch={epoch} ".encode() in log.read()

        wait(connected, "carrier change timeout", timeout=9)
    finally:
        lab.echo.release.set()
    receive(sock, marker)
    return len(marker), round((clock() - start) * 1000, 3)


def exercise(args, state, lab, sock):
    sock.settimeout(12)
    state["stage"] = "warmup"
    exchange(sock, os.urandom(CHUNK))
    lab.check_path("quic")
    started = clock()
    state.update(stream_started_utc=utc(), verified_bytes=CHUNK, echoes=1, stage="sampling")
    sample(args, state, lab, started)
    end = started + args.seconds
    due, switch, report = started + 1, started + args.switch_every, started + args.sample_every
    while clock() < end:
        time.sleep(max(0, min(due, switch, report, end) - clock()))
        now = clock()
        if now >= end:
            break
        if now >= switch:
            state["stage"] = "switch"
            size, delay = handover(lab, sock, state["switches"] + 1)
            state.update(switches=state["switches"] + 1, verified_bytes=state["verified_bytes"] + size,
                         echoes=state["echoes"] + 1, slowest_switch_ms=max(delay, state["slowest_switch_ms"]))
            switch = now + args.switch_every
        if now >= due:
            state["stage"] = "exchange"
            exchange(sock, os.urandom(CHUNK))
            state.update(verified_bytes=state["verified_bytes"] + CHUNK, echoes=state["echoes"] + 1)
            due = now + 1
        require(lab.echo.connections == 1 and lab.echo.total == state["verified_bytes"], "backend mismatch")
        if now >= report:
            state["stage"] = "sampling"
            sample(args, state, lab, started)
            report = now + args.sample_every
    state["stage"] = "finish"
    exchange(sock, os.urandom(CHUNK))
    state.update(verified_bytes=state["verified_bytes"] + CHUNK, echoes=state["echoes"] + 1)
    finish(sock)
    sample(args, state, lab, started)
    require(state["elapsed_s"] >= args.seconds and state["switches"] >= 1, "short run")
    # Prevent a suspended or starved machine from generating a nominal long pass.
    require(state["verified_bytes"] >= int(args.seconds * .90) * CHUNK, "low exchange count")
    require(state["switches"] >= max(1, math.floor(.90 * args.seconds / args.switch_every)),
            "low switch count")
    expected = [("tcp" if i % 2 else "quic", str(i)) for i in range(state["switches"] + 1)]
    for process, event in ((lab.active, "connected"), (lab.service, "accepted")):
        actual = re.findall(event + r" path=(tcp|quic) epoch=(\d+)", process.events())
        require(actual == expected, "unexpected carrier or epoch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory for this run")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--switch-every", type=int, help="forced handover interval in seconds")
    parser.add_argument("--sample-every", type=int, help="RSS sample interval in seconds")
    parser.add_argument("--max-growth-mib", type=int, help="optional per-process growth limit from first sample")
    args = parser.parse_args()
    if not 15 <= args.seconds <= 72 * 3600:
        parser.error("--seconds must be between 15 and 259200")
    if args.switch_every is None:
        args.switch_every = min(60, args.seconds // 3)
    if args.sample_every is None:
        args.sample_every = min(30, args.seconds // 6)
    if not 2 <= args.switch_every <= args.seconds // 2 or not 1 <= args.sample_every <= args.seconds // 2:
        parser.error("sample and switch intervals must allow at least two periods")
    if args.max_growth_mib is not None and args.max_growth_mib < 1:
        parser.error("--max-growth-mib must be positive")
    if not sys.platform.startswith("linux"):
        try:
            import psutil  # noqa: F401
        except ImportError:
            parser.error("Install psutil for RSS measurement on this platform")
    args.bin = args.bin.resolve(strict=True)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    state = dict(schema=1, ok=False, status="running", stage="setup", started_utc=utc(),
                 platform=platform.system(), network="loopback", profile="balanced",
                 requested_s=args.seconds, elapsed_s=0, switch_every_s=args.switch_every,
                 sample_every_s=args.sample_every, max_growth_mib=args.max_growth_mib,
                 binary_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest(),
                 switches=0, slowest_switch_ms=0, verified_bytes=0, echoes=0, samples=0, memory={})
    checkpoint(args.out, state)
    launched = clock()

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as clean:
            root = Path(td)
            issue(root, days=math.ceil(args.seconds / 86400) + 1)
            net = Network(False)
            clean.callback(net.close)
            lab = Lab(args, root, net, clean)
            with lab.connect("soak", "quic") as sock:
                try:
                    exercise(args, state, lab, sock)
                finally:
                    state.update(backend_connections=lab.echo.connections, backend_bytes=lab.echo.total)
        state.update(status="passed", ok=True, stage="done")
    except KeyboardInterrupt:
        state.update(status="interrupted")
    except Exception as err:
        # Exceptions can contain private filesystem paths. Report type and phase only.
        state.update(status="failed", error_type=type(err).__name__)
    finally:
        state.update(ended_utc=utc(), runtime_s=round(clock() - launched, 3))
        checkpoint(args.out, state)
        print(json.dumps(state, separators=(",", ":")), flush=True)
    return 0 if state["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
