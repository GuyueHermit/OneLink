"""Continuous, ordered loopback echo across 24 alternating carrier switches.

Run from the OneLink project root: python -B lab/live.py --bin bin/windows-x86_64/onelink.exe --out live-check
"""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import platform
import random
import re
import select
import shutil
import socket
import tempfile
from types import SimpleNamespace

from pki import issue
from run import Lab, Network, clock, request_switch, require


MIB = 1024 * 1024
SIZE = 64 * MIB
WINDOW = MIB
CHUNK = 32 * 1024
SEED = 537291
SWITCHES = 24
STRIDE = 5 * MIB // 2
RATE = 32 * MIB


def test(lab, sock, payload, result):
    # One nonblocking application socket. The echo server runs uninterrupted
    # on its own thread. Never wait for a switch while holding up I/O.
    sock.setblocking(False)
    buffer = memoryview(payload)
    received_hash = hashlib.sha256()
    sent = verified = peak = 0
    pending = None
    events = result["events"]
    triggers = {path: lab.root / ("change-" + path) for path in ("tcp", "quic")}
    for path, file in triggers.items():
        file.write_text(path, encoding="ascii")
    start = last_io = next_poll = refill = clock()
    tokens = 256*1024
    while True:
        now = clock()
        require(now - last_io < 10 and now - start < 90, "stream or handover stalled")
        require(lab.echo.connections <= 1, "extra destination TCP connection")
        tokens = min(256*1024, tokens + (now-refill)*RATE)
        refill = now
        if pending is not None and now >= next_poll:
            next_poll = now + .003
            if f"connected path={pending['to']} epoch={pending['epoch']} " in lab.active.events():
                pending.update(observed_ms=round((clock()-start)*1000, 3),
                               verified_at_observation=verified)
                pending = None
        threshold = (len(events)+1) * STRIDE
        target = lab.echo.total
        if (pending is None and len(events) < SWITCHES and verified >= threshold
                and sent-target >= CHUNK and target-verified >= CHUNK):
            to = "tcp" if len(events) % 2 == 0 else "quic"
            request_switch(triggers[to], lab.switch)
            pending = dict(epoch=len(events)+1, to=to, threshold_bytes=threshold,
                           requested_ms=round((now-start)*1000, 3),
                           sent=sent, target_received=target, verified=verified,
                           forward_outstanding=sent-target, return_outstanding=target-verified)
            events.append(pending)
            triggers[to].write_text(to, encoding="ascii")
        writable = min(CHUNK, SIZE-sent, WINDOW-(sent-verified))
        allowed = writable > 0 and tokens >= writable
        wait_s = min(.005, (writable-tokens)/RATE) if writable and not allowed else .005
        rd, wr, _ = select.select([sock], [sock] if allowed else [], [], wait_s)
        if wr:
            n = sock.send(buffer[sent:sent+writable])
            require(n > 0, "zero-length application write")
            sent += n
            tokens -= n
            peak = max(peak, sent-verified)
            last_io = clock()
            if sent == SIZE:
                sock.shutdown(socket.SHUT_WR)
        if rd:
            chunk = sock.recv(CHUNK)
            if not chunk:
                result["fin_received"] = True
                break
            require(chunk == buffer[verified:verified+len(chunk)],
                    f"echo differs at or after offset {verified}")
            received_hash.update(chunk)
            verified += len(chunk)
            last_io = clock()
    result.update(elapsed_s=round(clock()-start, 3), sent_bytes=sent, verified_bytes=verified,
                  bytes_at_target=lab.echo.total, peak_outstanding=peak,
                  target_connections=lab.echo.connections, received_sha256=received_hash.hexdigest())
    require(peak <= WINDOW, "application window exceeded")
    require(verified == sent == lab.echo.total == SIZE and lab.echo.connections == 1,
            "byte count or connection count mismatch")
    require(result["payload_sha256"] == received_hash.hexdigest(), "digest mismatch")
    require(len(events) == SWITCHES and pending is None, "not all active switches completed")
    expected = [("quic", "0")] + [(e["to"], str(e["epoch"])) for e in events]
    for process, label in ((lab.active, "connected"), (lab.service, "accepted")):
        actual = re.findall(label + r" path=(tcp|quic) epoch=(\d+)", process.events())
        require(actual == expected, f"{label} epochs or carriers did not match")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--bin", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True)
    args = cli.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    payload = random.Random(SEED).randbytes(SIZE)
    result = dict(platform=platform.system(), python=platform.python_version(), network="loopback",
                  expected_bytes=SIZE, seed=SEED, application_window=WINDOW,
                  rate_limit_bytes_s=RATE, trigger_stride=STRIDE, expected_switches=SWITCHES,
                  payload_sha256=hashlib.sha256(payload).hexdigest(),
                  ok=False, fin_received=False, events=[])
    with tempfile.TemporaryDirectory(dir=args.out.resolve()) as td:
        root = Path(td)
        issue(root)
        binary = Path(shutil.copy2(args.bin.resolve(strict=True), root/("onelink"+args.bin.suffix)))
        result["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
        try:
            with contextlib.ExitStack() as stack:
                net = Network(False)
                stack.callback(net.close)
                lab = Lab(SimpleNamespace(bin=binary), root, net, stack)
                with lab.connect("live", "quic") as sock:
                    test(lab, sock, payload, result)
                result["ok"] = True
        except Exception as exc:
            result["error"] = str(exc).replace(td, "<temp>")
            raise
        finally:
            result["switches"] = sum("observed_ms" in event for event in result["events"])
            (args.out/"live.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
            for log in root.glob("*.log"):
                (args.out/log.name).write_text(log.read_text(encoding="utf-8",errors="replace")
                                               .replace(td,"<temp>"),encoding="utf-8")
            print({k: v for k, v in result.items() if k != "events"})


if __name__ == "__main__":
    main()
