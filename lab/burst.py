"""Measure 192 simultaneous recoveries. All sockets bind to IPv4 loopback."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import tomllib

from pki import issue


ROOT = Path(__file__).resolve().parent.parent
N = 192


def prepare(dest, service=False):
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(ROOT / name, dest / name)
    shutil.copytree(ROOT / "src", dest / "src")
    # Freeze only the *first* path choice, independent of scheduling or
    # sampling. Mode::Auto and every dial/recovery code path remain intact.
    if not service:
        client = dest / "src/client.rs"
        before = client.read_text(encoding="utf-8")
        selector = "Mode::Auto => cfg.auto(cfg.profile),"
        if before.count(selector) != 1:
            raise RuntimeError("Review the initial path selector in src/client.rs.")
        force_quic = "Mode::Auto => { let _ = cfg.auto(cfg.profile); PathKind::Quic },"
        client.write_text(before.replace(selector, force_quic), encoding="utf-8")
    with (dest / "src/main.rs").open("ab") as f:
        fixture = (ROOT / "lab/burst.rs").read_bytes().rstrip()
        if service:
            marker = b"// Personal service fixture"
            if fixture.count(marker) != 1:
                raise RuntimeError("Review the loopback fixture.")
            fixture = fixture.replace(marker, (ROOT / "lab/service.rs").read_bytes())
        f.write(b"\n" + fixture + b"\n")
    inputs = [dest / "Cargo.toml", dest / "Cargo.lock", *sorted((dest / "src").rglob("*.rs"))]
    digest = hashlib.sha256()
    for p in inputs:
        digest.update(p.relative_to(dest).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(p.read_bytes()).digest())
    return digest.hexdigest()


def summary(values):
    data = sorted(values)
    if not data:
        return {"count": 0}
    return dict(count=len(data), **{
        f"p{p}": data[math.ceil(len(data) * p / 100) - 1] for p in (50, 95, 99, 100)
    })


def measure(workdir, rtt, index):
    with tempfile.TemporaryDirectory() as fixture:
        issue(Path(fixture))
        run = subprocess.run(
            ["cargo", "test", "--release", "--locked", "burst::recover", "--", "--exact", "--nocapture"],
            cwd=workdir, capture_output=True, timeout=900,
            env=dict(os.environ, ONELINK_FIXTURE=fixture, ONELINK_TEST_RTT_MS=str(rtt)),
        )
    text = (run.stdout + run.stderr).decode(errors="replace")
    events = re.findall(r"connected path=(\w+) epoch=(\d+) ", text)
    counts = re.search(r"burst_counts verified=(\d+) accepted=(\d+) bytes=(\d+) finished=(\d+)", text)
    if not counts:
        raise RuntimeError("Incomplete burst test. " + text[-1600:])
    verified, accepted, size, finished = map(int, counts.groups())
    setup = re.findall(r"connected path=tcp epoch=1 setup_ms=([\d.]+)", text)
    attempts = re.findall(
        r"connected path=tcp epoch=1 setup_ms=[\d.]+ queue_ms=([\d.]+) total_ms=([\d.]+)", text)
    queue, total = zip(*attempts) if attempts else ((), ())
    legacy = 'version = "0.5.2-personal.2"' in (workdir / "Cargo.toml").read_text(encoding="utf-8")
    echoes = re.findall(r"burst_echo send_us=(\d+) echo_us=(\d+)", text)
    send, echo = zip(*echoes) if echoes else ((), ())
    times = [int(t) / 1000 for t in echo]
    initial = events.count(("quic", "0"))
    resumed = events.count(("tcp", "1"))
    ok = (run.returncode == 0 and (legacy or len(attempts) == N)
          and initial == resumed == len(setup) == verified == accepted
          == finished == len(echoes) == N and len(events) == 2 * N and size == N * (32 + 16384))
    row = dict(run=index, rtt_ms=rtt, ok=ok, initial_quic=initial, recovered_tcp=resumed,
               verified=verified, backend_connections=accepted, backend_bytes=size, clean_eof=finished,
               send_ms=summary([int(t) / 1000 for t in send]), echo_ms=summary(times),
               setup_ms=summary(map(float, setup)), queue_ms=summary(map(float, queue)),
               total_ms=summary(map(float, total)), echo_samples_ms=times)
    print(f"RTT={rtt} ms round={index} verified={verified}/{N} ok={ok} echo_ms={row['echo_ms']}",
          flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("trial/burst.json"))
    parser.add_argument("--rtt-ms", type=int, nargs="+", choices=[80, 120, 180], default=[80, 120, 180])
    parser.add_argument("--repeat", type=int, choices=range(1, 11), default=1)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
        result = dict(version=version, system=platform.system(), arch=platform.machine(),
                      rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                      fixture_source_sha256=prepare(work), profile="Browser", sessions=N,
                      model="loopback QUIC cut, TCP setup +1 RTT, each TCP leg +RTT/2",
                      runs=[], ok=False)
        for index in range(1, args.repeat + 1):
            for rtt in args.rtt_ms:
                result["runs"].append(measure(work, rtt, index))
                result["ok"] = (len(result["runs"]) == args.repeat * len(args.rtt_ms)
                                and all(r["ok"] for r in result["runs"]))
                args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        if not result["ok"]:
            raise SystemExit("Burst test failed. See the results file.")


if __name__ == "__main__":
    main()
