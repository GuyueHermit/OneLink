"""Personal transport comparison on Linux loopback. No public listeners or addresses."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import tomllib

from burst import N, ROOT, prepare, summary
from pki import issue


def exercise(work, mode, loss):
    with tempfile.TemporaryDirectory() as tmp:
        issue(Path(tmp), service=mode == "h2")
        proc = subprocess.run(
            ["cargo", "test", "--release", "--locked", "burst::service", "--", "--exact", "--nocapture"],
            env=dict(os.environ, ONELINK_FIXTURE=tmp, ONELINK_TEST_MODE=mode, ONELINK_TEST_LOSS=loss),
            cwd=work, capture_output=True, timeout=900)
    logs = (proc.stdout + proc.stderr).decode(errors="replace")
    counts = re.search(r"service_counts (.+)", logs)
    if proc.returncode or not counts:
        raise RuntimeError("Personal service fixture failed. " + logs[-1400:])
    values = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", counts[1])}
    echoes = [int(v)/1000 for v in re.findall(r"service_echo us=(\d+)", logs)]
    events = re.findall(r"connected path=(\w+) epoch=(\d+) ", logs)
    if (len(events) != N * 2 or len(echoes) != N or
            any(events.count((mode, epoch)) != N for epoch in ("0", "1")) or
            "retrying authenticated alternative" in logs):
        raise RuntimeError("Unexpected path, missing recovery or extra connection")
    result = dict(mode=mode, loss=loss, **values, echo_ms=summary(echoes))
    print(result, flush=True)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=Path("trial/service.json"))
    args = ap.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.out.exists():
        ap.error("output already exists")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
        result = dict(version=version, system=platform.system(), arch=platform.machine(),
                      fixture_source_sha256=prepare(work, service=True), sessions=N,
                      model="IPv4 loopback, both directions interrupted on existing carriers, no FIN",
                      runs=[exercise(work, mode, loss) for mode, loss in (
                          ("h2", "active"), ("h2", "idle"), ("tcp", "idle"))])
        active, idle, native = result["runs"]
        if not all(row["up"]+row["down"] < native["up"]+native["down"] for row in (active, idle)):
            raise RuntimeError("Expected lower idle byte count for multiplexed TLS")
        result["ok"] = True
        with args.out.open("x", encoding="utf-8") as dest:
            dest.write(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
