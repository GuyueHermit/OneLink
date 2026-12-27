"""Bounded OneLink measurements on loopback or a single authorized bench-server."""
import argparse
import contextlib
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import platform
import re
from statistics import median
import subprocess
import sys
import tempfile

from pki import issue
from run import LOCAL, Process, clock, port_at, require, wait

LIMIT_S = 150
PING_S = 8
SWITCH_S = 10
MIB = 1 << 20


def arguments():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--bin", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True, help="new JSON file")
    cli.add_argument("--server", help="single authorized test server IPv4:port")
    cli.add_argument("--source", help="this device's local IPv4")
    cli.add_argument("--identity", type=Path, help="local client identity directory")
    cli.add_argument("--mib", type=int, default=4, choices=range(1, 17))
    cli.add_argument("--rounds", type=int, default=1, choices=(1, 2, 3))
    args = cli.parse_args()
    if args.out.suffix.lower() != ".json":
        cli.error("--out must be a new .json file")
    if not args.bin.is_file():
        cli.error("executable missing")
    args.bin = args.bin.resolve(strict=True)
    provided = [x is not None for x in (args.server, args.source, args.identity)]
    if any(provided):
        if not all(provided):
            cli.error("--server, --source and --identity must be supplied together")
        host, _, port = args.server.partition(":")
        try:
            src, dst = IPv4Address(args.source), IPv4Address(host)
        except ValueError:
            cli.error("expected numeric IPv4 addresses")
        if not re.fullmatch("[0-9]{1,5}", port) or not 1024 <= int(port) <= 65535:
            cli.error("server port must be 1024..65535")
        if (src.is_loopback != dst.is_loopback or any(ip.packed[0] == 0 or ip.is_link_local
                or ip.is_multicast or ip.is_reserved for ip in (src, dst))):
            cli.error("expected unicast IPv4 endpoints of the same loopback scope")
        if not args.identity.is_dir():
            cli.error("client identity directory missing")
        args.server = f"{dst}:{int(port)}"
    return args


@contextlib.contextmanager
def endpoint(args):
    if args.server:
        yield args.server, args.source, args.identity
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        issue(root)
        address = f"{LOCAL}:{port_at(LOCAL)}"
        cmd = [args.bin, "bench-server", "--listen", address, "--only-peer", LOCAL,
               "--identity", root / "server", "--allow", root / "allow", "--seconds", "180"]
        with contextlib.closing(Process("bench", cmd, root)) as proc:
            wait(lambda: "server ready" in proc.events(), "server startup")
            yield address, LOCAL, root / "client"
            proc.alive()


def trial(args, target, mode, exercise, deadline):
    address, source, identity = target
    duration = SWITCH_S if exercise == "switch" else PING_S
    command = [args.bin, "bench-client", "--server", address, "--source", source,
               "--identity", identity, "--transport", mode, "--exercise", exercise,
               "--seconds", str(duration), "--mib", str(args.mib)]
    remaining = deadline - clock()
    if remaining <= 0:
        raise TimeoutError
    proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=min(35, remaining))
    require(proc.returncode == 0 and proc.stdout.startswith("verified_ok "), "verification")
    events = re.findall(r"connected path=(tcp|quic) epoch=(\d+) setup_ms=([\d.]+)", proc.stderr)
    expected = ["quic", "tcp", "quic"] if exercise == "switch" else [mode]
    require([(path, int(epoch)) for path, epoch, _ in events] == [(p, i) for i, p in enumerate(expected)],
            "unexpected path history")
    fields = dict(re.findall(r"(\w+)=([\d.]+)", proc.stdout))
    row = dict(mode=mode, exercise=exercise, seconds=float(fields["seconds"]),
               path_sequence=expected, setup_ms=[float(ms) for _, _, ms in events])
    if exercise in ("download", "upload"):
        require(int(fields["bytes"]) == args.mib * MIB, "size mismatch")
        row.update(measured_bytes=int(fields["bytes"]), mbps=float(fields["mbps"]))
    else:
        stats = {k: int(fields[k]) for k in ("verified", "samples", "p50_us", "p95_us", "max_us",
                                              "requested_switches")}
        require(stats["verified"] == duration * 2 and stats["samples"] == duration * 2 - 1
                and stats["requested_switches"] == len(events) - 1, "measurement count")
        row.update(stats)
    return row


def measure(args, report):
    with endpoint(args) as target:
        start = clock()
        for i in range(args.rounds):
            for mode in (("tcp", "quic") if i % 2 else ("quic", "tcp")):
                for task in ("download", "upload"):
                    report["stage"] = mode + "_" + task
                    report["trials"].append(trial(args, target, mode, task, start + LIMIT_S))
        for mode, task in (("quic", "ping"), ("tcp", "ping"), ("auto", "switch")):
            report["stage"] = mode + "_" + task
            report["trials"].append(trial(args, target, mode, task, start + LIMIT_S))
        report["duration_s"] = round(clock() - start, 3)
    report["median_mbps"] = {
        mode: {task: median(t["mbps"] for t in report["trials"]
                           if t["mode"] == mode and t["exercise"] == task)
               for task in ("download", "upload")}
        for mode in ("quic", "tcp")
    }


def main():
    args = arguments()
    network = "loopback"
    if args.server and not IPv4Address(args.source).is_loopback:
        network = "specified_endpoint"
    report = dict(schema=1, network=network, platform=platform.system(), profile="balanced",
                  binary_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest(), rounds=args.rounds,
                  warmup_mib=1, measured_mib=args.mib, planned_bulk_mib=4 * (1 + args.mib) * args.rounds,
                  deadline_s=LIMIT_S, switch_kind="requested", outage_tested=False,
                  trials=[], ok=False, stage="startup")
    args.out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        stream = args.out.open("x", encoding="utf-8")
    except OSError:
        sys.exit("Cannot create the result file. Use a new, writable .json path.")
    with stream:
        try:
            measure(args, report)
            report.update(ok=True, stage="done")
        except (Exception, KeyboardInterrupt) as err:
            # The endpoint, diagnostic logs, untrusted output and local paths stay private.
            report["error_type"] = type(err).__name__
        json.dump(report, stream, allow_nan=False, indent=2)
        stream.write("\n")
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
