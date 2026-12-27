"""Regression check for path scoring on an offline UDP loopback and a live TCP path."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import re
import socket
import statistics
import tempfile
import time
from types import SimpleNamespace

from jitter import paused_return
from run import Lab, LOCAL, Network, exchange, finish, issue, require


def series(lab, mode, index):
    first_echo_ms = []
    with paused_return(lab.server, 0) as (endpoint, _, _), socket.socket(type=socket.SOCK_DGRAM) as silent:
        silent.bind((LOCAL, int(endpoint.rsplit(":", 1)[1])))
        with lab.connect(f"history-{index}", mode, endpoint=endpoint) as first:
            local = first.getpeername()
            for i in range(5):
                with (socket.create_connection(local, timeout=6) if i else first) as conn:
                    start = time.perf_counter()
                    exchange(conn, b"tiny message")
                    first_echo_ms.append(round((time.perf_counter() - start) * 1000, 3))
                    finish(conn)
                time.sleep(0.065)
            log = lab.active.events()
            require(log.count("path=tcp epoch=0") == 5, "unexpected path or epoch")
            return dict(mode=mode, first_echo_ms=first_echo_ms,
                        fallback_count=log.count("carrier unavailable"),
                        **{metric: [float(n) for n in re.findall(metric+r"=([0-9.]+)", log)]
                           for metric in ("setup_ms", "queue_ms", "total_ms")})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--baseline", action="store_true", help="record legacy behavior without requiring new fields")
    args = ap.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.out.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
        root = Path(td)
        issue(root)
        net = Network(False)
        stack.callback(net.close)
        lab = Lab(SimpleNamespace(bin=args.bin, profile="balanced"), root, net, stack)
        rows = [series(lab, mode, i) for i, mode in enumerate(["auto"] * 3 + ["tcp"])]
        require(lab.echo.connections == 20 and lab.echo.total == 240, "backend totals")
    result = dict(binary_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest(), network="loopback",
                  baseline=args.baseline, runs=rows, backend_connections=lab.echo.connections,
                  median_auto_ms=[round(statistics.median(col), 3)
                                  for col in zip(*(r["first_echo_ms"] for r in rows[:3]))])
    args.out.write_text(json.dumps(result, indent=2)+"\n", encoding="utf8")
    print("auto first echo per connection, median ms", result["median_auto_ms"])
    require(rows[-1]["fallback_count"] == 0, "fixed TCP changed path")
    if not args.baseline:
        for row in rows[:3]:
            require(row["fallback_count"] == 1, "second TCP connection should skip the failed path")
            require(all(len(row[k]) == 5 for k in ("setup_ms", "queue_ms", "total_ms")), "timing fields")
            require(row["total_ms"][0] - row["setup_ms"][0] - row["queue_ms"][0] >= 600,
                    "failed QUIC attempt was included in TCP setup")


if __name__ == "__main__":
    main()
