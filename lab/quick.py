"""Short, self-contained loopback demonstration. Uses disposable identities."""
import argparse
import contextlib
import os
from pathlib import Path
import platform
import sys
import tempfile
from types import SimpleNamespace

from run import Lab, Network, exchange, finish, issue, require


def main():
    root = Path(__file__).resolve().parent.parent
    require(platform.machine().lower() in ("amd64", "x86_64"), "x86-64 only")
    if sys.platform == "win32":
        exe = root / "bin/windows-x86_64/onelink.exe"
    elif sys.platform == "linux":
        exe = root / "bin/linux-x86_64/onelink"
    else:
        raise SystemExit("Use the included Windows or Linux x86-64 build.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, help="override the prebuilt or cargo release binary")
    args = parser.parse_args()
    if args.bin:
        exe = args.bin
    elif not exe.is_file():
        exe = root / "target/release" / exe.name
    if not exe.is_file():
        parser.error("No binary found. Extract the release, run cargo build --release, or use --bin.")
    settings = SimpleNamespace(bin=exe.resolve(), profile="balanced")
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        work = Path(tmp)
        issue(work)
        net = Network(False)
        cleanup.callback(net.close)
        for use_h2 in (False, True):
            lab = Lab(settings, work, net, cleanup, https=use_h2)
            for path in (("h2",) if use_h2 else ("quic", "tcp")):
                with lab.connect("test-" + path, path) as conn:
                    exchange(conn, os.urandom(512 * 1024))
                    lab.check_path(path)
                    finish(conn)
                    print("PASS", path, "512 KiB round-trip verified")
            if not use_h2:
                row = {"case": "quick-outage"}
                lab.outage(row)
                print("PASS auto QUIC -> TCP / %.1f ms / backend connections: %d" %
                      (row["recovery_ms"], row["target_connections"]))
    print("Done. Temporary identities and listeners closed.")


if __name__ == "__main__":
    main()
