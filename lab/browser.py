"""Run a single 192-connection browser client against a temporary loopback server."""
import os
from pathlib import Path
import subprocess
import tempfile
import shutil

from pki import issue


def main():
    src = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(src / name, directory / name)
        shutil.copytree(src / "src", directory / "src")
        with (directory / "src/main.rs").open("ab") as f:
            f.write(b"\n" + (src / "lab/browser.rs").read_bytes())
        with (directory / "src/client.rs").open("ab") as f:
            f.write(b"\n#[cfg(test)] pub fn test_setup_availability() -> (usize, usize, usize) {"
                    b"(NEW_CONNECTIONS.available_permits(), REATTACH.available_permits(), SETUP.available_permits())}\n")
        keys = directory / "fixture"
        keys.mkdir(mode=0o700)
        issue(keys)
        cmd = ["cargo", "test", "--release", "--locked", "single_browser::", "--", "--nocapture"]
        run = subprocess.run(cmd, cwd=directory, env={**os.environ, "ONELINK_FIXTURE": str(keys)},
                             capture_output=True, timeout=600)
        text = (run.stdout + run.stderr).decode(errors="replace")
        if run.returncode or text.count("PASS round=") != 2:
            raise RuntimeError("Browser test did not finish successfully. " + text[-1000:])
        for line in text.splitlines():
            if line.startswith("PASS round="):
                print(line)
        for name in ("tcp", "quic"):
            n = text.count("connected path=" + name + " epoch=0")
            if not n:
                raise RuntimeError("Transport never connected: " + name)
            print(name, n, "initial connections")


if __name__ == "__main__":
    main()
