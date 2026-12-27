"""Build a release from an explicit file list; smoke-test its extracted copy."""
import argparse
import gzip
import hashlib
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOCS = ("README.md SECURITY.md TESTING.md CHANGELOG.md THIRD-PARTY-NOTICES.txt "
        "docs/Protocol.md docs/Usage.md docs/ThirdParty.txt docs/Identity.md docs/Soak.md docs/Playback.md "
        "docs/Burst.md docs/Measure.md docs/Privacy.md docs/results/service-0.7.0.json "
        "docs/results/privacy-0.7.0.json docs/results/burst-0.5.2.json docs/results/burst-0.6.0.json "
        "docs/results/selection-old.json docs/results/selection-new.json docs/results/measure-loopback.json").split()
LAB = ("access continuous datagrams expiry h2lab h2load hardening hybaseline identity jitter live "
       "measure pki playback path_quality privacy quick receive_only recovery run selection soak test_identity webcheck").split()


def checked(binary, version):
    text = subprocess.check_output([binary, "--version"], text=True, timeout=10)
    if text.strip() != "onelink " + version:
        raise ValueError("executable version mismatch")


def run():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--revision", help="full Git SHA for source links in an untagged private build")
    args = ap.parse_args()
    if args.revision is not None and not re.fullmatch(r"[0-9a-f]{40}", args.revision):
        ap.error("--revision must be a lowercase commit SHA")
    version = tomllib.loads((ROOT/"Cargo.toml").read_text(encoding="utf-8"))["package"]["version"]
    exe = args.bin.resolve(strict=True)
    checked(exe, version)
    if platform.machine().lower() not in ("amd64", "x86_64") or sys.platform not in ("win32", "linux"):
        raise SystemExit("package on a native Linux or Windows x86-64 runner")
    windows = sys.platform == "win32"
    if not windows:
        info = subprocess.check_output(["file", "-b", exe], text=True)
        if "statically linked" not in info and "static-pie linked" not in info:
            raise SystemExit("a static Linux musl build is required")
    target = "windows-x86_64" if windows else "linux-x86_64"
    name = "OneLink-v" + version + "-" + target + ("" if windows else "-musl")
    rel = Path("bin") / target / ("onelink.exe" if windows else "onelink")
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    archive = out / (name + (".zip" if windows else ".tar.gz"))
    if archive.exists():
        raise SystemExit("output exists")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        tree = work / name
        for item in DOCS + [f"lab/{s}.py" for s in LAB]:
            src = ROOT / item
            if src.is_symlink() or src.resolve() != ROOT / item:
                raise ValueError("unexpected path")
            dst = tree / item
            dst.parent.mkdir(parents=True, exist_ok=True)
            if item.endswith(".md"):
                # Source-only references must still open from binary archives.
                url = f"https://github.com/GuyueHermit/OneLink/blob/{args.revision or 'v'+version}/"
                text = src.read_text(encoding="utf-8")
                for path in ("src/", "lab/service.py", "lab/service.rs", "lab/browser.py", "lab/burst.py", "lab/burst.rs"):
                    text = text.replace("](../"+path, "]("+url+path)
                dst.write_text(text, encoding="utf-8", newline="\n")
            else:
                shutil.copyfile(src, dst)
        (tree/rel).parent.mkdir(parents=True)
        shutil.copyfile(exe, tree/rel)
        (tree/rel).chmod(0o755)
        temp = work / archive.name
        trial = work / "check"
        if windows:
            with zipfile.ZipFile(temp, "x", compression=zipfile.ZIP_DEFLATED) as z:
                for file in sorted(tree.rglob("*")):
                    if file.is_file():
                        entry = zipfile.ZipInfo(file.relative_to(work).as_posix(), (1980, 1, 1, 0, 0, 0))
                        entry.create_system = 3
                        entry.external_attr = (0o100755 if file == tree/rel else 0o100644) << 16
                        z.writestr(entry, file.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
            with zipfile.ZipFile(temp) as z:
                z.extractall(trial)
        else:
            def normalized(info):
                info.mtime = info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755 if info.isdir() or info.name == f"{name}/{rel.as_posix()}" else 0o644
                return info
            with (temp.open("xb") as raw,
                  gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed,
                  tarfile.open(fileobj=compressed, mode="w") as t):
                t.add(tree, arcname=name, filter=normalized)
            with tarfile.open(temp) as t:
                t.extractall(trial, filter="data")
        extracted = trial / name
        checked(extracted / rel, version)
        subprocess.run([sys.executable, "-B", "lab/quick.py"], cwd=extracted, check=True, timeout=80)
        if (extracted / rel).read_bytes() != exe.read_bytes():
            raise ValueError("packaged executable differs")
        with temp.open("rb") as source, archive.open("xb") as dest:
            shutil.copyfileobj(source, dest)
    print(hashlib.sha256(archive.read_bytes()).hexdigest(), archive.name)


if __name__ == "__main__":
    run()
