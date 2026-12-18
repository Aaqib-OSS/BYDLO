#!/usr/bin/env python3
"""Reproducible build of the upstream amneziawg-go daemon for components.lock.json (ADR-0011).

Builds only, never runs the result. Every input is pinned by SHA-256 in pins.json and the
archives are byte-for-byte deterministic, so CI and a contributor get the same digests.

    python3 components/amneziawg-go/build.py OUT_DIR           # build, print lock assets
    python3 components/amneziawg-go/build.py OUT_DIR --check   # also compare with the lock
"""
import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PINS = json.loads((HERE / "pins.json").read_text(encoding="utf-8"))
LOCK = ROOT / "components" / "components.lock.json"
# BYDLO platform -> (GOOS, GOARCH, wintun architecture or None)
TARGETS = {
    "windows-x86_64": ("windows", "amd64", "amd64"),
    "windows-aarch64": ("windows", "arm64", "arm64"),
    "linux-x86_64": ("linux", "amd64", None),
    "linux-aarch64": ("linux", "arm64", None),
    "macos-aarch64": ("darwin", "arm64", None),
}


def fetch(url: str, digest: str, dest: pathlib.Path) -> bytes:
    if dest.exists():
        data = dest.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(64 * 1024 * 1024)
        dest.write_bytes(data)
    if hashlib.sha256(data).hexdigest() != digest:
        dest.unlink()
        raise SystemExit(f"SHA-256 mismatch: {url}")
    return data


def safe_extract(data: bytes, dest: pathlib.Path) -> pathlib.Path:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(dest, filter="data")
    (top,) = [p for p in dest.iterdir() if p.is_dir()]
    return top


def member(name: str, data: bytes, mode: int) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info, data


def archive(prefix: str, files: list[tuple[str, bytes, int]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data, mode in sorted(files):
            info, body = member(f"{prefix}/{name}", data, mode)
            tar.addfile(info, io.BytesIO(body))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    out = pathlib.Path(args[0]).resolve()
    work = out / "work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    go, wintun = PINS["source"], PINS["wintun"]
    source = safe_extract(fetch(go["url"], go["sha256"], out / "source.tar.gz"), work / "src")
    wintun_zip = zipfile.ZipFile(io.BytesIO(fetch(wintun["url"], wintun["sha256"], out / "wintun.zip")))
    license_go = (source / "LICENSE").read_bytes()
    env = {
        **os.environ,
        "CGO_ENABLED": "0",
        "GOTOOLCHAIN": PINS["go"],
        "GOFLAGS": "-mod=readonly -trimpath -buildvcs=false",
        "GOPATH": str(out / "gopath"),
        "GOMODCACHE": str(out / "gopath" / "mod"),
        "GOCACHE": str(out / "gocache"),
        "GOPROXY": "https://proxy.golang.org",
        "GOSUMDB": "sum.golang.org",
    }
    version = PINS["version"]
    assets = {}
    for platform, (goos, goarch, wintun_arch) in TARGETS.items():
        exe = "amneziawg-go.exe" if goos == "windows" else "amneziawg-go"
        binary = work / platform / exe
        ldflags = "-s -w -buildid="
        if goos == "darwin":
            # Use upstream's linker hook. A stale socket from a crashed session
            # must never collide with or delete another client's UAPI endpoint.
            ldflags += " -X github.com/amnezia-vpn/amneziawg-go/v3/ipc.socketDirectory=/private/var/run/bydlo-awg"
        subprocess.run(
            ["go", "build", f"-ldflags={ldflags}", "-o", str(binary), "."],
            cwd=source,
            env={**env, "GOOS": goos, "GOARCH": goarch},
            check=True,
        )
        files = [(exe, binary.read_bytes(), 0o755), ("LICENSE", license_go, 0o644)]
        if wintun_arch:
            files.append(("wintun.dll", wintun_zip.read(f"wintun/bin/{wintun_arch}/wintun.dll"), 0o644))
            files.append(("LICENSE-Wintun", wintun_zip.read("wintun/LICENSE.txt"), 0o644))
        name = f"amneziawg-go-{version}-{platform}"
        data = archive(name, files)
        (out / f"{name}.tar.gz").write_bytes(data)
        assets[platform] = {
            "url": f"{PINS['release']}/{name}.tar.gz",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    print(json.dumps(assets, indent=2))
    if "--check" in sys.argv:
        locked = json.loads(LOCK.read_text(encoding="utf-8"))["amneziawg"]["assets"]
        if locked != assets:
            raise SystemExit("components.lock.json does not match this reproducible build")
        print("components.lock.json matches the build")


if __name__ == "__main__":
    main()
