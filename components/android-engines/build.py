#!/usr/bin/env python3
"""Reproducible build of libbydlo-engines.so, the Go library with the Android engines (ADR-0016).

Builds only, never loads the result. Runs on Linux x86_64 with the pinned Android NDK. The Go
toolchain is pinned by SHA-256 in pins.json, the engines by go.mod and go.sum.

    python3 components/android-engines/build.py OUT_DIR    # OUT_DIR/jniLibs/<abi>/libbydlo-engines.so
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
PINS = json.loads((HERE / "pins.json").read_text(encoding="utf-8"))
LOCK = json.loads((HERE.parent / "components.lock.json").read_text(encoding="utf-8"))
AMNEZIAWG = json.loads((HERE.parent / "amneziawg-go" / "pins.json").read_text(encoding="utf-8"))
LIBRARY = "libbydlo-engines.so"
EXPORTS = {"bydlo_engines_start", "bydlo_engines_stop", "bydlo_engines_version"}
# Android ABI -> (GOARCH, clang target)
TARGETS = {
    "arm64-v8a": ("arm64", "aarch64-linux-android"),
    "x86_64": ("amd64", "x86_64-linux-android"),
}
# The sing-box features BYDLO generates configurations for, plus the upstream linker tags.
TAGS = "with_gvisor,with_quic,with_utls,with_wireguard,badlinkname,tfogo_checklinkname0"
LDFLAGS = (
    "-s -w -buildid= -checklinkname=0 "
    f"-extldflags=-Wl,-soname,{LIBRARY},--build-id=none,-z,max-page-size=16384"
)


def check_versions() -> None:
    """The APK carries the same engine versions as the desktop components."""
    modules = (HERE / "go.mod").read_text(encoding="utf-8")
    for module, version in {
        "github.com/sagernet/sing-box": LOCK["sing-box"]["schema"],
        "github.com/amnezia-vpn/amneziawg-go/v3": AMNEZIAWG["version"],
    }.items():
        if not re.search(rf"^\s*{re.escape(module)} v{re.escape(version)}$", modules, re.M):
            raise SystemExit(f"go.mod does not use {module} {version}")


def check_xray(go: pathlib.Path, env: dict[str, str]) -> None:
    """Xray tags are not Go module versions, so compare the version in its source."""
    source = subprocess.run(
        [go / "bin/go", "list", "-m", "-f", "{{.Dir}}", "github.com/xtls/xray-core"],
        cwd=HERE, env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()
    core = (pathlib.Path(source) / "core" / "core.go").read_text(encoding="utf-8")
    found = ".".join(re.search(rf"Version_{part}\s+byte\s*=\s*(\d+)", core)[1] for part in "xyz")
    if found != LOCK["xray"]["schema"]:
        raise SystemExit(f"go.mod uses Xray {found}, components.lock.json {LOCK['xray']['schema']}")


def toolchain(out: pathlib.Path) -> pathlib.Path:
    """Unpacks the pinned Go and applies the CLOCK_BOOTTIME patch."""
    archive = out / "go.tar.gz"
    if not archive.exists():
        with urllib.request.urlopen(PINS["go"]["url"], timeout=120) as response:
            archive.write_bytes(response.read(256 * 1024 * 1024))
    if hashlib.sha256(archive.read_bytes()).hexdigest() != PINS["go"]["sha256"]:
        archive.unlink()
        raise SystemExit("SHA-256 mismatch: Go toolchain")
    shutil.rmtree(out / "go", ignore_errors=True)
    with tarfile.open(archive, mode="r:gz") as tar:
        tar.extractall(out, filter="data")
    subprocess.run(
        ["patch", "-p1", "--fuzz=0", "-i", str(HERE / "go-boottime.patch")],
        cwd=out / "go", check=True,
    )
    return out / "go"


def inspect(readelf: pathlib.Path, library: pathlib.Path) -> None:
    def read(*args: str) -> list[str]:
        command = [readelf, "--wide", *args, library]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines()

    symbols = {line.split()[-1] for line in read("--dyn-syms") if " GLOBAL " in line}
    if not EXPORTS <= symbols:
        raise SystemExit(f"missing exports: {EXPORTS - symbols}")
    segments = [line.split() for line in read("--program-headers")]
    alignment = [int(fields[-1], 16) for fields in segments if fields[:1] == ["LOAD"]]
    if not alignment or min(alignment) < 0x4000:
        raise SystemExit(f"{library} does not support 16 KB pages")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    check_versions()
    out = pathlib.Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    ndk = pathlib.Path(os.environ["ANDROID_HOME"]) / "ndk" / PINS["ndk"]
    tools = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    go = toolchain(out)
    env = {
        **os.environ,
        "GOROOT": str(go),
        "GOTOOLCHAIN": "local",
        "GOFLAGS": "-mod=readonly -modcacherw",
        "GOPATH": str(out / "gopath"),
        "GOMODCACHE": str(out / "gopath" / "mod"),
        "GOCACHE": str(out / "gocache"),
        "GOPROXY": "https://proxy.golang.org",
        "GOSUMDB": "sum.golang.org",
        "GOOS": "android",
        "CGO_ENABLED": "1",
    }
    subprocess.run([go / "bin/go", "mod", "download"], cwd=HERE, env=env, check=True)
    check_xray(go, env)
    for abi, (goarch, target) in TARGETS.items():
        library = out / "jniLibs" / abi / LIBRARY
        library.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                go / "bin/go", "build", "-buildmode=c-shared", "-trimpath", "-buildvcs=false",
                f"-tags={TAGS}", f"-ldflags={LDFLAGS}", "-o", str(library), ".",
            ],
            cwd=HERE,
            env={**env, "GOARCH": goarch, "CC": str(tools / f"{target}{PINS['min_sdk']}-clang")},
            check=True,
        )
        library.with_suffix(".h").unlink()
        inspect(tools / "llvm-readelf", library)
        digest = hashlib.sha256(library.read_bytes()).hexdigest()
        print(f"{digest}  {abi}/{LIBRARY}  {library.stat().st_size} bytes", flush=True)


if __name__ == "__main__":
    main()
