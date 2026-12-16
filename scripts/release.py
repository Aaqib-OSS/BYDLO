"""Fetch only catalog inputs for the host. Never execute archive contents."""
import hashlib
import json
import platform
import sys
import urllib.request
from pathlib import Path


def inputs(catalog, target):
    for key, release in catalog.items():
        asset = release["assets"].get(target)
        if not asset:
            continue
        yield asset["url"], asset["sha256"], asset["url"].split("/")[-1]
        if release["source"] != asset["url"]:
            prefix = "Xray-core" if key == "xray" else key
            yield release["source"], release["source_sha256"], f"{prefix}-source.tar.gz"
        elif release["source_sha256"] != asset["sha256"]:
            raise ValueError(f"Inconsistent source hash for {key}")


def main():
    os_name = {"win32": "windows", "darwin": "macos", "linux": "linux"}[sys.platform]
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    catalog = json.loads(Path("components/components.lock.json").read_text(encoding="utf-8"))
    directory = Path(".tmp/inputs")
    directory.mkdir(parents=True, exist_ok=True)
    for url, digest, name in inputs(catalog, f"{os_name}-{arch}"):
        if not url.startswith("https://") or Path(name).name != name or name in {"", ".", ".."}:
            raise ValueError("Invalid catalog entry")
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(128 * 1024 * 1024 + 1)
        if len(data) > 128 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Invalid size or SHA-256: {name}")
        (directory / name).write_bytes(data)


if __name__ == "__main__":
    main()
