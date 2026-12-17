#!/usr/bin/env python3
"""Install the recon tools into ./bin. No root and no Go toolchain needed.

Downloads the latest GitHub release of each tool and checks it against the
checksum file published with that release. Re-run it to update.
"""
import hashlib
import io
import json
import platform
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

BIN = Path(__file__).resolve().parent / "bin"
TOOLS = {
    "subfinder": "projectdiscovery/subfinder",
    "dnsx": "projectdiscovery/dnsx",
    "httpx": "projectdiscovery/httpx",
    "tlsx": "projectdiscovery/tlsx",
    "alterx": "projectdiscovery/alterx",
    "naabu": "projectdiscovery/naabu",
    "katana": "projectdiscovery/katana",
    "gau": "lc/gau",
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "kashaf-installer"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def target():
    names = {"Linux": ("linux",), "Darwin": ("macos", "darwin")}.get(platform.system())
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if not names or not arch:
        sys.exit(f"unsupported platform: {platform.system()} {platform.machine()}")
    return tuple(f"_{n}_{arch}{ext}" for n in names for ext in (".zip", ".tar.gz"))


def extract(blob, archive, tool):
    if archive.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            return z.read(tool)
    with tarfile.open(fileobj=io.BytesIO(blob)) as t:
        return t.extractfile(tool).read()


def install(tool, repo, suffixes):
    rel = json.loads(fetch(f"https://api.github.com/repos/{repo}/releases/latest"))
    asset = next((a for a in rel["assets"] if a["name"].lower().endswith(suffixes)), None)
    sums = next((a for a in rel["assets"] if a["name"].endswith("checksums.txt")), None)
    if not asset or not sums:
        raise RuntimeError("no build or no checksum file for this platform")
    lines = (l.split() for l in fetch(sums["browser_download_url"]).decode().splitlines())
    expected = {p[1].lstrip("*"): p[0].lower() for p in lines if len(p) == 2}
    blob = fetch(asset["browser_download_url"])
    if hashlib.sha256(blob).hexdigest() != expected.get(asset["name"]):
        raise RuntimeError(f"checksum mismatch for {asset['name']}")
    tmp = BIN / f".{tool}.tmp"
    tmp.write_bytes(extract(blob, asset["name"], tool))
    tmp.chmod(0o755)
    tmp.replace(BIN / tool)
    return rel["tag_name"]


def main():
    wanted = sys.argv[1:] or list(TOOLS)
    if set(wanted) - set(TOOLS):
        sys.exit(f"usage: install.py [{' | '.join(TOOLS)}] ...")
    suffixes = target()
    BIN.mkdir(exist_ok=True)
    failed = []
    for tool in wanted:
        try:
            print(f"[+] {tool:<10} {install(tool, TOOLS[tool], suffixes)}", flush=True)
        except Exception as e:  # one bad release should not block the others
            print(f"[!] {tool:<10} FAILED: {e}", file=sys.stderr)
            failed.append(tool)
    if failed:
        sys.exit(f"failed: {', '.join(failed)}")


if __name__ == "__main__":
    main()
