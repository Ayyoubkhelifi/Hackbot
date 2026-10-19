"""Cross-platform recon toolchain installer (port of install_recon_tools.sh).

Same targets (Go + subfinder/httpx/katana/nuclei/ffuf + templates + wordlists)
on every OS:
- Debian/Kali : apt path exactly like install_recon_tools.sh
- Windows     : winget (fallback: chocolatey) for Go, `go install` for tools,
                prebuilt release zips for nuclei (incl. windows_amd64)
- macOS       : brew for Go, `go install` for tools
- generic Linux: Go tarball (same as .sh) + `go install`

Usage:
    python -m backend.app.recon.install [--tools subfinder,httpx] [--yes]
    python -m backend.app.recon.install --check   (verify only, no changes)
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from backend.app.recon.tools import TOOLS, find_tool, os_kind, tool_version

GO_VERSION = "1.22.5"


def _run(cmd: list[str], **kw) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, **kw)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as ex:
        return 127, f"{type(ex).__name__}: {ex}"


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def ensure_go(yes: bool = False) -> bool:
    if _have("go"):
        print(f"[+] Go already installed: {tool_version('go', ('version',))}")
        return True
    kind = os_kind()
    print(f"[*] Installing Go {GO_VERSION} ({kind}) ...")
    if kind == "windows":
        for mgr, args in (("winget", ["install", "GoLang.Go", "--silent", "--accept-source-agreements"]),
                          ("choco", ["install", "golang", "-y"])):
            if _have(mgr):
                code, out = _run([mgr, *args])
                print(out[-500:])
                if _have("go"):
                    return True
        print("[x] Install Go manually from https://go.dev/dl/ then re-run.")
        return False
    if kind == "macos":
        if _have("brew"):
            _run(["brew", "install", "go"])
            return _have("go")
        print("[x] Install Homebrew first (https://brew.sh), then re-run.")
        return False
    # debian + generic linux
    machine = platform.machine().lower()
    arch = "amd64" if machine in ("x86_64", "amd64") else ("arm64" if "aarch" in machine else None)
    if not arch:
        print(f"[x] Unsupported arch {machine} for Go tarball.")
        return False
    if kind == "debian":
        _run(["sudo", "apt", "update", "-y"])
        _run(["sudo", "apt", "install", "-y", "git", "curl", "wget", "unzip", "build-essential"])
    tarball = f"go{GO_VERSION}.linux-{arch}.tar.gz"
    url = f"https://go.dev/dl/{tarball}"
    tmp = Path("/tmp") / tarball
    code, _ = _run(["wget", "-q", url, "-O", str(tmp)])
    if code != 0 or not tmp.exists():
        print("[x] Go download failed.")
        return False
    _run(["sudo", "rm", "-rf", "/usr/local/go"])
    _run(["sudo", "tar", "-C", "/usr/local", "-xzf", str(tmp)])
    os.environ["PATH"] += os.pathsep + "/usr/local/go/bin" + os.pathsep + str(Path.home() / "go" / "bin")
    return _have("go")


def go_bin_dir() -> Path:
    try:
        code, out = _run(["go", "env", "GOBIN"])
        gobin = out.strip().splitlines()[0] if out.strip() else ""
        if gobin:
            return Path(gobin)
        code, out = _run(["go", "env", "GOPATH"])
        gopath = out.strip().splitlines()[0] if out.strip() else str(Path.home() / "go")
        return Path(gopath) / "bin"
    except Exception:
        return Path.home() / "go" / "bin"


def install_go_tool(name: str) -> bool:
    pkg = TOOLS[name]["go_pkg"]
    print(f"[*] go install {name} ...")
    code, out = _run(["go", "install", pkg])
    dest = go_bin_dir() / (name + (".exe" if os_kind() == "windows" else ""))
    if dest.exists() or find_tool(name):
        print(f"[+] {name} OK ({find_tool(name) or dest})")
        return True
    print(f"[x] {name} failed. tail: {out[-400:]}")
    return False


def install_nuclei() -> bool:
    """Prebuilt release binary per OS/arch (same rationale as the .sh)."""
    import json as _json
    import urllib.request as _url

    print("[*] Installing nuclei (prebuilt release) ...")
    try:
        req = _url.Request("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest",
                           headers={"User-Agent": "AegisAI-installer", "Accept": "application/vnd.github+json"})
        ver = _json.load(_url.urlopen(req, timeout=30))["tag_name"].lstrip("v")
    except Exception as ex:
        print(f"[!] version lookup failed ({ex}) — falling back to go install")
        return install_go_tool("nuclei")
    sysname, machine = platform.system().lower(), platform.machine().lower()
    os_part = {"windows": "windows", "darwin": "macOS"}.get(sysname, "linux")
    arch_part = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, "")
    if not arch_part:
        print(f"[x] Unsupported arch {machine}.")
        return False
    url = f"https://github.com/projectdiscovery/nuclei/releases/download/v{ver}/nuclei_{ver}_{os_part}_{arch_part}.zip"
    tmp_zip = Path.home() / f"nuclei_{ver}.zip"
    try:
        _url.urlretrieve(url, tmp_zip)
        with zipfile.ZipFile(tmp_zip) as z:
            member = "nuclei.exe" if sysname == "windows" else "nuclei"
            data = z.read(member)
        dest = go_bin_dir() / member
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if sysname != "windows":
            dest.chmod(0o755)
        print(f"[+] nuclei {ver} -> {dest}")
        return True
    except Exception as ex:
        print(f"[x] nuclei binary install failed ({ex}) — falling back to go install")
        return install_go_tool("nuclei")
    finally:
        try:
            tmp_zip.unlink()
        except OSError:
            pass


def update_nuclei_templates() -> None:
    binary = find_tool("nuclei")
    if not binary:
        return
    print("[*] nuclei -update-templates ...")
    code, out = _run([binary, "-update-templates"])
    print("[+] templates updated." if code == 0 else f"[!] template update failed: {out[-300:]}")


def ensure_wordlists() -> None:
    if os_kind() == "debian":
        code, _ = _run(["sudo", "apt", "install", "-y", "seclists"])
        if code == 0 and Path("/usr/share/seclists").is_dir():
            print("[+] SecLists via apt.")
            return
    dest = Path.home() / "seclists"
    if (dest / "Discovery").is_dir():
        print(f"[+] SecLists present at {dest}.")
        return
    print(f"[*] cloning SecLists to {dest} (shallow) ...")
    code, out = _run(["git", "clone", "--depth", "1",
                      "https://github.com/danielmiessler/SecLists.git", str(dest)])
    print("[+] SecLists cloned." if code == 0 else f"[!] clone failed: {out[-300:]}")


def check() -> int:
    from backend.app.recon.tools import availability
    a = availability()
    print(f"OS: {a['os']}  python: {a['python']}")
    bad = 0
    for name, t in a["tools"].items():
        mark = "OK " if t["available"] else "MISS"
        print(f"  [{mark}] {name:10s} {t['path'] or t['fallback'] or ''}")
        bad += 0 if t["available"] else 1
    print(f"  wordlist: {a['wordlist']}")
    return 0 if bad == 0 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="install-recon", description="Cross-platform recon toolchain installer")
    ap.add_argument("--tools", default="subfinder,httpx,katana,nuclei,ffuf",
                    help="comma-separated subset to install")
    ap.add_argument("--check", action="store_true", help="verify only, change nothing")
    ap.add_argument("--yes", action="store_true", help="non-interactive (skip confirm)")
    ap.add_argument("--skip-wordlists", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        return check()
    if not args.yes:
        try:
            ans = input("Install recon toolchain (Go + scanners + wordlists)? [y/N]: ").strip().lower()
        except EOFError:
            ans = "n"
        if ans not in ("y", "yes"):
            print("Aborted.")
            return 1
    wanted = [t.strip() for t in args.tools.split(",") if t.strip() in TOOLS]
    if not ensure_go(args.yes):
        return 1
    ok = True
    for name in wanted:
        if find_tool(name):
            print(f"[+] {name} already present ({find_tool(name)})")
            continue
        if name == "nuclei":
            ok &= install_nuclei()
        else:
            ok &= install_go_tool(name)
    update_nuclei_templates()
    if not args.skip_wordlists:
        ensure_wordlists()
    return check()


if __name__ == "__main__":
    raise SystemExit(main())
