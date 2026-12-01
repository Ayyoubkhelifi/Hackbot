"""Cross-platform recon tool detection (port of recon.sh preflight).

Same 5-stage stack as recon.sh — subfinder, httpx, katana, nuclei, ffuf —
detected via PATH plus the usual Go-bin locations on every OS. Missing tools
degrade gracefully (stage skipped, like the .sh) and pure-Python fallbacks in
fallbacks.py cover subdomains/live/crawl with zero binaries.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any


def os_kind() -> str:
    """windows | macos | debian | linux (generic)."""
    sys = platform.system().lower()
    if sys == "windows":
        return "windows"
    if sys == "darwin":
        return "macos"
    try:
        txt = Path("/etc/os-release").read_text(encoding="utf-8", errors="ignore").lower()
        if "debian" in txt or "ubuntu" in txt or "kali" in txt:
            return "debian"
    except OSError:
        pass
    return "linux"


def _extra_bin_dirs() -> list[Path]:
    home = Path.home()
    dirs = [
        home / ".hackbot" / "bin",
        home / "go" / "bin",
        Path("/usr/local/go/bin"),
        Path("/usr/local/bin"),
    ]
    gobin = os.environ.get("GOBIN", "").strip()
    if gobin:
        dirs.insert(0, Path(gobin))
    if os_kind() == "windows":
        for cand in (
            Path(os.environ.get("USERPROFILE", str(home))) / "go" / "bin",
            Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local"))) / "hackbot" / "bin",
            Path(r"C:\Program Files\Go\bin"),
        ):
            dirs.append(cand)
    return [d for d in dirs if d.is_dir()]


def find_tool(name: str) -> str | None:
    """Locate a binary via PATH plus Go-bin fallbacks. Returns abs path or None."""
    hit = shutil.which(name)
    if hit:
        return hit
    exe = name + (".exe" if os_kind() == "windows" else "")
    for d in _extra_bin_dirs():
        cand = d / exe
        if cand.is_file():
            return str(cand)
    return None


def tool_version(binary: str, args: tuple[str, ...] = ("-version",)) -> str:
    try:
        p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=15)
        out = (p.stdout or p.stderr or "").strip().splitlines()
        return out[0][:120] if out else ""
    except Exception:
        return ""


# Per-tool install guidance per OS. `go_pkg` = `go install` target,
# `release` = (github repo, asset selector) for prebuilt binaries.
TOOLS: dict[str, dict[str, Any]] = {
    "subfinder": {
        "stage": "subdomains", "kind": "active-passive",
        "go_pkg": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "winget": None, "apt": None, "brew": None,
        "fallback": "crt.sh passive enumeration (built-in, no binary needed)",
    },
    "httpx": {
        "stage": "live", "kind": "active",
        "go_pkg": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "winget": None, "apt": None, "brew": None,
        "fallback": "built-in httpx-library prober (status/title, no binary needed)",
    },
    "katana": {
        "stage": "crawl", "kind": "active",
        "go_pkg": "github.com/projectdiscovery/katana/cmd/katana@latest",
        "winget": None, "apt": None, "brew": None,
        "fallback": "built-in shallow crawler (depth-capped, no binary needed)",
    },
    "nuclei": {
        "stage": "scan", "kind": "active",
        "go_pkg": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "release": ("projectdiscovery/nuclei", "nuclei_{ver}_{os}_{arch}.zip"),
        "winget": None, "apt": None, "brew": None,
        "fallback": None,  # no safe generic fallback — skipped with a note
    },
    "ffuf": {
        "stage": "bruteforce", "kind": "active",
        "go_pkg": "github.com/ffuf/ffuf/v2@latest",
        "winget": None, "apt": None, "brew": None,
        "fallback": None,  # no safe generic fallback — skipped with a note
    },
}

STAGES = ("subdomains", "live", "crawl", "bruteforce", "scan")


def availability() -> dict[str, Any]:
    """Full tool matrix for the API/UI: found paths, versions, fallbacks."""
    tools = {}
    for name, meta in TOOLS.items():
        path = find_tool(name)
        tools[name] = {
            "available": path is not None,
            "path": path,
            "version": tool_version(path) if path else "",
            "stage": meta["stage"],
            "kind": meta["kind"],
            "fallback": meta["fallback"],
        }
    nuclei_templates = False
    if tools["nuclei"]["available"]:
        try:
            out = subprocess.run(
                [tools["nuclei"]["path"], "-template-list"], capture_output=True,
                text=True, timeout=30,
            )
            nuclei_templates = out.returncode == 0
        except Exception:
            nuclei_templates = False
    return {
        "os": os_kind(),
        "python": platform.python_version(),
        "tools": tools,
        "nuclei_templates": nuclei_templates,
        "wordlist": resolve_wordlist()[1],
    }


def install_hint(name: str) -> str:
    """One-line install guidance for the current OS (shown in UI/CLI)."""
    kind = os_kind()
    meta = TOOLS.get(name, {})
    if kind == "windows":
        base = "winget install GoLang.Go --silent; then restart shell; then: "
        return base + f"go install {meta.get('go_pkg', name)}"
    if kind == "macos":
        return f"brew install go && go install {meta.get('go_pkg', name)}"
    # debian + generic linux: same as install_recon_tools.sh core step
    return f"go install {meta.get('go_pkg', name)}  (see install_recon_tools.sh / python -m backend.app.recon.install)"


def resolve_wordlist(explicit: str = "") -> tuple[str, str]:
    """Return (path, label) for ffuf. Order: explicit > seclists > bundled mini.

    The bundled mini list (artifacts/wordlists/common-mini.txt) ships with the
    repo so Windows/macOS users without SecLists still get a working ffuf stage.
    """
    if explicit and Path(explicit).is_file():
        return explicit, "explicit"
    candidates = [
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path.home() / "seclists" / "Discovery" / "Web-Content" / "common.txt",
        Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "seclists" / "Discovery" / "Web-Content" / "common.txt",
    ]
    for c in candidates:
        if c.is_file():
            return str(c), "seclists"
    bundled = Path(__file__).resolve().parents[3] / "artifacts" / "wordlists" / "common-mini.txt"
    if bundled.is_file():
        return str(bundled), "bundled-mini"
    return "", "missing"
