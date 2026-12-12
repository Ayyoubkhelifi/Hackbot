"""Cross-platform recon tool detection (port of recon.sh preflight).

Same 5-stage stack as recon.sh — subfinder, httpx, katana, nuclei, ffuf —
detected via PATH plus the usual Go-bin locations on every OS. Missing tools
degrade gracefully (stage skipped, like the .sh) and pure-Python fallbacks in
fallbacks.py cover subdomains/live/crawl with zero binaries.
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

_INVALID_DIR = re.compile(r"[^A-Za-z0-9._-]+")


def normalize_domain(value: str) -> str:
    """Return a bare, unencoded host[:port] from user input.

    Handles fully-qualified URLs, wildcard prefixes (`*.example.com`), URL
    encoding (`%2Aexample.com`) and trailing dots. Ports are preserved because
    lab targets (e.g. localhost:3000) need them for scope checks and probing.
    """
    s = unquote((value or "").strip())
    if not s:
        return ""
    if "://" in s:
        s = urlparse(s).netloc or s
    else:
        s = s.split("/")[0].split("?")[0].split("#")[0]
    s = s.strip().lower().rstrip(".")
    return s.lstrip("*.")


def safe_dirname(domain: str) -> str:
    """Filesystem-safe directory name for an artifact tree (Windows has no `:`)."""
    clean = _INVALID_DIR.sub("_", normalize_domain(domain)).strip("._-")
    return clean or "target"


_DOMAIN_RE = re.compile(r"^[a-z0-9._-]+(?::\d{1,5})?$")


def valid_domain(value: str) -> bool:
    """True for a bare hostname / IP / host:port after normalization."""
    d = normalize_domain(value)
    if not d or not _DOMAIN_RE.fullmatch(d):
        return False
    if d.startswith((".", "-", "_")) or d.endswith((".", "-", "_")):
        return False
    if ":" in d:
        port = d.rsplit(":", 1)[1]
        if not port.isdigit() or not (0 < int(port) <= 65535):
            return False
    return True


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
    # Check the template directory on disk instead of `nuclei -template-list`:
    # the CLI may run a slow update check / download just to list templates.
    nuclei_templates = False
    if tools["nuclei"]["available"]:
        candidates = [
            Path(os.environ.get("NUCLEI_TEMPLATES", "")) if os.environ.get("NUCLEI_TEMPLATES") else None,
            Path.home() / "nuclei-templates",
        ]
        nuclei_templates = any(
            c and c.is_dir() and (c / "http").is_dir() for c in candidates
        )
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


_BUNDLED_WORDLIST = Path(__file__).resolve().parent / "wordlists" / "common-mini.txt"

_FALLBACK_WORDS = """admin
administrator
api
api/v1
api/v2
app
assets
auth
backup
backups
bin
cgi-bin
config
config.json
dashboard
data
db
debug
dev
docs
download
env
files
graphql
health
healthz
home
images
img
internal
js
login
logout
metrics
old
panel
phpinfo
private
profile
public
register
robots.txt
sitemap.xml
static
status
swagger
swagger.json
swagger-ui
temp
test
tests
tmp
uploads
user
users
v1
v2
wp-admin
wp-content
wp-login.php
"""


def _bundled_wordlist() -> Path:
    """Bundled mini wordlist that ships with the package (self-healing).

    Written on first use so a fresh checkout always has a working ffuf stage,
    even when SecLists is not installed and `artifacts/` is gitignored.
    """
    if not _BUNDLED_WORDLIST.is_file():
        try:
            _BUNDLED_WORDLIST.parent.mkdir(parents=True, exist_ok=True)
            _BUNDLED_WORDLIST.write_text(_FALLBACK_WORDS, encoding="utf-8")
        except OSError:
            pass
    return _BUNDLED_WORDLIST


def resolve_wordlist(explicit: str = "") -> tuple[str, str]:
    """Return (path, label) for ffuf. Order: explicit > seclists > bundled mini.

    The bundled mini list ships inside the Python package so Windows/macOS
    users without SecLists still get a working ffuf stage.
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
    bundled = _bundled_wordlist()
    if bundled.is_file():
        return str(bundled), "bundled-mini"
    legacy = Path(__file__).resolve().parents[3] / "artifacts" / "wordlists" / "common-mini.txt"
    if legacy.is_file():
        return str(legacy), "bundled-mini"
    return "", "missing"
