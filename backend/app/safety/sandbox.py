"""Sandboxed tool execution: no shell, no inherited secrets, hard timeouts.

Two backends behind one interface:
- `local`: subprocess with shell=False, scrubbed env, cwd pinned to the
  artifacts dir, stdout/stderr caps. Default everywhere.
- `docker`: same command inside a throwaway container (`--network none` unless
  the tool needs egress, `--rm`, memory cap) when the docker CLI is present;
  otherwise falls back to `local` with a recorded warning.

Agents never choose the backend and never pass raw shell strings: argv only.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Sequence

ARTIFACTS_DIR = Path(os.environ.get("HACKBOT_ARTIFACTS", "artifacts")).resolve()
MAX_OUTPUT = 200_000


def _scrubbed_env(extra: dict | None = None) -> dict:
    env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
           "TEMP": os.environ.get("TEMP", ""), "TMP": os.environ.get("TMP", "")}
    env = {k: v for k, v in env.items() if v}
    for k, v in (extra or {}).items():
        if any(s in k.lower() for s in ("key", "token", "secret", "password", "auth")):
            continue
        env[k] = str(v)[:500]
    return env


def run_local(argv: Sequence[str], timeout_s: float = 120.0,
              cwd: str | None = None) -> dict:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    workdir = Path(cwd).resolve() if cwd else ARTIFACTS_DIR
    try:
        workdir.relative_to(ARTIFACTS_DIR)
    except ValueError:
        return {"ok": False, "error": "sandbox: cwd escapes artifacts dir"}
    try:
        p = subprocess.run([str(a) for a in argv], shell=False, capture_output=True,
                           timeout=timeout_s, env=_scrubbed_env(), cwd=str(workdir))
        return {"ok": p.returncode == 0, "backend": "local",
                "returncode": p.returncode,
                "stdout": p.stdout.decode("utf-8", "replace")[:MAX_OUTPUT],
                "stderr": p.stderr.decode("utf-8", "replace")[:MAX_OUTPUT]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "backend": "local", "error": f"sandbox: timeout after {timeout_s}s"}
    except FileNotFoundError:
        return {"ok": False, "backend": "local", "error": f"sandbox: binary not found: {argv[0]}"}
    except Exception as ex:
        return {"ok": False, "backend": "local", "error": f"sandbox: {type(ex).__name__}: {ex}"}


def docker_available() -> bool:
    return shutil.which("docker") is not None


def run(argv: Sequence[str], timeout_s: float = 120.0, need_network: bool = False,
        image: str = "python:3.12-slim") -> dict:
    """Run argv sandboxed. Docker when available, else hardened local."""
    if docker_available():
        net = "none" if not need_network else "bridge"
        cmd = ["docker", "run", "--rm", f"--network={net}", "--memory=512m",
               "--cpus=1.0", "-v", f"{ARTIFACTS_DIR}:/work:rw", "-w", "/work",
               image, *[str(a) for a in argv]]
        res = run_local(cmd, timeout_s=timeout_s + 30)
        res["backend"] = "docker" if res.get("ok") or "returncode" in res else "docker-unavailable"
        if res.get("error", "").startswith("sandbox: binary not found"):
            res = run_local(argv, timeout_s=timeout_s)
            res["warning"] = "docker CLI failed; fell back to local sandbox"
        return res
    res = run_local(argv, timeout_s=timeout_s)
    res["warning"] = "docker not present; local sandbox (no-shell, scrubbed env, pinned cwd)"
    return res
