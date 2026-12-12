"""Target Noise Governor (inspired by ARTEX egress/noise_profile).

Provides per-host rate limiting, burst control, jitter, automatic 429/503
exponential backoff, and low-and-slow scanner CLI flag generation across
four named profiles: off, quiet, balanced, aggressive.
"""
from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class NoiseProfile:
    name: str
    rps: float
    burst: int
    max_per_host: int
    jitter_ms: int
    backoff_base_s: float
    max_backoff_s: float = 30.0


NOISE_PROFILES: dict[str, NoiseProfile] = {
    "off": NoiseProfile(
        name="off",
        rps=0.0,
        burst=0,
        max_per_host=0,
        jitter_ms=0,
        backoff_base_s=0.0,
        max_backoff_s=0.0,
    ),
    "quiet": NoiseProfile(
        name="quiet",
        rps=2.0,
        burst=2,
        max_per_host=1,
        jitter_ms=150,
        backoff_base_s=2.0,
        max_backoff_s=30.0,
    ),
    "balanced": NoiseProfile(
        name="balanced",
        rps=5.0,
        burst=5,
        max_per_host=2,
        jitter_ms=50,
        backoff_base_s=1.0,
        max_backoff_s=20.0,
    ),
    "aggressive": NoiseProfile(
        name="aggressive",
        rps=15.0,
        burst=15,
        max_per_host=6,
        jitter_ms=10,
        backoff_base_s=0.5,
        max_backoff_s=10.0,
    ),
}

VALID_PROFILE_NAMES = tuple(NOISE_PROFILES.keys())


def get_noise_profile(name: str | None) -> NoiseProfile:
    key = (name or "balanced").strip().lower()
    return NOISE_PROFILES.get(key, NOISE_PROFILES["balanced"])


def scanner_flags(profile_name: str | None) -> dict[str, list[str]]:
    """Return low-and-slow CLI flags per scanner for the given noise profile."""
    p = get_noise_profile(profile_name)
    if p.name == "off" or p.rps <= 0:
        return {}
    rps = max(int(math.ceil(p.rps)), 1)
    conc = max(p.max_per_host, 1)
    delay_sec = f"{1.0 / rps:.2f}".rstrip("0").rstrip(".")
    timing = {"quiet": "-T2", "balanced": "-T3", "aggressive": "-T4"}.get(p.name, "-T3")
    retries = "1" if p.name == "aggressive" else "2"
    return {
        "nmap": [timing, "--max-rate", str(rps), "--max-retries", retries],
        "nuclei": ["-rate-limit", str(rps), "-c", str(conc)],
        "httpx": ["-rl", str(rps), "-t", str(conc)],
        "katana": ["-rl", str(rps), "-c", str(conc)],
        "ffuf": ["-rate", str(rps), "-t", str(conc)],
        "dalfox": ["--rate-limit", str(rps), "--workers", str(conc)],
        "sqlmap": [f"--delay={delay_sec}", "--threads=1"],
    }


def render_noise_prompt_block(profile_name: str | None) -> str:
    """Render agent prompt guidance for the active noise profile."""
    p = get_noise_profile(profile_name)
    if p.name == "off" or p.rps <= 0:
        return ""
    flags = scanner_flags(p.name)
    rps = max(int(math.ceil(p.rps)), 1)
    conc = max(p.max_per_host, 1)
    delay_ms = int(1000 / rps)
    lines = [
        f"[Noise profile: {p.name}. Operator setting, not a target fact.]",
        "Scan at a reduced rate. When running external scanners, use these flags:",
    ]
    for tool, args in flags.items():
        lines.append(f"- {tool}: {' '.join(args)}")
    lines.append(
        f"Keep any other tool at <= {rps} req/s per host, <= {conc} in flight, "
        f">= {delay_ms} ms delay, and back off immediately on 429 or 503."
    )
    return "\n".join(lines)
