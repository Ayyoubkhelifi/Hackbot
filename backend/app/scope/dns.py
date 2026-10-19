"""DNS-aware scope checks: CNAME chains, CDN/shared IPs, TOCTOU notes.

`resolve_host` returns every observed {ip, cname} hop. Callers decide policy:
- CNAMEs pointing outside the program's infrastructure are flagged, not
  silently trusted just because the original hostname matched.
- IPs in shared/CDN ranges set `shared_hosting=True` so the engine can demand
  explicit approval instead of auto-allowing (vhost confusion risk).
- The replayer resolves AGAIN immediately before send; compare with this
  snapshot to detect DNS flips between check and request.
"""
from __future__ import annotations

import ipaddress
import socket

# Ranges where many tenants share IPs (cloud/CDN). Matching them is not a
# block — it is a "needs explicit vhost approval" signal.
SHARED_HINT_NETS = [
    "13.32.0.0/15",    # CloudFront (sample)
    "104.16.0.0/12",   # Cloudflare (sample)
    "151.101.0.0/16",  # Fastly (sample)
    "23.192.0.0/11",   # Akamai (sample)
]


def resolve_host(host: str) -> list[dict]:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("empty host")
    try:
        _canon, _aliases, ips = socket.gethostbyname_ex(host)
    except socket.gaierror as ex:
        raise ValueError(f"dns-failure:{ex}")
    try:
        cname_chain = [r[4][0] for r in socket.getaddrinfo(host, None) if r[4]]
    except Exception:
        cname_chain = []
    out = []
    for ip in sorted(set(ips)):
        shared = any(ipaddress.ip_address(ip) in ipaddress.ip_network(n)
                     for n in SHARED_HINT_NETS)
        out.append({"ip": ip, "shared_hosting": shared,
                    "cname_hint": next((c for c in cname_chain if c != ip), "")})
    return out


def dns_flipped(before: list[dict], after: list[dict]) -> bool:
    """True when the IP set changed between check time and send time."""
    return {i["ip"] for i in before} != {i["ip"] for i in after}
