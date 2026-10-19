"""Egress allowlist: even a hijacked agent cannot exfiltrate.

Outbound traffic is allowed only when BOTH hold:
1. The URL passes the project's backend scope gate (default-deny), AND
2. The resolved host is not a blocked egress destination (cloud metadata,
   link-local, loopback-exfiltration tricks), unless the project explicitly
   allows loopback for lab work.

DNS is resolved at check time (TOCTOU mitigation happens in the replayer,
which re-checks immediately before send).
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from backend.app.scope import dns as DNS

# Never exfiltratable, regardless of scope rules.
_ALWAYS_BLOCKED_NETS = [
    "169.254.0.0/16",  # cloud metadata + link-local
    "0.0.0.0/8",
    "255.255.255.255/32",
]


def _ip_blocked(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"unresolvable-ip:{ip}"
    for net in _ALWAYS_BLOCKED_NETS:
        if addr in ipaddress.ip_network(net):
            return f"egress-blocked:{net}"
    return ""


def check_egress(url: str, allow_loopback: bool = False) -> tuple[bool, str]:
    """Return (allowed, reason). Pure function — no network except DNS resolve."""
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False, "egress-blocked:unparseable-url"
    if not host:
        return False, "egress-blocked:empty-host"
    try:
        infos = DNS.resolve_host(host)
    except Exception as ex:
        return False, f"egress-blocked:dns-failure:{ex}"
    ips = [i["ip"] for i in infos]
    if not ips:
        return False, "egress-blocked:unresolvable"
    for ip in ips:
        reason = _ip_blocked(ip)
        if reason:
            return False, reason
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback and not allow_loopback:
                return False, "egress-blocked:loopback"
        except ValueError:
            return False, f"egress-blocked:bad-ip:{ip}"
    return True, f"egress-allowed:{','.join(ips)}"
