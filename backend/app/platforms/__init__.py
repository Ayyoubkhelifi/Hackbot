"""Platform integrations: scope import (HackerOne/Bugcrowd/Intigriti) + report formats.

Scope import accepts the platform's own export shapes (pasted JSON/CSV rows)
plus a generic {allows, excludes} shape, and normalizes to HackBot scope rules.
Report export adds the Intigriti template alongside hackerone/bugcrowd/academic;
every template carries CVSS + impact statement + missing-field tags.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Any

PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "generic")


def _norm(pat: str) -> str:
    p = (pat or "").strip()
    if not p:
        return ""
    if "://" not in p and not p.startswith("*."):
        p = "https://" + p if "/" not in p else "https://" + p
    return p


def parse_platform_scope(platform: str, payload: Any) -> dict:
    """Return {allows: [...], excludes: [...], notes}. Never raises on weird input."""
    platform = (platform or "generic").lower()
    if platform not in PLATFORMS:
        return {"allows": [], "excludes": [], "notes": f"unknown-platform:{platform}"}
    allows: list[str] = []
    excludes: list[str] = []
    notes = ""
    try:
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                rows = list(csv.DictReader(io.StringIO(payload)))
                payload = {"rows": rows}
        if isinstance(payload, dict) and ("allows" in payload or "excludes" in payload):
            allows = [a for a in (_norm(a) for a in payload.get("allows", [])) if a]
            excludes = [a for a in (_norm(a) for a in payload.get("excludes", [])) if a]
            notes = "generic-shape"
        elif isinstance(payload, dict) and "rows" in payload:
            for r in payload["rows"]:
                asset = str(r.get("asset") or r.get("identifier") or r.get("target") or "").strip()
                atype = str(r.get("type") or r.get("asset_type") or "").lower()
                eligible = str(r.get("eligible") or r.get("in_scope") or "true").lower()
                if not asset:
                    continue
                dest = allows if eligible not in ("false", "no", "0", "out_of_scope") else excludes
                if atype in ("wildcard",) and not asset.startswith("*."):
                    asset = "*." + asset.lstrip("*.")
                dest.append(_norm(asset))
            notes = f"{platform}-rows:{len(payload['rows'])}"
        elif isinstance(payload, list):
            for item in payload:
                # HackerOne-style: {attributes: {asset_identifier, asset_type, eligible_for_submission}}
                attrs = item.get("attributes", item) if isinstance(item, dict) else {}
                asset = str(attrs.get("asset_identifier") or attrs.get("asset") or "").strip()
                if not asset:
                    continue
                elig = str(attrs.get("eligible_for_submission", attrs.get("eligible", True))).lower()
                (allows if elig not in ("false", "no", "0") else excludes).append(_norm(asset))
            notes = f"{platform}-list:{len(payload)}"
    except Exception as ex:
        return {"allows": [], "excludes": [], "notes": f"parse-error:{ex}"}
    return {"allows": sorted(set(allows)), "excludes": sorted(set(excludes)), "notes": notes}
