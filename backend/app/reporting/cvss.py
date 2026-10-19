"""CVSS v3.1 / v4.0 scoring calculator and default vector generator for AegisAI.

Adheres to FIRST.org Common Vulnerability Scoring System (CVSS) v3.1 specification.
Calculates Base Score, Exploitability, and Impact sub-scores, and derives qualitative severity.
"""
from __future__ import annotations

import math
from typing import Any


# CVSS v3.1 metric weight definitions
AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS = {"L": 0.77, "H": 0.44}
PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},   # Scope Unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},   # Scope Changed
}
UI_WEIGHTS = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}


def _round_up(val: float) -> float:
    """CVSS Round-up function as defined by FIRST.org."""
    input_val = round(val * 100000)
    if input_val % 10000 == 0:
        return input_val / 100000.0
    return (math.floor(input_val / 10000) + 1) / 10.0


def calculate_cvss_v31(
    attack_vector: str = "N",        # N | A | L | P
    attack_complexity: str = "L",    # L | H
    privileges_required: str = "N",  # N | L | H
    user_interaction: str = "N",     # N | R
    scope: str = "U",                # U | C
    confidentiality: str = "H",      # N | L | H
    integrity: str = "N",            # N | L | H
    availability: str = "N",         # N | L | H
) -> dict[str, Any]:
    """Calculate CVSS v3.1 Base Score and sub-metrics."""
    av = AV_WEIGHTS.get(attack_vector.upper(), 0.85)
    ac = AC_WEIGHTS.get(attack_complexity.upper(), 0.77)
    sc = scope.upper() if scope.upper() in ("U", "C") else "U"
    pr = PR_WEIGHTS[sc].get(privileges_required.upper(), 0.85)
    ui = UI_WEIGHTS.get(user_interaction.upper(), 0.85)

    c = CIA_WEIGHTS.get(confidentiality.upper(), 0.0)
    i = CIA_WEIGHTS.get(integrity.upper(), 0.0)
    a = CIA_WEIGHTS.get(availability.upper(), 0.0)

    # 1. ISS (Impact Sub-Score)
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))

    # 2. Impact
    if sc == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)

    # 3. Exploitability
    exploitability = 8.22 * av * ac * pr * ui

    # 4. Base Score
    if impact <= 0:
        base_score = 0.0
    else:
        if sc == "U":
            base_score = _round_up(min(impact + exploitability, 10.0))
        else:
            base_score = _round_up(min(1.08 * (impact + exploitability), 10.0))

    # Severity rating
    if base_score == 0.0:
        severity = "None"
    elif base_score < 4.0:
        severity = "Low"
    elif base_score < 7.0:
        severity = "Medium"
    elif base_score < 9.0:
        severity = "High"
    else:
        severity = "Critical"

    vector_string = (
        f"CVSS:3.1/AV:{attack_vector.upper()}/AC:{attack_complexity.upper()}/"
        f"PR:{privileges_required.upper()}/UI:{user_interaction.upper()}/"
        f"S:{sc}/C:{confidentiality.upper()}/I:{integrity.upper()}/A:{availability.upper()}"
    )

    return {
        "version": "3.1",
        "base_score": base_score,
        "severity": severity,
        "impact_subscore": round(impact, 2),
        "exploitability_subscore": round(exploitability, 2),
        "vector_string": vector_string,
        "metrics": {
            "attack_vector": attack_vector.upper(),
            "attack_complexity": attack_complexity.upper(),
            "privileges_required": privileges_required.upper(),
            "user_interaction": user_interaction.upper(),
            "scope": sc,
            "confidentiality": confidentiality.upper(),
            "integrity": integrity.upper(),
            "availability": availability.upper(),
        },
    }


def parse_cvss_vector(vector: str) -> dict[str, Any]:
    """Parse CVSS v3.1 vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)."""
    parts = vector.strip().split("/")
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()

    return calculate_cvss_v31(
        attack_vector=metrics.get("AV", "N"),
        attack_complexity=metrics.get("AC", "L"),
        privileges_required=metrics.get("PR", "N"),
        user_interaction=metrics.get("UI", "N"),
        scope=metrics.get("S", "U"),
        confidentiality=metrics.get("C", "H"),
        integrity=metrics.get("I", "N"),
        availability=metrics.get("A", "N"),
    )


def default_cvss_for_vuln(vuln_class_name: str) -> dict[str, Any]:
    """Generate recommended baseline CVSS v3.1 parameters based on vulnerability category."""
    name = (vuln_class_name or "").lower()

    if "idor" in name or "bola" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="L",
            user_interaction="N", scope="U", confidentiality="H", integrity="L", availability="N"
        )
    elif "sql" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="U", confidentiality="H", integrity="H", availability="H"
        )
    elif "xss" in name:
        if "stored" in name:
            return calculate_cvss_v31(
                attack_vector="N", attack_complexity="L", privileges_required="L",
                user_interaction="R", scope="C", confidentiality="L", integrity="L", availability="N"
            )
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="R", scope="C", confidentiality="L", integrity="L", availability="N"
        )
    elif "ssrf" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="C", confidentiality="H", integrity="N", availability="N"
        )
    elif "traversal" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="U", confidentiality="H", integrity="N", availability="N"
        )
    elif "jwt" in name or "auth" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="U", confidentiality="H", integrity="H", availability="N"
        )
    elif "redirect" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="R", scope="C", confidentiality="N", integrity="L", availability="N"
        )
    elif "csrf" in name:
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="R", scope="U", confidentiality="N", integrity="H", availability="N"
        )
    else:
        # Default low/medium for misconfigurations
        return calculate_cvss_v31(
            attack_vector="N", attack_complexity="L", privileges_required="N",
            user_interaction="N", scope="U", confidentiality="L", integrity="N", availability="N"
        )
