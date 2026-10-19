"""Open-source reference links for hacker playbooks (verified, versioned).

Sources (see docs/references.md for full attribution):
- OWASP WSTG v4.2 (CC-BY-SA-4.0): versioned methodology links, exactly as the
  WSTG team requests (WSTG-v42-<CAT>-<NUM> format, pinned v42 URLs).
- PayloadsAllTheThings, MIT (c) 2019 Swissky: payload/bypass folders.

Verified against the live repos (filenames pulled from the v4.2 tag tree and
the PATT root listing). Run `python -m backend.app.playbooks.check_references`
to re-validate every URL.
"""
from __future__ import annotations

_WSTG = "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing"
_PATT = "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master"


def _w(cat: str, page: str) -> str:
    return f"{_WSTG}/{cat}/{page}"


def _p(folder: str) -> str:
    return f"{_PATT}/{folder.replace(' ', '%20')}"


REFERENCES: dict[str, dict[str, object]] = {
    "IDOR/BOLA": {
        "wstg_id": "WSTG-v42-ATHZ-04",
        "references": [
            {"label": "WSTG v4.2: Testing for Insecure Direct Object References", "url": _w("05-Authorization_Testing", "04-Testing_for_Insecure_Direct_Object_References")},
            {"label": "PayloadsAllTheThings: Insecure Direct Object References", "url": _p("Insecure Direct Object References")},
        ],
    },
    "Reflected XSS": {
        "wstg_id": "WSTG-v42-INPV-01",
        "references": [
            {"label": "WSTG v4.2: Testing for Reflected Cross Site Scripting", "url": _w("07-Input_Validation_Testing", "01-Testing_for_Reflected_Cross_Site_Scripting")},
            {"label": "PayloadsAllTheThings: XSS Injection", "url": _p("XSS Injection")},
        ],
    },
    "Stored XSS": {
        "wstg_id": "WSTG-v42-INPV-02",
        "references": [
            {"label": "WSTG v4.2: Testing for Stored Cross Site Scripting", "url": _w("07-Input_Validation_Testing", "02-Testing_for_Stored_Cross_Site_Scripting")},
            {"label": "PayloadsAllTheThings: XSS Injection", "url": _p("XSS Injection")},
        ],
    },
    "SQL Injection (error-based)": {
        "wstg_id": "WSTG-v42-INPV-05",
        "references": [
            {"label": "WSTG v4.2: Testing for SQL Injection", "url": _w("07-Input_Validation_Testing", "05-Testing_for_SQL_Injection")},
            {"label": "PayloadsAllTheThings: SQL Injection", "url": _p("SQL Injection")},
        ],
    },
    "SSRF": {
        "wstg_id": "WSTG-v42-INPV-19",
        "references": [
            {"label": "WSTG v4.2: Testing for Server-Side Request Forgery", "url": _w("07-Input_Validation_Testing", "19-Testing_for_Server-Side_Request_Forgery")},
            {"label": "PayloadsAllTheThings: Server Side Request Forgery", "url": _p("Server Side Request Forgery")},
        ],
    },
    "SSTI": {
        "wstg_id": "WSTG-v42-INPV-18",
        "references": [
            {"label": "WSTG v4.2: Testing for Server-side Template Injection", "url": _w("07-Input_Validation_Testing", "18-Testing_for_Server-side_Template_Injection")},
            {"label": "PayloadsAllTheThings: Server Side Template Injection", "url": _p("Server Side Template Injection")},
        ],
    },
    "Path Traversal": {
        "wstg_id": "WSTG-v42-ATHZ-01",
        "references": [
            {"label": "WSTG v4.2: Testing Directory Traversal File Include", "url": _w("05-Authorization_Testing", "01-Testing_Directory_Traversal_File_Include")},
            {"label": "PayloadsAllTheThings: Directory Traversal", "url": _p("Directory Traversal")},
        ],
    },
    "Open Redirect": {
        "wstg_id": "WSTG-v42-CLNT-04",
        "references": [
            {"label": "WSTG v4.2: Testing for Client-side URL Redirect", "url": _w("11-Client-side_Testing", "04-Testing_for_Client-side_URL_Redirect")},
            {"label": "PayloadsAllTheThings: Open Redirect", "url": _p("Open Redirect")},
        ],
    },
    "Broken Authentication": {
        "wstg_id": "WSTG-v42-ATHN-04",
        "references": [
            {"label": "WSTG v4.2: Testing for Bypassing Authentication Schema", "url": _w("04-Authentication_Testing", "04-Testing_for_Bypassing_Authentication_Schema")},
            {"label": "PayloadsAllTheThings: Brute Force Rate Limit", "url": _p("Brute Force Rate Limit")},
        ],
    },
    "JWT Issues": {
        # No dedicated JWT page exists in WSTG v4.2 — PATT only (verified folder).
        "wstg_id": "",
        "references": [
            {"label": "PayloadsAllTheThings: JSON Web Token", "url": _p("JSON Web Token")},
        ],
    },
    "CSRF": {
        "wstg_id": "WSTG-v42-SESS-05",
        "references": [
            {"label": "WSTG v4.2: Testing for Cross Site Request Forgery", "url": _w("06-Session_Management_Testing", "05-Testing_for_Cross_Site_Request_Forgery")},
            {"label": "PayloadsAllTheThings: Cross-Site Request Forgery", "url": _p("Cross-Site Request Forgery")},
        ],
    },
    "Security Misconfiguration": {
        "wstg_id": "WSTG-v42-CONF-02",
        "references": [
            {"label": "WSTG v4.2: Test Application Platform Configuration", "url": _w("02-Configuration_and_Deployment_Management_Testing", "02-Test_Application_Platform_Configuration")},
            {"label": "WSTG v4.2: Test HTTP Strict Transport Security", "url": _w("02-Configuration_and_Deployment_Management_Testing", "07-Test_HTTP_Strict_Transport_Security")},
        ],
    },
}


def attach_references(playbook: dict, vuln_name: str) -> dict:
    """Return a copy of the playbook with wstg_id + references attached."""
    ref = REFERENCES.get(vuln_name, {"wstg_id": "", "references": []})
    return {**playbook, "wstg_id": ref["wstg_id"], "references": ref["references"]}


def all_reference_urls() -> list[tuple[str, str, str]]:
    """(vuln_name, label, url) for every reference — used by the link checker."""
    out: list[tuple[str, str, str]] = []
    for name, ref in REFERENCES.items():
        for r in ref["references"]:  # type: ignore[union-attr]
            out.append((name, r["label"], r["url"]))  # type: ignore[typeddict-item]
    return out
