"""Hacker playbook registry: per-bug skills, scenarios, and workflows.

Each seeded VulnClass gets one playbook entry keyed by exact class name.
Playbooks are PLANNING guidance only — they never execute requests themselves.
Every probe they describe still goes through the backend scope engine
(default-deny) and Tier B/C human approval before anything active runs.

Structure per entry:
- summary: 1-2 line hacker framing of the bug
- signals: path/param/method hints used to match endpoints to this class
- scenarios: concrete test scenarios (steps, payload family, safety, evidence)
- workflow: ordered lab workflow for the class
- fp_checks: benign explanations to rule out before claiming the bug
- approval: which approval tier active steps need
"""
from __future__ import annotations

from typing import Any

PLAYBOOKS: dict[str, dict[str, Any]] = {
    "IDOR/BOLA": {
        "summary": "Object-level authorization failure: changing an id parameter exposes another user's object.",
        "trigger": "Object URLs with ids (/orders/2, /basket/1): fetch the same object as two roles and diff.",
        "family": "access-control",
        "signals": {
            "paths": ["order", "basket", "user", "account", "profile", "item", "invoice", "address", "payment", "{id}"],
            "params": ["id", "orderId", "basketId", "userId", "accountId"],
            "methods": ["GET", "PUT", "DELETE", "PATCH"],
        },
        "scenarios": [
            {
                "id": "idor-two-role",
                "title": "Two-role object comparison (owner vs attacker)",
                "steps": [
                    "As role A (owner), GET the object URL and record the response.",
                    "Replay the identical URL as role B (attacker) with no other change.",
                    "Diff status + body: identical private data = IDOR signal.",
                ],
                "payload_family": "numeric/UUID id swap (e.g. /api/orders/1 -> /api/orders/2)",
                "safety": "Read-only GETs with two lab accounts; Tier B approval for state-changing methods.",
                "evidence": ["request-a", "request-b", "response-diff", "repro-steps"],
            },
            {
                "id": "idor-method-swap",
                "title": "Method-swap on object endpoint (GET -> PUT/DELETE)",
                "steps": [
                    "Confirm the GET is in-scope and owned by role A.",
                    "Propose (do not auto-run) PUT/DELETE with role B credentials.",
                    "Require human approval; record allow/deny + response.",
                ],
                "payload_family": "same id, different HTTP method",
                "safety": "Tier C approval — state-changing. Lab accounts only.",
                "evidence": ["request-a", "request-b", "response-diff", "repro-steps"],
            },
        ],
        "workflow": ["map id-bearing endpoints", "two-role differential replay", "rule out public/shared objects", "attach A/B diff", "request human review"],
        "fp_checks": ["object is intentionally public/shared", "both roles own the object", "response is an error page identical for everyone", "id is a session-scoped opaque token"],
        "approval": "Tier B for cross-role GET replay; Tier C for PUT/DELETE.",
    },
    "Reflected XSS": {
        "summary": "Untrusted input reflected in the response without encoding; proves with a controlled render, never a live payload against real users.",
        "trigger": "One query param echoed in the response (/search?q=): benign marker first, then lab-browser render proof.",
        "family": "injection",
        "signals": {
            "paths": ["search", "query", "find", "lookup", "redirect", "error"],
            "params": ["q", "query", "search", "keyword", "name", "message", "error"],
            "methods": ["GET"],
        },
        "scenarios": [
            {
                "id": "xss-reflect-detect",
                "title": "Reflection detection with benign marker",
                "steps": [
                    "Send a unique alphanumeric marker (no script) in the parameter.",
                    "Check if the marker reflects verbatim in the response body.",
                    "Note the reflection context: HTML body, attribute, JS string, URL.",
                ],
                "payload_family": "benign marker e.g. XssProbe7d9f (no tags yet)",
                "safety": "Passive: single marker request, fully scope-checked.",
                "evidence": ["request", "response-excerpt", "repro-steps"],
            },
            {
                "id": "xss-render-proof",
                "title": "Controlled render proof in lab browser",
                "steps": [
                    "Only after reflection is confirmed, propose a harmless script (console.log/alert with unique token).",
                    "Render ONLY in the isolated lab browser via Playwright capture (approval-gated).",
                    "Screenshot the token firing; attach as render-proof.",
                ],
                "payload_family": "lab-only <script>console.log('TOKEN')</script> or event-handler variant per context",
                "safety": "Tier B approval; lab browser only, never a shared session.",
                "evidence": ["request", "response-excerpt", "render-proof", "repro-steps"],
            },
        ],
        "workflow": ["benign marker reflection test", "identify output context", "lab-browser render proof", "rule out encoding", "attach proof"],
        "fp_checks": ["output is HTML-encoded (&lt;&gt;&amp;)", "reflection lands in a non-executable context with encoding", "WAF strips tags for all inputs including benign", "marker only reflects in an error page shared by all users"],
        "approval": "Tier A for marker; Tier B for render proof.",
    },
    "Stored XSS": {
        "summary": "Payload persists server-side (comment, profile, review) and fires on later views — higher impact than reflected.",
        "trigger": "User content saved then shown to others (comments, reviews, profile bio): persist an inert marker, verify cross-user render.",
        "family": "injection",
        "signals": {
            "paths": ["comment", "review", "profile", "post", "message", "feedback", "ticket", "note"],
            "params": ["comment", "review", "bio", "message", "content", "description", "title"],
            "methods": ["POST", "PUT", "PATCH"],
        },
        "scenarios": [
            {
                "id": "sxss-store-then-view",
                "title": "Store benign marker, then view as second principal",
                "steps": [
                    "Submit a unique plain-text marker through the store action (role A).",
                    "Fetch the view page as role A and as role B; record both.",
                    "If the marker persists and renders, escalate to render-proof scenario.",
                ],
                "payload_family": "plain-text UUID marker first; lab script tag only after persistence confirmed",
                "safety": "Tier B approval for the store action; marker is inert text.",
                "evidence": ["request", "stored-proof", "render-proof", "repro-steps"],
            },
            {
                "id": "sxss-context-escape",
                "title": "Output-context escape mapping",
                "steps": [
                    "Record exactly where the stored value renders (body, attribute, JS).",
                    "Propose the minimal context-appropriate escape; execute only after approval in lab browser.",
                ],
                "payload_family": "context-specific breakouts (attribute/JS), lab-only",
                "safety": "Tier B; lab data only, clean up the stored marker afterwards if the lab supports it.",
                "evidence": ["request", "stored-proof", "render-proof", "repro-steps"],
            },
        ],
        "workflow": ["find store-then-view flows", "persist inert marker", "verify cross-principal rendering", "lab render proof", "attach stored+render proof"],
        "fp_checks": ["stored value is encoded on output", "view is only visible to the storing principal with no cross-user path", "marker stripped by sanitizer for all inputs", "content renders inside a sandboxed iframe/text preview"],
        "approval": "Tier B for store + render proof.",
    },
    "SQL Injection (error-based)": {
        "summary": "Injected SQL alters query behavior; error differentials between payload and control prove it without exfiltration.",
        "trigger": "Login/search/filter params hitting SQL: quote-probe vs control error differential, then a boolean pair.",
        "family": "injection",
        "signals": {
            "paths": ["login", "search", "product", "user", "order", "filter", "sort"],
            "params": ["q", "search", "username", "email", "id", "sort", "filter", "category"],
            "methods": ["GET", "POST"],
        },
        "scenarios": [
            {
                "id": "sqli-error-differential",
                "title": "Error differential: quote probe vs control",
                "steps": [
                    "Send a control request with a benign value; record status/body.",
                    "Send the same request with a single quote appended; record.",
                    "A DB-error signature (SQL syntax, sqlite/mysql/pg keywords) in probe but not control = signal.",
                ],
                "payload_family": "quote-append probe (') then lab boolean pair (' OR '1'='1 vs ' AND '1'='2)",
                "safety": "Read-only differentials; no UNION/data-extraction payloads without explicit human approval.",
                "evidence": ["request", "db-error-excerpt", "control-request", "repro-steps"],
            },
            {
                "id": "sqli-boolean-confirm",
                "title": "Boolean confirm pair (true vs false condition)",
                "steps": [
                    "Send TRUE-condition and FALSE-condition variants; compare response length/status.",
                    "Consistent divergence across repeats = injection; identical = likely clean.",
                ],
                "payload_family": "boolean pairs on the confirmed injectable parameter",
                "safety": "Tier B; still read-only, rate-limited.",
                "evidence": ["request", "db-error-excerpt", "control-request", "repro-steps"],
            },
        ],
        "workflow": ["quote-probe differential", "boolean confirm pair", "rule out generic 500s", "capture error excerpt + control", "human review"],
        "fp_checks": ["generic 500 page identical for control and probe", "WAF block page (same for any quote)", "client-side validation error, request never reaches SQL", "error text is a framework debug page unrelated to SQL"],
        "approval": "Tier B for boolean-confirm; extraction payloads need explicit human sign-off.",
    },
    "SSRF": {
        "summary": "Server fetches an attacker-influenced URL — prove with a controlled callback (DNS/HTTP) to lab infrastructure, never an internal target.",
        "trigger": "URL-accepting params (fetch, webhook, preview, src): one callback to the lab listener; never metadata or intranet.",
        "family": "injection",
        "signals": {
            "paths": ["fetch", "url", "webhook", "callback", "preview", "import", "proxy", "image", "pdf", "report"],
            "params": ["url", "target", "callback", "webhook", "src", "image", "feed", "path"],
            "methods": ["POST", "PUT", "GET"],
        },
        "scenarios": [
            {
                "id": "ssrf-callback-proof",
                "title": "Outbound callback to lab-controlled listener",
                "steps": [
                    "Point the URL parameter at a lab-controlled listener (unique token subdomain).",
                    "Submit once; check the listener for the token hit (DNS or HTTP).",
                    "Record request + callback hit; never point at cloud metadata or intranet IPs.",
                ],
                "payload_family": "https://<token>.lab-listener.example/ (lab infrastructure only)",
                "safety": "Tier B; lab listener only. FORBIDDEN targets: 169.254.169.254, localhost services, intranet.",
                "evidence": ["request", "dns-http-callback", "repro-steps"],
            },
            {
                "id": "ssrf-parser-differential",
                "title": "Parser-differential screening (allowlist bypass candidates)",
                "steps": [
                    "Test how the server parses odd but legal URLs (user-info, encoded dots, redirect).",
                    "Report parsing quirks as observations, not exploits — no internal probing.",
                ],
                "payload_family": "URL-shape variants against the lab listener only",
                "safety": "Read-only classification; no internal-network fetches.",
                "evidence": ["request", "dns-http-callback", "repro-steps"],
            },
        ],
        "workflow": ["find URL-accepting params", "lab-listener callback test", "parser-differential screen", "attach callback log", "human review"],
        "fp_checks": ["server fetches client-side only (no outbound request observed)", "allowlist blocks everything except fixed domains", "callback hit came from the tester's own browser, not the server", "parameter is a fixed enum/key, not a URL"],
        "approval": "Tier B; metadata/intranet targets are never approved.",
    },
    "SSTI": {
        "summary": "User input evaluated as a template expression — prove with math evaluation (7*7), never with RCE payloads.",
        "trigger": "Free text rendered into pages (greet, preview, name): math-eval probes ({{7*7}} → 49) only.",
        "family": "injection",
        "signals": {
            "paths": ["preview", "template", "render", "greet", "hello", "name", "email", "invoice", "page"],
            "params": ["name", "template", "preview", "message", "greeting", "title", "email"],
            "methods": ["GET", "POST"],
        },
        "scenarios": [
            {
                "id": "ssti-math-eval",
                "title": "Math-evaluation proof ({{7*7}} → 49)",
                "steps": [
                    "Send the inert string {{7*7}} (and #{7*7} / ${7*7} variants one at a time).",
                    "If the response renders 49 where the expression was, the engine evaluates input.",
                    "Stop at math proof — do not escalate to object/CVE payloads without human review.",
                ],
                "payload_family": "{{7*7}}, ${7*7}, #{7*7} — math only",
                "safety": "Read-only math evaluation; no imprimatur/config/dunder payloads.",
                "evidence": ["request", "template-eval-proof", "repro-steps"],
            },
        ],
        "workflow": ["math-eval probe per syntax family", "identify engine from delimiters", "capture eval proof + control", "human review before anything deeper"],
        "fp_checks": ["expression echoes back literally (no evaluation)", "49 appears because the page already contains it", "client-side framework renders it, server output is inert", "caching serves a stale evaluated page"],
        "approval": "Tier B for math probes; anything beyond math needs explicit human approval.",
    },
    "Path Traversal": {
        "summary": "File-path input escapes its directory — prove with a canonical lab file, never /etc/shadow or real secrets.",
        "trigger": "File-serving params (file, path, download): ../ sequences aimed at the lab canary file only.",
        "family": "access-control",
        "signals": {
            "paths": ["ftp", "file", "download", "static", "asset", "image", "doc", "report", "/logs"],
            "params": ["file", "path", "filename", "name", "doc", "page", "template"],
            "methods": ["GET", "POST"],
        },
        "scenarios": [
            {
                "id": "traversal-canonical",
                "title": "Canonical-file proof (lab-known file)",
                "steps": [
                    "Request the in-scope file normally; record the baseline.",
                    "Propose ../ sequences resolving to a lab-known canary file (e.g. Juice Shop ftp/legal.md).",
                    "Success = canary content returned; anything outside the lab root is out of scope.",
                ],
                "payload_family": "../ sequences and encoded variants aimed at the lab canary only",
                "safety": "Tier B; lab canary file only. Never /etc/passwd, SSH keys, or app secrets.",
                "evidence": ["request", "file-content-excerpt", "repro-steps"],
            },
        ],
        "workflow": ["baseline file fetch", "canary traversal probe", "encoding-bypass variants", "capture excerpt", "human review"],
        "fp_checks": ["server normalizes to the safe root for all inputs", "error message identical with and without ../", "file parameter is an enum/id, not a path", "CDN serves the file, app never touches the filesystem"],
        "approval": "Tier B; only lab canary targets.",
    },
    "Open Redirect": {
        "summary": "Unvalidated redirect target — prove via the Location header, never by chaining to a live phishing page.",
        "trigger": "Redirect params (next, to, return): capture the 3xx Location header without following it.",
        "family": "client-side",
        "signals": {
            "paths": ["redirect", "redir", "next", "return", "continue", "login", "logout", "goto"],
            "params": ["to", "next", "url", "redirect", "return", "continue", "target"],
            "methods": ["GET", "POST"],
        },
        "scenarios": [
            {
                "id": "redirect-location-proof",
                "title": "Location-header proof with lab domain",
                "steps": [
                    "Set the redirect parameter to https://lab-example.example/ (inert).",
                    "Do NOT follow the redirect; record the 3xx status + Location header.",
                    "Server-side 3xx to the supplied host = signal.",
                ],
                "payload_family": "absolute lab URL + protocol-relative and // variants",
                "safety": "No-follow (record headers only); Tier A/B, no user interaction.",
                "evidence": ["request", "redirect-location", "repro-steps"],
            },
        ],
        "workflow": ["supply lab redirect target", "capture 3xx + Location without following", "test bypass variants", "attach header proof"],
        "fp_checks": ["redirect is fixed/relative-only (parameter ignored)", "allowlist rewrites to a safe default", "redirect happens client-side in JS with validation", "only same-origin targets produce 3xx"],
        "approval": "Tier A for header capture; Tier B for bypass-variant sweeps.",
    },
    "Broken Authentication": {
        "summary": "Login/session logic flaws (credential stuffing surface, session fixation, verbose errors) — test with lab accounts and rate awareness.",
        "trigger": "Login/session/reset flows: error-oracle user enum plus session-rotation check on lab accounts.",
        "family": "session",
        "signals": {
            "paths": ["login", "signin", "auth", "session", "token", "password", "reset", "register"],
            "params": ["username", "email", "password", "token", "remember", "otp"],
            "methods": ["POST", "GET"],
        },
        "scenarios": [
            {
                "id": "auth-error-oracle",
                "title": "User-enumeration oracle via error differential",
                "steps": [
                    "Attempt login with a lab-reserved nonexistent user; record the error.",
                    "Attempt with an existing lab user + wrong password; record.",
                    "Consistent message/timing divergence = enumeration oracle.",
                ],
                "payload_family": "lab accounts only; 2-3 attempts max, spaced",
                "safety": "Minimal attempts, sliding-window rate limits respected; Tier B.",
                "evidence": ["request", "auth-bypass-proof", "repro-steps"],
            },
            {
                "id": "auth-session-compare",
                "title": "Session-comparison (fixation / post-login rotation)",
                "steps": [
                    "Record the pre-login session token; log in as a lab user.",
                    "Check whether the session rotated; a static token across login = fixation signal.",
                    "Test logout invalidation with the old token.",
                ],
                "payload_family": "own lab session tokens only",
                "safety": "Own sessions only; Tier B.",
                "evidence": ["request", "auth-bypass-proof", "repro-steps"],
            },
        ],
        "workflow": ["error-oracle differential", "session rotation check", "rate-limit observation", "attach session comparison", "human review"],
        "fp_checks": ["generic error + constant-time responses", "lockout/captcha engages immediately", "session rotates correctly on login and dies on logout", "difference is cosmetic (CSS) not content"],
        "approval": "Tier B; brute-force of any kind is never approved.",
    },
    "JWT Issues": {
        "summary": "Weak token validation (alg=none, weak secret, missing checks) — forge variants of your OWN lab token only.",
        "trigger": "Bearer-JWT endpoints (whoami, profile): forge variants of your OWN token only (alg=none, claim tamper).",
        "family": "session",
        "signals": {
            "paths": ["whoami", "profile", "me", "api", "auth", "token", "refresh"],
            "params": ["token", "auth", "jwt", "authorization"],
            "methods": ["GET", "POST"],
        },
        "scenarios": [
            {
                "id": "jwt-alg-none",
                "title": "alg=none / algorithm-confusion screen",
                "steps": [
                    "Decode your own lab JWT (header/payload, no secret needed).",
                    "Propose alg=none and RS→HS variants of YOUR token for approval.",
                    "Accepted forged token = signal; attach token diff (redact signatures).",
                ],
                "payload_family": "self-token forgeries only (alg=none, alg swap, kid variants)",
                "safety": "Tier B; own tokens only, redact secrets before attaching evidence.",
                "evidence": ["request", "token-diff", "repro-steps"],
            },
            {
                "id": "jwt-expiry-tamper",
                "title": "Expiry/claim tamper screen",
                "steps": [
                    "Modify exp/aud/iss in your own token and observe accept/reject.",
                    "Missing-expiry acceptance = finding support.",
                ],
                "payload_family": "claim edits on self-token",
                "safety": "Tier B; own tokens only.",
                "evidence": ["request", "token-diff", "repro-steps"],
            },
        ],
        "workflow": ["decode own token", "none/alg-confusion probe", "claim-tamper screen", "attach redacted token diff"],
        "fp_checks": ["server rejects all forged variants", "key rotation already mitigates the weak path", "token is opaque (not a JWT)", "acceptance is by a mock/dev verifier outside the real auth path"],
        "approval": "Tier B; other users' tokens are never in scope.",
    },
    "CSRF": {
        "summary": "State-changing request without unguessable token — prove with a cross-site replay of your own session.",
        "trigger": "State-changing POST/PUT/DELETE: replay your own request cross-origin-style with the token stripped.",
        "family": "session",
        "signals": {
            "paths": ["transfer", "update", "change", "delete", "create", "order", "basket", "profile", "password", "email"],
            "params": ["amount", "email", "password", "address", "quantity"],
            "methods": ["POST", "PUT", "PATCH", "DELETE"],
        },
        "scenarios": [
            {
                "id": "csrf-cross-site-replay",
                "title": "Cross-site replay of own state-changing request",
                "steps": [
                    "Capture your own state-changing request (lab account).",
                    "Replay it cross-origin style: strip Origin/Referer, drop any CSRF token.",
                    "Server honors it without the token = signal.",
                ],
                "payload_family": "own request, token stripped — no victim interaction",
                "safety": "Tier B; own account, lab data, reversible actions preferred.",
                "evidence": ["request", "state-change-proof", "repro-steps"],
            },
        ],
        "workflow": ["map state-changing endpoints", "check for token/SameSite", "token-stripped replay", "attach state-change proof"],
        "fp_checks": ["per-session CSRF token enforced", "SameSite=Lax/Strict + custom header required", "GET-only or idempotent read", "re-authentication required for the action"],
        "approval": "Tier B; no victim-simulation without human sign-off.",
    },
    "Security Misconfiguration": {
        "summary": "Exposed headers, verbose errors, directory listing, default creds surface — checklist-driven, fully passive.",
        "trigger": "Headers, banners, well-known paths (/api-docs, /metrics): passive GET/OPTIONS audit, zero payloads.",
        "family": "config",
        "signals": {
            "paths": ["admin", "status", "metrics", "debug", "console", ".git", ".env", "swagger", "api-docs"],
            "params": [],
            "methods": ["GET", "OPTIONS"],
        },
        "scenarios": [
            {
                "id": "misconfig-headers",
                "title": "Security-header + banner audit",
                "steps": [
                    "GET / and one API path; record response headers.",
                    "Flag missing HSTS/X-Frame-Options/CSP, verbose Server/X-Powered-By, CORS *.",
                    "Confirm each flag across two requests before filing.",
                ],
                "payload_family": "none — plain GET/OPTIONS",
                "safety": "Tier A passive; zero payloads.",
                "evidence": ["observation", "header-excerpt"],
            },
            {
                "id": "misconfig-exposure",
                "title": "Common exposure sweep (lab paths only)",
                "steps": [
                    "Probe a short list of well-known lab paths (/.git/HEAD is FORBIDDEN — use /api-docs, /metrics, /status).",
                    "Record status codes only; never fetch secret material.",
                ],
                "payload_family": "benign well-known paths, lab only",
                "safety": "Tier A; status-line evidence only, no secret retrieval.",
                "evidence": ["observation", "header-excerpt"],
            },
        ],
        "workflow": ["header/banner audit", "benign exposure sweep", "double-confirm each flag", "file checklist hypothesis"],
        "fp_checks": ["headers set by edge/CDN in production but not in lab (note environment)", "exposure path returns 404 for everyone", "verbose error only in lab debug mode with a ticket to disable", "banner is a honeypot"],
        "approval": "Tier A passive; stays at hypothesis ceiling without human review.",
    },
}


def get_playbook(vuln_name: str) -> dict | None:
    """Effective built-in playbook for an exact VulnClass name, or None.

    Returns a copy with open-source references attached (never the live dict).
    """
    from backend.app.playbooks.references import attach_references

    pb = PLAYBOOKS.get(vuln_name)
    return attach_references(dict(pb), vuln_name) if pb else None


def playbook_coverage() -> dict[str, bool]:
    """Map every playbook key to whether it exists (for tests/health)."""
    return {k: bool(v.get("scenarios")) for k, v in PLAYBOOKS.items()}


# ---------------------------------------------------------------------------
# DB overrides: operator edits from the UI. Registry stays the built-in default.
# ---------------------------------------------------------------------------
def _override_to_playbook(row, vuln_name: str = "") -> dict[str, Any]:
    import json as _json

    from backend.app.playbooks.references import attach_references

    def _loads(raw: str, fallback):
        try:
            v = _json.loads(raw or "")
            return v if v else fallback
        except Exception:
            return fallback

    pb = {
        "summary": row.summary or "",
        "signals": _loads(row.signals_json, {"paths": [], "params": [], "methods": []}),
        "scenarios": _loads(row.scenarios_json, []),
        "workflow": _loads(row.workflow_json, []),
        "fp_checks": _loads(row.fp_checks_json, []),
        "approval": row.approval or "",
        "trigger": (getattr(row, "trigger", "") or "").strip() or PLAYBOOKS.get(vuln_name, {}).get("trigger", ""),
        "family": (getattr(row, "family", "") or "").strip() or PLAYBOOKS.get(vuln_name, {}).get("family", ""),
    }
    return attach_references(pb, vuln_name) if vuln_name else pb


def effective_playbooks(session=None) -> dict[str, dict[str, Any]]:
    """Registry overlaid with DB overrides. Never raises — falls back to registry."""
    effective: dict[str, dict[str, Any]] = dict(PLAYBOOKS)
    try:
        from sqlmodel import select

        from backend.app.db.models import VulnClass, VulnClassPlaybook

        def _apply(s) -> None:
            rows = s.exec(select(VulnClassPlaybook)).all()
            if not rows:
                return
            vc_by_id = {v.id: v.name for v in s.exec(select(VulnClass)).all()}
            for r in rows:
                name = vc_by_id.get(r.vuln_class_id)
                if name and name in effective:
                    effective[name] = _override_to_playbook(r, name)

        if session is not None:
            _apply(session)
        else:
            from backend.app.db.session import get_db_session
            with get_db_session() as s:
                _apply(s)
    except Exception:
        pass
    return effective


def resolve_playbook(vuln_name: str, session=None) -> dict | None:
    """Effective playbook for a class name (override wins, else registry)."""
    if session is None:
        pb = effective_playbooks().get(vuln_name)
        return pb
    # Fast path with the caller's session, no extra connection.
    try:
        from sqlmodel import select

        from backend.app.db.models import VulnClass, VulnClassPlaybook

        vc = session.exec(select(VulnClass).where(VulnClass.name == vuln_name)).first()
        if vc:
            row = session.exec(
                select(VulnClassPlaybook).where(VulnClassPlaybook.vuln_class_id == vc.id)
            ).first()
            if row:
                return _override_to_playbook(row, vuln_name)
    except Exception:
        pass
    return get_playbook(vuln_name)


def is_customized(vuln_class_id: int, session) -> bool:
    """Whether a DB override row exists for this class."""
    try:
        from sqlmodel import select

        from backend.app.db.models import VulnClassPlaybook

        return session.exec(
            select(VulnClassPlaybook).where(VulnClassPlaybook.vuln_class_id == vuln_class_id)
        ).first() is not None
    except Exception:
        return False


def match_endpoint_to_classes(method: str, path: str, params: list[str] | None = None) -> list[tuple[str, int, str]]:
    """Score every playbook against an endpoint's signals.

    Returns [(vuln_name, score, reason)] sorted by score desc, score > 0 only.
    Path hits weigh 2, param hits 3 (params are more specific), method hit 1.
    A path or param hit is required — method alone never matches, so
    unrelated endpoints (e.g. /healthz) return no playbooks instead of noise.
    """
    return _match_against(PLAYBOOKS, method, path, params)


def match_effective(method: str, path: str, params: list[str] | None = None, session=None) -> list[tuple[str, int, str]]:
    """Same scoring over effective playbooks (DB overrides included)."""
    return _match_against(effective_playbooks(session), method, path, params)


def _match_against(table: dict[str, dict[str, Any]], method: str, path: str, params: list[str] | None = None) -> list[tuple[str, int, str]]:
    pl = (path or "").lower()
    prm = [(p or "").lower() for p in (params or [])]
    m = (method or "").upper()
    out: list[tuple[str, int, str]] = []
    for name, pb in table.items():
        sig = pb.get("signals", {})
        score = 0
        signal = 0
        hits: list[str] = []
        for h in sig.get("paths", []):
            if h and h.lower() in pl:
                score += 2
                signal += 2
                hits.append(f"path:{h}")
        for h in sig.get("params", []):
            if h and any(h.lower() == p or h.lower() in p for p in prm):
                score += 3
                signal += 3
                hits.append(f"param:{h}")
        if signal > 0 and m in sig.get("methods", []):
            score += 1
        if signal > 0:
            out.append((name, score, ",".join(hits)))
    out.sort(key=lambda t: -t[1])
    return out


# ---------------------------------------------------------------------------
# Layer 0 — router card + typed edges ("which skill do I read, and next?").
#
# Scale policy (see docs/skill-routing.md): flat trigger index while the
# library is small (routing stays one hop, ~25 tokens/skill). The matcher
# scans compiled signals in O(total signals) — microseconds per class —
# so this stays efficient into the hundreds of skills. Past ~500 skills
# (or with cross-skill prerequisite chains), replace _match_against with
# vector/graph retrieval behind the same match_effective interface.
# ---------------------------------------------------------------------------
FAMILIES = ("access-control", "injection", "session", "client-side", "config")

# (source, relation, target, reason). Relations: requires (prerequisite),
# builds-on (techniques transfer), alternative-to (triage fork).
EDGES: list[tuple[str, str, str, str]] = [
    ("Stored XSS", "builds-on", "Reflected XSS",
     "output-context escape techniques transfer directly"),
    ("SSTI", "alternative-to", "SQL Injection (error-based)",
     "same text inputs, different engine: no SQL errors → try math-eval"),
    ("SSRF", "alternative-to", "Open Redirect",
     "URL-accepting param: server-fetch vs browser-redirect decides which applies"),
    ("Open Redirect", "alternative-to", "SSRF",
     "URL-accepting param: browser-redirect vs server-fetch decides which applies"),
    ("CSRF", "requires", "Broken Authentication",
     "need a valid lab session before the token-stripped replay"),
    ("JWT Issues", "builds-on", "Broken Authentication",
     "session-handling baseline first, then token forgery"),
    ("Path Traversal", "alternative-to", "IDOR/BOLA",
     "id-bearing endpoint: object access vs file access"),
    ("Broken Authentication", "builds-on", "Security Misconfiguration",
     "banners and verbose errors map the auth surface first"),
]


def router_card(session=None) -> list[dict[str, str]]:
    """Always-loadable skill index: name + family + trigger + wstg_id.

    ~25 tokens per skill. The LLM reads this to pick a playbook, then loads
    the full playbook via request_test_plan / playbook endpoint (Layer 1).
    Uses effective playbooks so operator trigger edits are reflected.
    """
    from backend.app.playbooks.references import REFERENCES

    table = effective_playbooks(session) if session is not None else PLAYBOOKS
    card = []
    for name, pb in table.items():
        card.append({
            "name": name,
            "family": pb.get("family", ""),
            "trigger": pb.get("trigger", pb.get("summary", "")),
            "wstg_id": REFERENCES.get(name, {}).get("wstg_id", ""),
        })
    return card


def router_text(session=None) -> str:
    """One-line-per-skill rendering for system prompts and HUNT.md."""
    return "\n".join(
        f"- {r['name']} [{r['family']}] ({r['wstg_id'] or 'no-wstg'}): {r['trigger']}"
        for r in router_card(session)
    )


def suggested_next_for(vuln_name: str) -> list[dict[str, str]]:
    """Typed 'read next' suggestions for a playbook (relation + reason)."""
    out = []
    for src, rel, tgt, reason in EDGES:
        if src == vuln_name and tgt in PLAYBOOKS:
            out.append({"vuln_class": tgt, "relation": rel, "reason": reason})
    return out


# Revision counter so long-lived clients (MCP agents) can cache the router
# card and re-fetch only when it changes. Bumped on every PUT/DELETE.
_playbook_revision = 0


def bump_playbook_revision() -> int:
    global _playbook_revision
    _playbook_revision += 1
    return _playbook_revision


def playbook_revision() -> int:
    return _playbook_revision
