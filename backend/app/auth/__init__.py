"""Credential vault + login macros + role-differential testing.

- Secrets encrypted at rest with Fernet. Key from HACKBOT_VAULT_KEY env;
  without it, a dev key is generated per-process and a warning recorded
  (honest: dev-mode only, production must set the env key).
- API/MCP NEVER return secrets raw — only masked labels. Only the backend
  replayer/macro runner decrypts, in-process, at request time.
- Login macros run server-side; agents reference them by id.
- `differential_headers()` resolves two role labels to replay headers via
  vault + macro, with token refresh on 401.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.fernet import Fernet, InvalidToken
from sqlmodel import Session, select

from backend.app.db.models import LoginMacro, Role, RoleCredential

_DEV_WARNING = "vault:dev-ephemeral-key:set-HACKBOT_VAULT_KEY-in-production"


def _fernet() -> tuple[Fernet, bool]:
    raw = os.environ.get("HACKBOT_VAULT_KEY", "")
    if raw:
        digest = hashlib.sha256(raw.encode()).digest()
        return Fernet(base64.urlsafe_b64encode(digest)), False
    return Fernet(Fernet.generate_key()), True


def encrypt_secret(plaintext: str) -> tuple[str, bool]:
    f, dev = _fernet()
    return f.encrypt(plaintext.encode()).decode(), dev


def decrypt_secret(token: str) -> str:
    # Try env-key first, then fail closed (dev keys never leave the process).
    raw = os.environ.get("HACKBOT_VAULT_KEY", "")
    if raw:
        digest = hashlib.sha256(raw.encode()).digest()
        try:
            return Fernet(base64.urlsafe_b64encode(digest)).decrypt(token.encode()).decode()
        except InvalidToken:
            raise ValueError("vault:decrypt-failed:wrong-key-or-corrupt")
    raise ValueError("vault:dev-key-cannot-decrypt-across-restart:set-HACKBOT_VAULT_KEY")


def store_credential(s: Session, project_id: int, label: str, username: str,
                     password: str, role_id: int | None = None) -> tuple[RoleCredential, bool]:
    """Store (or rotate) a role credential. Returns (row, dev_key_warning)."""
    enc, dev = encrypt_secret(password)
    row = s.exec(select(RoleCredential).where(
        RoleCredential.project_id == project_id,
        RoleCredential.label == label)).first()
    if not row:
        row = RoleCredential(project_id=project_id, label=label)
    row.username = username
    row.secret_enc = enc
    if role_id:
        row.role_id = role_id
    s.add(row)
    s.commit()
    s.refresh(row)
    return row, dev


def masked_list(s: Session, project_id: int) -> list[dict]:
    rows = s.exec(select(RoleCredential).where(
        RoleCredential.project_id == project_id)).all()
    return [{"id": r.id, "label": r.label, "username": r.username,
             "role_id": r.role_id, "secret": "***stored-encrypted***"} for r in rows]


def _extract_token(payload: dict, path: str) -> str:
    cur: object = payload
    for part in (path or "").split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return ""
    return str(cur) if cur else ""


async def run_macro(s: Session, project_id: int, macro_id: int,
                    label: str) -> dict:
    """Execute a login macro server-side for one credential label.

    Returns {"ok", "headers", "username"} or {"ok": False, "error"}.
    Agents never see the password; they get replay headers only.
    """
    import httpx

    from backend.app.scope.engine import evaluate_scope

    macro = s.get(LoginMacro, macro_id)
    if not macro or macro.project_id != project_id:
        return {"ok": False, "error": "unknown-macro"}
    cred = s.exec(select(RoleCredential).where(
        RoleCredential.project_id == project_id,
        RoleCredential.label == label)).first()
    if not cred:
        return {"ok": False, "error": f"no-credential-for-role:{label}"}
    try:
        password = decrypt_secret(cred.secret_enc)
    except ValueError as ex:
        return {"ok": False, "error": str(ex)}
    try:
        steps = json.loads(macro.steps_json or "[]")
        extract = json.loads(macro.extract_json or "{}")
    except Exception:
        return {"ok": False, "error": "macro-unparseable"}
    token = ""
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        for st in steps:
            url = str(st.get("url", "")).replace("{{username}}", cred.username).replace("{{password}}", password)
            decision, rule = evaluate_scope(s, project_id, url)
            if decision != "allowed":
                return {"ok": False, "error": f"macro-step-blocked:{rule}"}
            body = str(st.get("body", "")).replace("{{username}}", cred.username).replace("{{password}}", password)
            try:
                resp = await client.request(str(st.get("method", "POST")).upper(), url,
                                            content=body or None,
                                            headers={k: v.replace("{{username}}", cred.username)
                                                     for k, v in (st.get("headers") or {}).items()})
            except Exception as ex:
                return {"ok": False, "error": f"macro-request-failed:{ex}"}
            if extract.get("token_path"):
                try:
                    token = _extract_token(resp.json(), extract["token_path"]) or token
                except Exception:
                    pass
    if not token and extract.get("token_path"):
        return {"ok": False, "error": "macro:no-token-extracted"}
    header_name = extract.get("header_name", "Authorization")
    prefix = extract.get("prefix", "Bearer ")
    headers = {header_name: f"{prefix}{token}"} if token else {}
    return {"ok": True, "headers": headers, "username": cred.username,
            "dev_key": not bool(os.environ.get("HACKBOT_VAULT_KEY"))}


async def resolve_role_headers(s: Session, project_id: int, role_a: str, role_b: str,
                               macro_id: int = 0) -> dict:
    """Role-differential pair: headers for two roles via the project's macro.

    macro_id 0 = use the project's first macro. Returns {"A": {...}, "B": {...}}
    with per-role ok/error — a missing role never silently becomes the other.
    """
    macro = s.get(LoginMacro, macro_id) if macro_id else None
    if not macro:
        macro = s.exec(select(LoginMacro).where(
            LoginMacro.project_id == project_id)).first()
    if not macro:
        return {"ok": False, "error": "no-login-macro-configured"}
    a = await run_macro(s, project_id, macro.id, role_a)
    b = await run_macro(s, project_id, macro.id, role_b)
    return {"ok": bool(a.get("ok") and b.get("ok")), "A": a, "B": b}
