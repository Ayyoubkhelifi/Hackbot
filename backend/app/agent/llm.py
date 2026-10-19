"""LLM adapter for in-app reasoning with dynamic UI configuration.

Allows researchers to configure an OpenAI, Anthropic, Gemini, or
OpenRouter API key directly through the web dashboard UI or through
environment variables. OpenRouter acts as a universal gateway, so any
model id listed at https://openrouter.ai/models (e.g.
"anthropic/claude-3.5-sonnet", "openai/gpt-4o", "meta-llama/...:free")
works when the openrouter provider is selected.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Optional

import httpx

from backend.app.core.config import settings
from backend.app.evidence.redaction import redact_text

OPENROUTER_BASE = "https://openrouter.ai/api/v1"
OPENROUTER_MODELS_URL = f"{OPENROUTER_BASE}/models"
OPENROUTER_CHAT_URL = f"{OPENROUTER_BASE}/chat/completions"

SUPPORTED_PROVIDERS = ("openai", "anthropic", "gemini", "openrouter", "none")

# Fallback ids used when the live OpenRouter catalog is unreachable.
OPENROUTER_FALLBACK_MODELS: list[str] = [
    "openai/gpt-4o-mini",
    "openai/gpt-4o",
    "anthropic/claude-3.5-sonnet",
    "google/gemini-flash-1.5",
    "meta-llama/llama-3.3-70b-instruct",
    "meta-llama/llama-3.3-70b-instruct:free",
    "mistralai/mistral-large",
    "deepseek/deepseek-chat",
]

# Cached live catalog: {"fetched_at": float, "models": [...]}
_openrouter_models_cache: dict[str, Any] = {"fetched_at": 0.0, "models": []}
OPENROUTER_CACHE_TTL_S = 3600.0

# In-memory runtime LLM configuration set from Dashboard UI
_runtime_llm_config: dict[str, str] = {
    "provider": "",
    "api_key": "",
    "model": "",
}


def mask_key(k: str) -> str:
    """Mask sensitive API key for safe UI display (e.g. sk-ant••••••••1234)."""
    if not k:
        return ""
    if len(k) <= 8:
        return "••••••••"
    return f"{k[:6]}••••••••{k[-4:]}"


def get_configured_provider(project_id: int | None = None, session=None) -> tuple[str, str, str]:
    """Detect configured LLM provider, API key, and model.

    Priority:
    1. Per-project override (when use_global_llm=False and a key is stored)
    2. Runtime config set via Dashboard UI (global)
    3. Settings / Environment variables (global)

    Returns:
        (provider_name, api_key, model_name)
    """
    # 1. Per-project override
    if project_id is not None:
        try:
            proj = _get_project_llm_override(project_id, session)
            if proj is not None:
                return proj
        except Exception:
            pass

    # 2. Runtime UI config (global)
    if _runtime_llm_config["provider"] and _runtime_llm_config["api_key"]:
        return (
            _runtime_llm_config["provider"],
            _runtime_llm_config["api_key"],
            _runtime_llm_config["model"],
        )

    # 2. Environment / Settings
    openrouter_key = getattr(settings, "openrouter_api_key", "") or os.environ.get("OPENROUTER_API_KEY", "")
    if openrouter_key:
        return "openrouter", openrouter_key, settings.ai_model or _default_model_for("openrouter")

    anthropic_key = settings.anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
    if anthropic_key:
        return "anthropic", anthropic_key, settings.ai_model or "claude-3-5-sonnet-20241022"

    openai_key = settings.openai_api_key or os.environ.get("OPENAI_API_KEY", "")
    if openai_key:
        return "openai", openai_key, settings.ai_model or "gpt-4o-mini"

    gemini_key = settings.gemini_api_key or os.environ.get("GEMINI_API_KEY", "")
    if gemini_key:
        return "gemini", gemini_key, settings.ai_model or "gemini-1.5-flash"

    return "none", "", ""


def _get_project_llm_override(project_id: int, session=None) -> tuple[str, str, str] | None:
    """Return per-project (provider, key, model) or None if project uses global.

    Accepts an optional SQLModel session to avoid opening a new connection
    on every call. Returns None when no override row exists, when
    use_global_llm is True, or when no key is stored.
    """
    from backend.app.db.models import ProjectSettings

    def _lookup(s) -> tuple[str, str, str] | None:
        # ProjectSettings uses project_id as unique lookup (not PK)
        from sqlmodel import select
        row = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == project_id)).first()
        if not row or row.use_global_llm:
            return None
        if not row.llm_provider or not row.llm_api_key:
            return None
        return (row.llm_provider, row.llm_api_key, row.llm_model or _default_model_for(row.llm_provider))

    if session is not None:
        return _lookup(session)
    try:
        from backend.app.db.session import get_db_session
        with get_db_session() as s:
            return _lookup(s)
    except Exception:
        return None


def get_llm_status(project_id: int | None = None, session=None) -> dict[str, Any]:
    """Return status of currently configured LLM provider for UI consumption.

    When project_id is given, resolves the effective config for that project
    (override or global fallback) and reports source as project_override,
    dashboard_ui, env, or none. Also reports use_global_llm so the UI can
    render the inheritance toggle.
    """
    use_global = True
    if project_id is not None:
        try:
            from sqlmodel import select
            from backend.app.db.models import ProjectSettings

            def _flag(s) -> bool:
                row = s.exec(select(ProjectSettings).where(ProjectSettings.project_id == project_id)).first()
                return row.use_global_llm if row else True

            if session is not None:
                use_global = _flag(session)
            else:
                from backend.app.db.session import get_db_session
                with get_db_session() as s:
                    use_global = _flag(s)
        except Exception:
            use_global = True

    provider, key, model = get_configured_provider(project_id=project_id, session=session)
    is_active = provider != "none" and bool(key)
    if project_id is not None and not use_global and is_active:
        source = "project_override"
    else:
        source = "dashboard_ui" if _runtime_llm_config["provider"] else ("env" if is_active else "none")
    return {
        "configured": is_active,
        "provider": provider,
        "masked_key": mask_key(key),
        "model": model or _default_model_for(provider),
        "source": source,
        "project_id": project_id,
        "use_global_llm": use_global,
    }


def _default_model_for(provider: str) -> str:
    if provider == "openai":
        return "gpt-4o-mini"
    elif provider == "anthropic":
        return "claude-3-5-sonnet-20241022"
    elif provider == "gemini":
        return "gemini-1.5-flash"
    elif provider == "openrouter":
        return "openai/gpt-4o-mini"
    return ""


def get_supported_providers() -> list[dict[str, str]]:
    """Provider catalog consumed by the dashboard model picker."""
    return [
        {"id": "openrouter", "label": "OpenRouter (all models)", "default_model": _default_model_for("openrouter"), "key_prefix": "sk-or-v1-"},
        {"id": "anthropic", "label": "Anthropic Claude", "default_model": _default_model_for("anthropic"), "key_prefix": "sk-ant-"},
        {"id": "openai", "label": "OpenAI GPT", "default_model": _default_model_for("openai"), "key_prefix": "sk-"},
        {"id": "gemini", "label": "Google Gemini", "default_model": _default_model_for("gemini"), "key_prefix": "AIza"},
    ]


def set_runtime_llm_config(provider: str, api_key: str, model: str = "", persist_env: bool = True) -> dict[str, Any]:
    """Save API key and provider from Dashboard UI and persist to local .env."""
    global _runtime_llm_config
    prov = provider.lower().strip()
    key = api_key.strip()
    mod = model.strip() or _default_model_for(prov)

    if prov not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported provider: {provider}")

    _runtime_llm_config = {
        "provider": prov if key else "none",
        "api_key": key,
        "model": mod,
    }

    # Optionally persist to .env
    if persist_env and key and prov != "none":
        _persist_key_to_env(prov, key, mod)

    return get_llm_status()


def clear_runtime_llm_config() -> dict[str, Any]:
    """Clear in-app API key and revert to heuristic mode."""
    global _runtime_llm_config
    _runtime_llm_config = {"provider": "", "api_key": "", "model": ""}
    return get_llm_status()


def _persist_key_to_env(provider: str, key: str, model: str) -> None:
    """Best-effort update of local .env file so keys survive restarts."""
    try:
        env_path = Path(".env")
        if not env_path.exists():
            backend_env = Path("backend/.env")
            if backend_env.exists():
                env_path = backend_env

        content = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
        lines = content.splitlines()

        var_map = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "gemini": "GEMINI_API_KEY",
            "openrouter": "OPENROUTER_API_KEY",
        }
        target_var = var_map.get(provider)
        if not target_var:
            return

        new_lines: list[str] = []
        found_key = False
        found_model = False

        for line in lines:
            if line.startswith(f"{target_var}="):
                new_lines.append(f"{target_var}={key}")
                found_key = True
            elif line.startswith("AI_MODEL=") and model:
                new_lines.append(f"AI_MODEL={model}")
                found_model = True
            else:
                new_lines.append(line)

        if not found_key:
            new_lines.append(f"{target_var}={key}")
        if model and not found_model:
            new_lines.append(f"AI_MODEL={model}")

        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    except Exception:
        pass


async def test_llm_connection(provider: str, key: str, model: str = "") -> dict[str, Any]:
    """Perform a lightweight test request to verify API key validity."""
    prov = provider.lower().strip()
    k = key.strip()
    m = model.strip() or _default_model_for(prov)

    if not k:
        return {"valid": False, "error": "API key cannot be empty"}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            if prov == "openai":
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "messages": [{"role": "user", "content": "ping"}],
                        "max_tokens": 5,
                    },
                )
                if resp.status_code == 200:
                    return {"valid": True, "message": f"Successfully authenticated with OpenAI ({m})"}
                return {"valid": False, "error": f"OpenAI error {resp.status_code}: {resp.text[:300]}"}

            elif prov == "anthropic":
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": k,
                        "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": m,
                        "messages": [{"role": "user", "content": "ping"}],
                        "max_tokens": 5,
                    },
                )
                if resp.status_code == 200:
                    return {"valid": True, "message": f"Successfully authenticated with Anthropic ({m})"}
                return {"valid": False, "error": f"Anthropic error {resp.status_code}: {resp.text[:300]}"}

            elif prov == "gemini":
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={k}",
                    headers={"Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": "ping"}]}]},
                )
                if resp.status_code == 200:
                    return {"valid": True, "message": f"Successfully authenticated with Gemini ({m})"}
                return {"valid": False, "error": f"Gemini error {resp.status_code}: {resp.text[:300]}"}

            elif prov == "openrouter":
                # OpenRouter is OpenAI-compatible; any catalog model id is valid.
                resp = await client.post(
                    OPENROUTER_CHAT_URL,
                    headers=_openrouter_headers(k),
                    json={
                        "model": m,
                        "messages": [{"role": "user", "content": "ping"}],
                        "max_tokens": 5,
                    },
                )
                if resp.status_code == 200:
                    return {"valid": True, "message": f"Successfully authenticated with OpenRouter ({m})"}
                return {"valid": False, "error": f"OpenRouter error {resp.status_code}: {resp.text[:300]}"}

            return {"valid": False, "error": f"Unsupported provider: {prov}"}
    except Exception as ex:
        return {"valid": False, "error": f"Connection error: {str(ex)}"}


async def query_llm(prompt: str, system_prompt: str = "", project_id: int | None = None) -> Optional[str]:
    """Execute LLM completion using the currently active provider and key."""
    provider, key, model = get_configured_provider(project_id=project_id)
    if provider == "none" or not key:
        return None

    sanitized_prompt, _ = redact_text(prompt)

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            if provider == "openai":
                m = model or "gpt-4o-mini"
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "messages": [
                            {"role": "system", "content": system_prompt or "You are an ethical web security researcher assessing an authorized lab target."},
                            {"role": "user", "content": sanitized_prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": 800,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["choices"][0]["message"]["content"]

            elif provider == "anthropic":
                m = model or "claude-3-5-sonnet-20241022"
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "system": system_prompt or "You are an ethical web security researcher assessing an authorized lab target.",
                        "messages": [{"role": "user", "content": sanitized_prompt}],
                        "max_tokens": 800,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["content"][0]["text"]

            elif provider == "gemini":
                m = model or "gemini-1.5-flash"
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={key}",
                    headers={"Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": f"{system_prompt}\n\n{sanitized_prompt}"}]}]},
                )
                if resp.status_code == 200:
                    return resp.json()["candidates"][0]["content"]["parts"][0]["text"]

            elif provider == "openrouter":
                # Universal gateway: OpenAI-compatible chat API, any model id works.
                m = model or _default_model_for("openrouter")
                resp = await client.post(
                    OPENROUTER_CHAT_URL,
                    headers=_openrouter_headers(key),
                    json={
                        "model": m,
                        "messages": [
                            {"role": "system", "content": system_prompt or "You are an ethical web security researcher assessing an authorized lab target."},
                            {"role": "user", "content": sanitized_prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": 800,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["choices"][0]["message"]["content"]

    except Exception:
        return None

    return None


def _openrouter_headers(key: str) -> dict[str, str]:
    """Auth + attribution headers recommended by OpenRouter docs."""
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    referer = os.environ.get("OPENROUTER_REFERER", "http://localhost:5173")
    title = os.environ.get("OPENROUTER_TITLE", "AegisAI")
    if referer:
        headers["HTTP-Referer"] = referer
    if title:
        headers["X-Title"] = title
    return headers


async def list_openrouter_models(force_refresh: bool = False) -> dict[str, Any]:
    """Return the live OpenRouter catalog (all model ids) with hourly cache.

    Public endpoint needs no API key. On network failure the cached or
    fallback list is returned with source="cache"/"fallback" so the UI
    can still offer a free-text model field for any id.
    """
    now = time.monotonic()
    cached = _openrouter_models_cache.get("models") or []
    fresh = cached and (now - float(_openrouter_models_cache.get("fetched_at", 0.0)) < OPENROUTER_CACHE_TTL_S)
    if cached and (fresh or not force_refresh):
        return {"models": cached, "count": len(cached), "source": "cache"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(OPENROUTER_MODELS_URL)
        if resp.status_code == 200:
            data = resp.json().get("data", [])
            models = sorted({str(m.get("id", "")).strip() for m in data if m.get("id")})
            models = [m for m in models if m]
            if models:
                _openrouter_models_cache["models"] = models
                _openrouter_models_cache["fetched_at"] = now
                return {"models": models, "count": len(models), "source": "live"}
    except Exception:
        pass

    if cached:
        return {"models": cached, "count": len(cached), "source": "cache"}
    return {"models": list(OPENROUTER_FALLBACK_MODELS), "count": len(OPENROUTER_FALLBACK_MODELS), "source": "fallback"}
