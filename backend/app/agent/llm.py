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
DEFAULT_OPENROUTER_MODEL = "openrouter/free"

SUPPORTED_PROVIDERS = ("openai", "anthropic", "gemini", "openrouter", "custom", "none")

# Fallback ids used when the live OpenRouter catalog is unreachable.
OPENROUTER_FALLBACK_MODELS: list[str] = [
    "openrouter/free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "google/gemma-4-31b-it:free",
    "google/gemma-4-26b-a4b-it:free",
    "deepseek/deepseek-v4.1-flash",
    "deepseek/deepseek-v4-pro",
    "openai/gpt-4o-mini",
    "openai/gpt-4o",
]

# Cached live catalog: {"fetched_at": float, "models": [...]}
_openrouter_models_cache: dict[str, Any] = {"fetched_at": 0.0, "models": []}
OPENROUTER_CACHE_TTL_S = 3600.0

# In-memory runtime LLM configuration set from Dashboard UI
_runtime_llm_config: dict[str, str] = {
    "provider": "",
    "api_key": "",
    "model": "",
    "base_url": "",
}


def mask_key(k: str) -> str:
    """Mask sensitive API key for safe UI display (e.g. sk-ant••••••••1234)."""
    if not k:
        return ""
    if len(k) <= 8:
        return "••••••••"
    return f"{k[:6]}••••••••{k[-4:]}"


def _env_key_for(provider: str) -> str:
    if provider == "openrouter":
        return getattr(settings, "openrouter_api_key", "") or os.environ.get("OPENROUTER_API_KEY", "")
    if provider == "anthropic":
        return settings.anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY", "")
    if provider == "openai":
        return settings.openai_api_key or os.environ.get("OPENAI_API_KEY", "")
    if provider == "gemini":
        return settings.gemini_api_key or os.environ.get("GEMINI_API_KEY", "")
    if provider == "custom":
        return getattr(settings, "custom_llm_api_key", "") or os.environ.get("CUSTOM_LLM_API_KEY", "")
    return ""


def get_configured_provider(project_id: int | None = None, session=None) -> tuple[str, str, str]:
    """Detect configured LLM provider, API key, and model.

    Priority:
    1. Per-project override (when use_global_llm=False and a key is stored)
    2. Runtime config set via Dashboard UI (global)
    3. Settings / Environment variables (global, honoring AI_PROVIDER)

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
    if _runtime_llm_config["provider"] == "none":
        return "none", "", ""
    if _runtime_llm_config["provider"] and _runtime_llm_config["api_key"]:
        return (
            _runtime_llm_config["provider"],
            _runtime_llm_config["api_key"],
            _runtime_llm_config["model"],
        )

    # 3. Environment / Settings
    preferred = (getattr(settings, "ai_provider", "") or os.environ.get("AI_PROVIDER", "") or "auto").lower().strip()
    if preferred == "none":
        return "none", "", ""

    if preferred in ("openrouter", "anthropic", "openai", "gemini", "custom"):
        pref_key = _env_key_for(preferred)
        if pref_key:
            return preferred, pref_key, settings.ai_model or _default_model_for(preferred)

    for prov in ("openrouter", "anthropic", "openai", "gemini", "custom"):
        k = _env_key_for(prov)
        if k:
            return prov, k, settings.ai_model or _default_model_for(prov)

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
        source = "dashboard_ui" if _runtime_llm_config["provider"] and _runtime_llm_config["provider"] != "none" else ("env" if is_active else "none")
    base_url = _get_custom_base_url() if provider == "custom" else ""
    return {
        "configured": is_active,
        "provider": provider,
        "masked_key": mask_key(key),
        "model": model or _default_model_for(provider),
        "base_url": base_url,
        "source": source,
        "project_id": project_id,
        "use_global_llm": use_global,
    }


def _get_custom_base_url() -> str:
    return (
        _runtime_llm_config.get("base_url")
        or getattr(settings, "custom_llm_base_url", "")
        or os.environ.get("CUSTOM_LLM_BASE_URL", "")
    ).strip().rstrip("/")


def _default_model_for(provider: str) -> str:
    if provider == "openai":
        return "gpt-4o-mini"
    elif provider == "anthropic":
        return "claude-3-5-sonnet-20241022"
    elif provider == "gemini":
        return "gemini-1.5-flash"
    elif provider == "openrouter":
        return DEFAULT_OPENROUTER_MODEL
    elif provider == "custom":
        return "deepseek-chat"
    return ""


def get_supported_providers() -> list[dict[str, str]]:
    """Provider catalog consumed by the dashboard model picker."""
    return [
        {"id": "openrouter", "label": "OpenRouter (all models)", "default_model": _default_model_for("openrouter"), "key_prefix": "sk-or-v1-"},
        {"id": "anthropic", "label": "Anthropic Claude", "default_model": _default_model_for("anthropic"), "key_prefix": "sk-ant-"},
        {"id": "openai", "label": "OpenAI GPT", "default_model": _default_model_for("openai"), "key_prefix": "sk-"},
        {"id": "gemini", "label": "Google Gemini", "default_model": _default_model_for("gemini"), "key_prefix": "AIza"},
        {"id": "custom", "label": "External / Custom OpenAI-compatible", "default_model": _default_model_for("custom"), "key_prefix": "sk-"},
    ]


def _resolve_env_path() -> Path:
    root_env = Path(__file__).resolve().parents[3] / ".env"
    if root_env.parent.is_dir():
        return root_env
    env_path = Path(".env")
    if not env_path.exists() and Path("backend/.env").exists():
        return Path("backend/.env")
    return env_path


def _sync_settings_in_memory(provider: str, key: str, model: str, base_url: str = "") -> None:
    """Keep Pydantic settings object synchronized with runtime updates."""
    settings.ai_provider = provider or "auto"
    settings.ai_model = model
    if provider == "openrouter":
        settings.openrouter_api_key = key
    elif provider == "anthropic":
        settings.anthropic_api_key = key
    elif provider == "openai":
        settings.openai_api_key = key
    elif provider == "gemini":
        settings.gemini_api_key = key
    elif provider == "custom":
        settings.custom_llm_api_key = key
        if base_url:
            settings.custom_llm_base_url = base_url


def set_runtime_llm_config(
    provider: str,
    api_key: str = "",
    model: str = "",
    persist_env: bool = True,
    base_url: str = "",
) -> dict[str, Any]:
    """Save API key, model, and provider from Dashboard UI and persist to local .env."""
    global _runtime_llm_config
    prov = provider.lower().strip()
    if prov not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported provider: {provider}")

    # Allow updating model/base_url while reusing an already-saved key for the same provider
    key = api_key.strip()
    if not key and prov != "none":
        cur_prov, cur_key, _ = get_configured_provider()
        if cur_prov == prov and cur_key:
            key = cur_key
        else:
            key = _env_key_for(prov)

    mod = model.strip() or _default_model_for(prov)
    burl = base_url.strip().rstrip("/") or (_get_custom_base_url() if prov == "custom" else "")

    _runtime_llm_config = {
        "provider": prov if key else "none",
        "api_key": key,
        "model": mod,
        "base_url": burl,
    }

    if persist_env and key and prov != "none":
        _sync_settings_in_memory(prov, key, mod, burl)
        _persist_key_to_env(prov, key, mod, burl)

    return get_llm_status()


def clear_runtime_llm_config(clear_persisted: bool = False) -> dict[str, Any]:
    """Clear in-app API key and revert to heuristic mode."""
    global _runtime_llm_config
    _runtime_llm_config = {"provider": "none", "api_key": "", "model": "", "base_url": ""}
    if clear_persisted:
        settings.ai_provider = "none"
        settings.ai_model = ""
        _persist_env_vars({"AI_PROVIDER": "none", "AI_MODEL": ""})
    return get_llm_status()


def _persist_env_vars(updates: dict[str, str]) -> None:
    """Best-effort update of key=value pairs in local .env file."""
    try:
        env_path = _resolve_env_path()
        content = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
        lines = content.splitlines()
        seen: set[str] = set()
        new_lines: list[str] = []

        for line in lines:
            matched = False
            for k, v in updates.items():
                if line.startswith(f"{k}="):
                    new_lines.append(f"{k}={v}")
                    seen.add(k)
                    matched = True
                    break
            if not matched:
                new_lines.append(line)

        for k, v in updates.items():
            if k not in seen:
                new_lines.append(f"{k}={v}")

        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    except Exception:
        pass


def _persist_key_to_env(provider: str, key: str, model: str, base_url: str = "") -> None:
    """Best-effort update of local .env file so keys, provider, and model survive restarts."""
    var_map = {
        "openai": "OPENAI_API_KEY",
        "anthropic": "ANTHROPIC_API_KEY",
        "gemini": "GEMINI_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "custom": "CUSTOM_LLM_API_KEY",
    }
    target_var = var_map.get(provider)
    if not target_var:
        return
    updates = {
        target_var: key,
        "AI_PROVIDER": provider,
        "AI_MODEL": model,
    }
    if provider == "custom" and base_url:
        updates["CUSTOM_LLM_BASE_URL"] = base_url
    _persist_env_vars(updates)


async def test_llm_connection(provider: str, key: str, model: str = "", base_url: str = "") -> dict[str, Any]:
    """Perform a lightweight test request to verify API key validity."""
    prov = provider.lower().strip()
    k = key.strip()
    if not k:
        cur_prov, cur_key, _ = get_configured_provider()
        if cur_prov == prov and cur_key:
            k = cur_key
    m = model.strip() or _default_model_for(prov)
    burl = base_url.strip().rstrip("/") or (_get_custom_base_url() if prov == "custom" else "")

    if not k:
        return {"valid": False, "error": "API key cannot be empty"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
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

            elif prov == "custom":
                if not burl:
                    return {"valid": False, "error": "Base URL is required for custom OpenAI-compatible provider"}
                chat_url = burl if burl.endswith("/chat/completions") else f"{burl}/chat/completions"
                resp = await client.post(
                    chat_url,
                    headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "messages": [{"role": "user", "content": "ping"}],
                        "max_tokens": 5,
                    },
                )
                if resp.status_code == 200:
                    return {"valid": True, "message": f"Successfully authenticated with custom provider ({m})"}
                return {"valid": False, "error": f"Custom provider error {resp.status_code}: {resp.text[:300]}"}

            return {"valid": False, "error": f"Unsupported provider: {prov}"}
    except Exception as ex:
        return {"valid": False, "error": f"Connection error: {str(ex)}"}


async def query_llm(
    prompt: str,
    system_prompt: str = "",
    project_id: int | None = None,
    max_tokens: int = 2400,
) -> Optional[str]:
    """Execute LLM completion using the currently active provider and key."""
    provider, key, model = get_configured_provider(project_id=project_id)
    if provider == "none" or not key:
        return None

    sanitized_prompt, _ = redact_text(prompt)
    sys_msg = system_prompt or "You are an ethical web security researcher assessing an authorized lab target."

    try:
        async with httpx.AsyncClient(timeout=90.0) as client:
            if provider == "openai":
                m = model or "gpt-4o-mini"
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "messages": [
                            {"role": "system", "content": sys_msg},
                            {"role": "user", "content": sanitized_prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": max_tokens,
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
                        "system": sys_msg,
                        "messages": [{"role": "user", "content": sanitized_prompt}],
                        "max_tokens": max_tokens,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["content"][0]["text"]

            elif provider == "gemini":
                m = model or "gemini-1.5-flash"
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={key}",
                    headers={"Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": f"{sys_msg}\n\n{sanitized_prompt}"}]}]},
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
                            {"role": "system", "content": sys_msg},
                            {"role": "user", "content": sanitized_prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": max_tokens,
                    },
                )
                if resp.status_code == 200:
                    return resp.json()["choices"][0]["message"]["content"]

            elif provider == "custom":
                burl = _get_custom_base_url()
                if not burl:
                    return None
                chat_url = burl if burl.endswith("/chat/completions") else f"{burl}/chat/completions"
                m = model or _default_model_for("custom")
                resp = await client.post(
                    chat_url,
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                    json={
                        "model": m,
                        "messages": [
                            {"role": "system", "content": sys_msg},
                            {"role": "user", "content": sanitized_prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": max_tokens,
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


async def stream_llm_chat(
    messages: list[dict[str, str]],
    system_prompt: str,
    project_id: int | None = None,
    max_tokens: int = 1600,
):
    """Async generator yielding structured dicts: {"kind": "thinking" | "delta", "text": str}.

    Separates reasoning/thinking tokens (OpenRouter/DeepSeek `reasoning_content`,
    Anthropic `thinking_delta`, or `<think>...</think>` tags) from the final answer.
    """
    import json as _json

    provider, key, model = get_configured_provider(project_id)
    if provider == "none" or not key:
        return

    clean_msgs = [
        {"role": m.get("role", "user"), "content": redact_text(m.get("content", ""))[0]}
        for m in messages
        if m.get("content", "").strip()
    ]

    def _split_think_tags(text: str, state: dict[str, bool]):
        """Split `<think>...</think>` blocks cleanly across streamed chunks."""
        out: list[tuple[str, str]] = []
        buf = text
        while buf:
            if state["in_think"]:
                end_idx = buf.find("</think>")
                if end_idx == -1:
                    out.append(("thinking", buf))
                    break
                if end_idx > 0:
                    out.append(("thinking", buf[:end_idx]))
                state["in_think"] = False
                buf = buf[end_idx + 8 :]
            else:
                start_idx = buf.find("<think>")
                if start_idx == -1:
                    out.append(("delta", buf))
                    break
                if start_idx > 0:
                    out.append(("delta", buf[:start_idx]))
                state["in_think"] = True
                buf = buf[start_idx + 7 :]
        return out

    think_state = {"in_think": False}

    async with httpx.AsyncClient(timeout=60.0) as client:
        if provider in ("openai", "openrouter", "custom"):
            if provider == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
                m = model or "gpt-4o-mini"
            elif provider == "openrouter":
                url = OPENROUTER_CHAT_URL
                hdrs = _openrouter_headers(key)
                m = model or _default_model_for("openrouter")
            else:
                burl = _get_custom_base_url()
                if not burl:
                    raise RuntimeError("Custom LLM base URL is not configured")
                url = burl if burl.endswith("/chat/completions") else f"{burl}/chat/completions"
                hdrs = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
                m = model or _default_model_for("custom")

            payload = {
                "model": m,
                "messages": [{"role": "system", "content": system_prompt}] + clean_msgs,
                "temperature": 0.2,
                "max_tokens": max_tokens,
                "stream": True,
            }
            async with client.stream("POST", url, headers=hdrs, json=payload) as resp:
                if resp.status_code >= 400:
                    body = (await resp.aread()).decode("utf-8", errors="ignore")[:300]
                    raise RuntimeError(f"{provider} HTTP {resp.status_code}: {body}")
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    try:
                        chunk = _json.loads(data)
                        delta_obj = chunk["choices"][0].get("delta", {})
                        reasoning = delta_obj.get("reasoning_content") or delta_obj.get("reasoning")
                        if reasoning:
                            yield {"kind": "thinking", "text": reasoning}
                        content = delta_obj.get("content")
                        if content:
                            for k, t in _split_think_tags(content, think_state):
                                if t:
                                    yield {"kind": k, "text": t}
                    except Exception:
                        continue

        elif provider == "anthropic":
            m = model or "claude-3-5-sonnet-20241022"
            payload = {
                "model": m,
                "system": system_prompt,
                "messages": clean_msgs,
                "max_tokens": max_tokens,
                "stream": True,
            }
            async with client.stream(
                "POST",
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
                json=payload,
            ) as resp:
                if resp.status_code >= 400:
                    body = (await resp.aread()).decode("utf-8", errors="ignore")[:300]
                    raise RuntimeError(f"anthropic HTTP {resp.status_code}: {body}")
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    try:
                        chunk = _json.loads(line[5:].strip())
                        if chunk.get("type") == "content_block_delta":
                            d = chunk.get("delta", {})
                            if d.get("type") == "thinking_delta" and d.get("thinking"):
                                yield {"kind": "thinking", "text": d["thinking"]}
                            elif d.get("text"):
                                for k, t in _split_think_tags(d["text"], think_state):
                                    if t:
                                        yield {"kind": k, "text": t}
                    except Exception:
                        continue

        elif provider == "gemini":
            m = model or "gemini-2.5-flash"
            prompt_text = "\n\n".join(f"{x['role'].upper()}: {x['content']}" for x in clean_msgs)
            resp = await client.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={key}",
                headers={"Content-Type": "application/json"},
                json={"contents": [{"parts": [{"text": f"{system_prompt}\n\n{prompt_text}"}]}]},
            )
            if resp.status_code >= 400:
                raise RuntimeError(f"gemini HTTP {resp.status_code}: {resp.text[:300]}")
            parts = resp.json()["candidates"][0]["content"]["parts"]
            for p in parts:
                txt = p.get("text", "")
                if not txt:
                    continue
                if p.get("thought"):
                    yield {"kind": "thinking", "text": txt}
                else:
                    for k, t in _split_think_tags(txt, think_state):
                        if t:
                            for i in range(0, len(t), 48):
                                yield {"kind": k, "text": t[i : i + 48]}
