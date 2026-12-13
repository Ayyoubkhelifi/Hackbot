"""Agentic Tool Definitions & Executor for Interactive HackBot Chat.

Gives the chat LLM real, scope-enforced access to:
- Project endpoints, hypotheses, and captured HTTP traffic
- Live scope-checked, rate-limited HTTP requests (`safe_replay_request`)
- Hypothesis creation, POE verbatim quote verification, and Coverage Ledger updates
"""
from __future__ import annotations

import json
from typing import Any

from sqlmodel import Session, select

from backend.app.agent.autonomous_tools import (
    AUTONOMOUS_TOOL_SCHEMAS as CHAT_TOOL_SCHEMAS,
    execute_autonomous_tool,
)


async def execute_chat_tool(
    session: Session,
    project_id: int,
    tool_name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Delegate chat tool execution to the unified autonomous toolset."""
    from backend.app.db.models import ProjectSettings
    ps = session.exec(select(ProjectSettings).where(ProjectSettings.project_id == project_id)).first()
    mode = ps.agent_mode if ps and ps.agent_mode in ("supervised", "autonomous") else "supervised"
    return await execute_autonomous_tool(session, project_id, tool_name, args, mode=mode, worker="chat-agent")


async def call_llm_chat_step(
    messages: list[dict[str, Any]],
    system_prompt: str,
    project_id: int,
    max_tokens: int = 1600,
) -> dict[str, Any]:
    """Run one LLM step with HackBot tools enabled.

    Returns either:
      {"type": "tool_calls", "calls": [{"id", "name", "arguments"}], "assistant_msg": dict, "thinking": str}
      {"type": "final", "text": str, "thinking": str}
    """
    import httpx
    from backend.app.agent.llm import (
        OPENROUTER_CHAT_URL,
        _default_model_for,
        _get_custom_base_url,
        _openrouter_headers,
        get_configured_provider,
    )

    provider, key, model = get_configured_provider(project_id)
    if provider == "none" or not key:
        return {"type": "none", "text": "", "thinking": ""}

    async with httpx.AsyncClient(timeout=120.0) as client:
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
                "messages": [{"role": "system", "content": system_prompt}] + messages,
                "tools": CHAT_TOOL_SCHEMAS,
                "tool_choice": "auto",
                "temperature": 0.2,
                "max_tokens": max_tokens,
            }
            resp = await client.post(url, headers=hdrs, json=payload)
            if resp.status_code >= 400:
                raise RuntimeError(f"{provider} HTTP {resp.status_code}: {resp.text[:300]}")
            data = resp.json()
            msg = data["choices"][0]["message"]
            thinking = msg.get("reasoning_content") or msg.get("reasoning") or ""
            raw_content = msg.get("content") or ""
            if isinstance(raw_content, str) and "<think>" in raw_content:
                import re as _re
                embedded = _re.findall(r"<think>([\s\S]*?)</think>", raw_content)
                if embedded:
                    thinking = (thinking + "\n" if thinking else "") + "\n".join(embedded)
                    raw_content = _re.sub(r"<think>[\s\S]*?</think>\s*", "", raw_content)
            tcalls = msg.get("tool_calls") or []
            if tcalls:
                parsed_calls = []
                for tc in tcalls:
                    fn = tc.get("function") or {}
                    raw_args = fn.get("arguments") or "{}"
                    try:
                        args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except Exception:
                        args = {}
                    parsed_calls.append({
                        "id": tc.get("id") or f"tc-{len(parsed_calls)+1}",
                        "name": fn.get("name") or "",
                        "arguments": args,
                    })
                return {
                    "type": "tool_calls",
                    "calls": parsed_calls,
                    "assistant_msg": msg,
                    "thinking": thinking,
                }
            return {
                "type": "final",
                "text": raw_content,
                "thinking": thinking,
            }

        elif provider == "anthropic":
            m = model or "claude-3-5-sonnet-20241022"
            anth_tools = [
                {
                    "name": t["function"]["name"],
                    "description": t["function"]["description"],
                    "input_schema": t["function"]["parameters"],
                }
                for t in CHAT_TOOL_SCHEMAS
            ]
            # Convert OpenAI-style tool messages to Anthropic user/assistant messages
            anth_msgs = []
            for m_item in messages:
                role = m_item.get("role")
                if role in ("user", "assistant"):
                    anth_msgs.append({"role": role, "content": str(m_item.get("content") or "")})
                elif role == "tool":
                    anth_msgs.append({"role": "user", "content": f"[Tool {m_item.get('name', '')} output]\n{m_item.get('content', '')}"})

            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
                json={"model": m, "system": system_prompt, "messages": anth_msgs, "tools": anth_tools, "max_tokens": max_tokens},
            )
            if resp.status_code >= 400:
                raise RuntimeError(f"anthropic HTTP {resp.status_code}: {resp.text[:300]}")
            blocks = resp.json().get("content") or []
            thinking = "\n".join(b.get("thinking", "") for b in blocks if b.get("type") == "thinking")
            tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
            if tool_uses:
                return {
                    "type": "tool_calls",
                    "calls": [{"id": b["id"], "name": b["name"], "arguments": b.get("input") or {}} for b in tool_uses],
                    "assistant_msg": {"role": "assistant", "content": json.dumps(blocks)},
                    "thinking": thinking,
                }
            text = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            return {"type": "final", "text": text, "thinking": thinking}

        else:
            # Gemini fallback: use stream_llm_chat (or direct text)
            from backend.app.agent.llm import stream_llm_chat
            out_txt = []
            out_think = []
            async for item in stream_llm_chat(messages, system_prompt, project_id=project_id, max_tokens=max_tokens):
                if item.get("kind") == "thinking":
                    out_think.append(item.get("text", ""))
                else:
                    out_txt.append(item.get("text", ""))
            return {"type": "final", "text": "".join(out_txt), "thinking": "".join(out_think)}
