"""MCP client configuration generator for AegisAI.

Produces ready-to-paste JSON configurations for external AI clients:
Claude Code, OpenCode, Codex, Cursor, and Windsurf.
"""
from __future__ import annotations

import json
import os
from typing import Any


def generate_config(
    client: str,
    base_url: str = "http://localhost:8000",
    project_dir: str = "",
) -> dict[str, Any]:
    """Generate a client-specific MCP configuration.

    Args:
        client: Target client name (claude, opencode, codex, cursor, windsurf, terminal)
        base_url: Backend base URL
        project_dir: Absolute path to the hackbot project directory

    Returns:
        Dict with config JSON, file path hint, and instructions.
    """
    cwd = project_dir or os.getcwd()

    generators = {
        "claude": _claude_config,
        "claude-code": _claude_config,
        "opencode": _opencode_config,
        "codex": _codex_config,
        "cursor": _cursor_config,
        "windsurf": _windsurf_config,
        "terminal": _terminal_config,
    }

    gen = generators.get(client.lower().strip())
    if not gen:
        return {
            "error": f"Unknown client '{client}'. Supported: {', '.join(sorted(generators.keys()))}",
            "supported_clients": sorted(generators.keys()),
        }

    return gen(base_url, cwd)


def _claude_config(base_url: str, cwd: str) -> dict[str, Any]:
    config = {
        "mcpServers": {
            "aegisai": {
                "command": "python",
                "args": ["-m", "backend.app.mcp.server", "--base", base_url],
                "cwd": cwd,
            }
        }
    }
    return {
        "client": "Claude Code",
        "config_file": "~/.claude.json  (or  ~/.claude/config.json)",
        "config_json": json.dumps(config, indent=2),
        "instructions": [
            "1. Copy the JSON config above",
            "2. Add it to your Claude Code config file",
            f"3. Make sure the backend is running at {base_url}",
            "4. Restart Claude Code to pick up the new MCP server",
            "5. Paste HUNT.md into your chat to start a hunt",
        ],
    }


def _opencode_config(base_url: str, cwd: str) -> dict[str, Any]:
    config = {
        "servers": [
            {
                "name": "aegisai-workspace",
                "transport": "stdio",
                "command": "python",
                "args": ["-m", "backend.app.mcp.server", "--base", base_url],
                "cwd": cwd,
            }
        ]
    }
    return {
        "client": "OpenCode",
        "config_file": "mcp.json  (in your project root or ~/.config/opencode/mcp.json)",
        "config_json": json.dumps(config, indent=2),
        "instructions": [
            "1. Save the JSON config to mcp.json in your project root",
            f"2. Ensure the backend is running at {base_url}",
            "3. Launch opencode — it will auto-discover mcp.json",
            "4. Use start_hunt tool or paste HUNT.md to begin",
        ],
    }


def _codex_config(base_url: str, cwd: str) -> dict[str, Any]:
    config = {
        "mcpServers": {
            "aegisai": {
                "command": "python",
                "args": ["-m", "backend.app.mcp.server", "--base", base_url],
                "cwd": cwd,
            }
        }
    }
    return {
        "client": "Codex (OpenAI)",
        "config_file": "~/.codex/config.json",
        "config_json": json.dumps(config, indent=2),
        "instructions": [
            "1. Add the config to ~/.codex/config.json",
            f"2. Start the AegisAI backend at {base_url}",
            "3. Launch codex — it will connect to the MCP server",
        ],
    }


def _cursor_config(base_url: str, cwd: str) -> dict[str, Any]:
    config = {
        "mcpServers": {
            "aegisai": {
                "command": "python",
                "args": ["-m", "backend.app.mcp.server", "--base", base_url],
                "cwd": cwd,
            }
        }
    }
    return {
        "client": "Cursor",
        "config_file": ".cursor/mcp.json  (in your workspace root)",
        "config_json": json.dumps(config, indent=2),
        "instructions": [
            "1. Create .cursor/mcp.json in your workspace root",
            "2. Paste the configuration above",
            f"3. Start the AegisAI backend at {base_url}",
            "4. Reload Cursor to activate the MCP connection",
        ],
    }


def _windsurf_config(base_url: str, cwd: str) -> dict[str, Any]:
    config = {
        "mcpServers": {
            "aegisai": {
                "command": "python",
                "args": ["-m", "backend.app.mcp.server", "--base", base_url],
                "cwd": cwd,
            }
        }
    }
    return {
        "client": "Windsurf",
        "config_file": "~/.codeium/windsurf/mcp_config.json",
        "config_json": json.dumps(config, indent=2),
        "instructions": [
            "1. Add the config to your Windsurf MCP configuration",
            f"2. Start the AegisAI backend at {base_url}",
            "3. Reload Windsurf to activate",
        ],
    }


def _terminal_config(base_url: str, cwd: str) -> dict[str, Any]:
    return {
        "client": "Direct Terminal",
        "config_file": "(none — run directly)",
        "config_json": "",
        "launch_command": f'cd "{cwd}" && python -m backend.app.mcp.server --base {base_url}',
        "instructions": [
            "1. Open a terminal in the project directory",
            f"2. Start the backend: cd backend && uvicorn app.main:app --port 8000",
            f"3. In another terminal: python -m backend.app.mcp.server --base {base_url}",
            "4. The MCP server communicates over stdio — pipe it to your AI client",
        ],
    }


def list_supported_clients() -> list[str]:
    """Return list of supported MCP client names."""
    return ["claude", "opencode", "codex", "cursor", "windsurf", "terminal"]
