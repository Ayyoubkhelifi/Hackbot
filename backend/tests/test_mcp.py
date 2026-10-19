"""MCP transport surface: tools exactly matching the registry, correct read/write flags."""
import asyncio

from backend.app.mcp import server as mcp_server
from backend.app.mcp.tools import READ_ONLY, TOOLS


def _tools():
    return asyncio.run(mcp_server.server.list_tools())


def test_tool_names_match_spec():
    names = sorted(t.name for t in _tools())
    assert names == sorted(t["name"] for t in TOOLS)
    assert len(names) == 14


def test_read_only_flags_match_spec():
    for t in _tools():
        ann = t.annotations
        assert ann is not None, t.name
        assert ann.read_only_hint == (t.name in READ_ONLY), t.name
        # Nothing may touch the open web or destroy data through MCP.
        assert ann.open_world_hint is False, t.name
        assert ann.destructive_hint is False, t.name


def test_no_scope_mutation_or_shell_tool():
    names = {t.name for t in _tools()}
    assert "add_scope_rule" not in names
    assert not any("shell" in n or "exec" in n for n in names)


def test_server_instructions_state_authorization_boundary():
    text = (mcp_server.server.instructions or "").lower()
    assert "authorized" in text and "scope" in text
