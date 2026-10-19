"""CLI unit tests — file parsing + help (live API covered by test_api.py)."""
from backend.app.cli import build_parser, load_import_file


def test_import_file_accepts_both_shapes(tmp_path):
    f1 = tmp_path / "a.json"
    f1.write_text('[{"url": "http://x/"}]', encoding="utf-8")
    assert load_import_file(str(f1)) == [{"url": "http://x/"}]
    f2 = tmp_path / "b.json"
    f2.write_text('{"fixtures": [{"url": "http://y/"}]}', encoding="utf-8")
    assert load_import_file(str(f2)) == [{"url": "http://y/"}]


def test_parser_has_all_workflows():
    p = build_parser()
    actions = p._subparsers._group_actions[0]  # type: ignore[attr-defined]
    cmds = set(actions.choices.keys())
    for cmd in ["create-project", "list-projects", "add-rule", "check", "import", "import-zap", "endpoints",
                "context", "hypothesize", "transition", "evidence", "test-plan", "report", "audit"]:
        assert cmd in cmds, f"missing CLI command: {cmd}"
