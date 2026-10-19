"""Scope engine tests — default-deny, excludes win, redirects validated."""
from sqlmodel import Session, SQLModel, create_engine

from backend.app.db.models import Project, ScopeRule
from backend.app.scope.engine import evaluate_scope, normalize_url, validate_redirect_chain


def make_session():
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine)
    return Session(engine)


def test_default_deny_without_rules():
    with make_session() as s:
        p = Project(name="t")
        s.add(p)
        s.commit()
        s.refresh(p)
        d, _ = evaluate_scope(s, p.id, "http://evil.example/x")
        assert d == "blocked"


def test_allow_and_exclude_precedence():
    with make_session() as s:
        p = Project(name="t")
        s.add(p)
        s.commit()
        s.refresh(p)
        s.add(ScopeRule(project_id=p.id, pattern="*.juiceshop.local/*", rule_type="allow"))
        s.add(ScopeRule(project_id=p.id, pattern="*.juiceshop.local/admin/*", rule_type="exclude"))
        s.commit()
        assert evaluate_scope(s, p.id, "http://shop.juiceshop.local/api/products")[0] == "allowed"
        assert evaluate_scope(s, p.id, "http://shop.juiceshop.local/admin/users")[0] == "blocked"


def test_redirect_chain_blocked_on_second_hop():
    with make_session() as s:
        p = Project(name="t")
        s.add(p)
        s.commit()
        s.refresh(p)
        s.add(ScopeRule(project_id=p.id, pattern="http://localhost:3000/*", rule_type="allow"))
        s.commit()
        d, _ = validate_redirect_chain(s, p.id, ["http://localhost:3000/login", "http://evil.example/steal"])
        assert d == "blocked"


def test_normalize_strips_fragment_and_default_port():
    assert normalize_url("HTTP://Example.COM:80/a//b/?x=1#frag") == "http://example.com/a/b?x=1"
