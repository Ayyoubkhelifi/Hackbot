"""DB engine/session. SQLite by default, Postgres via DATABASE_URL."""
from sqlmodel import SQLModel, create_engine, Session

from backend.app.core.config import settings

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, echo=False, connect_args=connect_args)


def init_db() -> None:
    from backend.app.db import models  # noqa: F401  (register tables)
    from backend.app.db.seed import seed_vuln_classes

    SQLModel.metadata.create_all(engine)
    _migrate_playbook_columns()
    _ensure_performance_indexes()
    with Session(engine) as s:
        seed_vuln_classes(s)


def _ensure_performance_indexes() -> None:
    """Create composite indexes and optional SQLite FTS5 traffic index."""
    try:
        from sqlalchemy import text

        with engine.begin() as conn:
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_exchange_ep_created ON exchange(endpoint_id, created_at)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_hyp_proj_status ON hypothesis(project_id, status)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS idx_hyp_fingerprint ON hypothesis(project_id, fingerprint)"))
            if settings.database_url.startswith("sqlite"):
                try:
                    conn.execute(text(
                        "CREATE VIRTUAL TABLE IF NOT EXISTS exchange_fts USING fts5(exchange_id UNINDEXED, request_ref, response_ref)"
                    ))
                except Exception:
                    pass
    except Exception:
        pass


def _migrate_playbook_columns() -> None:
    """Additive migration for operator-editable playbook columns.

    create_all() never ALTERs existing tables, so long-lived dev databases
    gain VulnClassPlaybook.trigger/family here. Safe to run every startup.
    """
    _add_columns("vulnclassplaybook", {"trigger": "VARCHAR DEFAULT ''", "family": "VARCHAR DEFAULT ''"})
    _add_columns("asset", {"port": "INTEGER DEFAULT 0", "service": "VARCHAR DEFAULT ''"})
    _add_columns("endpoint", {"priority": "VARCHAR DEFAULT ''"})
    _add_columns("project", {"scope_confirmed": "BOOLEAN DEFAULT 0"})
    _add_columns("projectsettings", {
        "disabled_recon_tools_json": "VARCHAR DEFAULT '[]'",
        "noise_profile": "VARCHAR DEFAULT 'balanced'",
        "agent_mode": "VARCHAR DEFAULT 'supervised'",
    })
    _add_columns("hypothesis", {
        "fingerprint": "VARCHAR DEFAULT ''",
        "poe_level": "VARCHAR DEFAULT 'none'",
        "retest_status": "VARCHAR DEFAULT ''",
        "verification_status": "VARCHAR DEFAULT 'not_assessed'",
        "verification_note": "VARCHAR DEFAULT ''",
        "verification_run_id": "INTEGER",
    })
    _add_columns("chatmessage", {"session_id": "INTEGER"})


def _add_columns(table: str, columns: dict[str, str]) -> None:
    try:
        from sqlalchemy import inspect, text

        insp = inspect(engine)
        if table not in insp.get_table_names():
            return
        existing = {c["name"] for c in insp.get_columns(table)}
        with engine.begin() as conn:
            for name, ddl in columns.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
    except Exception:
        pass


from contextlib import contextmanager


def get_session():
    with Session(engine, expire_on_commit=False) as session:
        yield session


@contextmanager
def get_db_session():
    """Context manager for internal services/background workers that respects overrides."""
    try:
        from backend.app.main import app
        override = app.dependency_overrides.get(get_session)
    except Exception:
        override = None

    if override:
        gen = override()
        session = next(gen)
        try:
            yield session
        finally:
            try:
                next(gen, None)
            except Exception:
                pass
    else:
        with Session(engine, expire_on_commit=False) as session:
            yield session
