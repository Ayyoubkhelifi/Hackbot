"""Test isolation: API tests run against a fresh temp SQLite DB.

Prevents pytest from wiping the developer's ./aegisai.db and makes runs repeatable.
Schema is created once at import; each request gets its own session on the
same temp DB so multi-call flows (create -> import -> report) work.
"""
import os
import tempfile

from sqlmodel import Session, SQLModel, create_engine
from sqlmodel.pool import StaticPool

_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
os.environ["AEGISAI_TEST_DB"] = _tmp.name

_test_engine = create_engine(
    f"sqlite:///{_tmp.name}",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

import backend.app.db.models  # noqa: F401  (register tables)
from backend.app.db.seed import seed_vuln_classes
from backend.app.db.session import get_session
from backend.app.main import app

SQLModel.metadata.drop_all(_test_engine)
SQLModel.metadata.create_all(_test_engine)
with Session(_test_engine, expire_on_commit=False) as _s:
    seed_vuln_classes(_s)


def _override_session():
    with Session(_test_engine, expire_on_commit=False) as s:
        yield s


app.dependency_overrides[get_session] = _override_session


def make_unit_session() -> Session:
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    SQLModel.metadata.create_all(engine)
    return Session(engine, expire_on_commit=False)
