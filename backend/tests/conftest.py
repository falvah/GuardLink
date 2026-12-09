import os
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from guardlink.config import settings
from guardlink.database import session_factory


@pytest.fixture
def postgres(monkeypatch):
    raw = os.getenv("GUARDLINK_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("Set GUARDLINK_TEST_DATABASE_URL to run tests on PostgreSQL")
    schema = f"test_{uuid4().hex}"
    url = make_url(raw)
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {schema}"))
    isolated = url.update_query_dict({"options": f"-csearch_path={schema}"})
    monkeypatch.setenv("DATABASE_URL", isolated.render_as_string(hide_password=False))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    settings.cache_clear()
    session_factory.cache_clear()
    command.upgrade(Config("alembic.ini"), "head")
    try:
        yield session_factory()
    finally:
        session_factory().kw["bind"].dispose()
        session_factory.cache_clear()
        settings.cache_clear()
        with engine.begin() as conn:
            conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        engine.dispose()


@pytest.fixture
def clients(postgres):
    from guardlink.main import app

    def make(ip="198.51.100.33"):
        return TestClient(app, headers={"X-GuardLink-Request": "1"}, client=(ip, 44100))

    return make
