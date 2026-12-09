from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


@lru_cache
def session_factory():
    engine = create_engine(
        settings().database_url.get_secret_value(), pool_pre_ping=True, hide_parameters=True
    )
    return sessionmaker(engine, expire_on_commit=False)


def get_db():
    with session_factory()() as db:
        yield db
