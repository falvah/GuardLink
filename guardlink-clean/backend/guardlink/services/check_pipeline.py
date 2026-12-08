import asyncio

from ..database import session_factory
from .analysis import database_evidence, save_check
from .risk import heuristics


async def run_check(data, user_id, guest_hash, session_hash):
    """Report progress and persist the combined result."""
    factory = session_factory()

    def lookup_database():
        with factory() as db:
            db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            return database_evidence(db, data.url)

    local = await asyncio.to_thread(lookup_database)
    yield {"step": "database", "status": "done"}
    rules = await asyncio.to_thread(heuristics, data)
    yield {"step": "heuristics", "status": "done"}

    def persist():
        with factory() as db:
            return save_check(db, data, user_id, guest_hash, session_hash, local=local, rules=rules)

    yield {"result": await asyncio.to_thread(persist)}
