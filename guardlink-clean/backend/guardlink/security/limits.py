from time import time

from fastapi import HTTPException, Request
from sqlalchemy.dialects.postgresql import insert

from ..models import RateBucket
from .sessions import digest


def limit(
    request: Request,
    db,
    action: str,
    maximum: int,
    seconds: int,
    identity: str | None = None,
    *,
    per_ip: bool = False,
):
    now = int(time())
    window = now - now % seconds
    host = request.client.host if request.client else "unknown"
    principal = host if identity is None else identity
    if per_ip and identity is not None:
        principal = f"{host}\0{identity}"
    key = f"{action}:{digest(principal)}"
    query = insert(RateBucket).values(key=key, window_start=window, hits=1)
    query = query.on_conflict_do_update(
        index_elements=[RateBucket.key, RateBucket.window_start],
        set_={"hits": RateBucket.hits + 1},
        where=RateBucket.hits < maximum,
    ).returning(RateBucket.hits)
    allowed = db.scalar(query) is not None
    db.commit()
    if not allowed:
        raise HTTPException(
            429,
            "Слишком много запросов. Попробуйте позже.",
            headers={"Retry-After": str(window + seconds - now)},
        )
