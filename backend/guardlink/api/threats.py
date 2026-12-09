from typing import Annotated

from fastapi import APIRouter, Query, Request
from sqlalchemy import func, select

from ..models import Threat, ThreatStatus, Url, UrlCheck, User
from ..repositories.queries import current_event, page, substring, threat_rows
from ..schemas import PageParams, ReportInput, ThreatFilters
from ..security.limits import limit
from ..security.sessions import DB, SESSION_COOKIE, CurrentUser, cookie_hash, guest_owner, lock_session_user
from ..services.analysis import visible_check
from ..services.moderation import create_report, threat_view

router = APIRouter(tags=["База угроз"])


def service_stats(db):
    return {
        "checks": db.scalar(select(func.count()).select_from(UrlCheck)),
        "threats": db.scalar(
            select(func.count())
            .select_from(Threat)
            .join(ThreatStatus, ThreatStatus.id == current_event())
            .where(ThreatStatus.status == "confirmed")
        ),
        "members": db.scalar(select(func.count()).select_from(User).where(User.active.is_(True))),
    }


@router.get("/stats")
def stats(db: DB):
    return service_stats(db)


@router.get("/threats")
def public_threats(params: Annotated[ThreatFilters, Query()], db: DB):
    query = threat_rows().where(ThreatStatus.status == "confirmed", ThreatStatus.published.is_(True))
    if params.q.strip():
        authority = func.split_part(func.split_part(Url.url, "://", 2), "/", 1)
        term = params.q.strip().replace("[.]", ".").replace("[:]", ":")
        if "://" in term:
            term = term.partition("://")[2]
        term = term.split("/", 1)[0].split("?", 1)[0]
        if not term:
            return {"items": [], "total": 0, "page": params.page, "limit": params.limit}
        query = query.where(substring(authority, term))
    if params.type:
        query = query.where(Threat.type == params.type)
    confirmed_at = query.selected_columns.confirmed_at
    order = {
        "new": (confirmed_at.desc(), Threat.id.desc()),
        "old": (confirmed_at.asc(), Threat.id.asc()),
        "detected": (Threat.created_at.desc(), Threat.id.desc()),
    }
    return page(
        db,
        query.order_by(*order[params.sort]),
        params,
        lambda *row: threat_view(*row, public=True),
    )


@router.post("/reports", status_code=201)
def report(payload: ReportInput, request: Request, db: DB, user: CurrentUser):
    limit(request, db, "report", 15, 3600, str(user.id))
    user = lock_session_user(db, user.id, cookie_hash(request, SESSION_COOKIE))
    check, _, _ = visible_check(db, payload.check_id, user.id, guest_owner(request))
    identifier = create_report(
        db,
        check.url_id,
        reporter_id=user.id,
        actor_id=user.id,
        kind=payload.type,
        description=payload.description,
        source="community",
        check_id=check.id,
    )
    return {"id": identifier, "status": "pending"}


@router.get("/me/reports")
def reports(params: Annotated[PageParams, Query()], db: DB, user: CurrentUser):
    query = (
        threat_rows()
        .where(Threat.reported_by == user.id)
        .order_by(Threat.created_at.desc(), Threat.id.desc())
    )
    return page(db, query, params, threat_view)
