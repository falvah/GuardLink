from datetime import UTC, datetime, time, timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import Date, cast, func, select

from ..models import Threat, ThreatReward, ThreatStatus, Url, UrlCheck
from ..repositories.queries import check_rows, current_event, page, substring
from ..schemas import CheckFilters
from ..security.sessions import DB, CurrentUser
from ..services.analysis import check_summary
from ..services.progress import achievements_view, level_view, metrics
from ..services.risk import RISK_RANGES

router = APIRouter(prefix="/me", tags=["Личный кабинет"])


@router.get("/history")
def history(params: Annotated[CheckFilters, Query()], db: DB, user: CurrentUser):
    query = check_rows().where(UrlCheck.user_id == user.id)
    if params.q.strip():
        q = params.q.replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")
        # Search the displayed portion only.
        query = query.where(substring(func.split_part(Url.url, "?", 1), q))
    if params.risk:
        query = query.where(UrlCheck.risk_score.between(*RISK_RANGES[params.risk]))
    if params.start:
        query = query.where(UrlCheck.created_at >= datetime.combine(params.start, time.min, UTC))
    if params.end:
        query = query.where(
            UrlCheck.created_at < datetime.combine(params.end + timedelta(days=1), time.min, UTC)
        )
    order = {
        "new": (UrlCheck.created_at.desc(), UrlCheck.id.desc()),
        "old": (UrlCheck.created_at.asc(), UrlCheck.id.asc()),
        "risk": (UrlCheck.risk_score.desc(), UrlCheck.created_at.desc(), UrlCheck.id.desc()),
    }
    return page(db, query.order_by(*order[params.sort]), params, check_summary)


@router.get("/overview")
def overview(db: DB, user: CurrentUser):
    totals = metrics(db, user.id)
    reports = db.scalar(select(func.count()).select_from(Threat).where(Threat.reported_by == user.id))
    confirmed = db.scalar(
        select(func.count())
        .select_from(Threat)
        .join(ThreatStatus, ThreatStatus.id == current_event())
        .where(Threat.reported_by == user.id, ThreatStatus.status == "confirmed")
    )
    recent = db.execute(
        check_rows()
        .where(UrlCheck.user_id == user.id)
        .order_by(UrlCheck.created_at.desc(), UrlCheck.id.desc())
        .limit(5)
    )
    today = datetime.now(UTC).date()
    first = today - timedelta(days=6)
    day = cast(func.timezone("UTC", UrlCheck.created_at), Date)
    daily = dict(
        db.execute(
            select(day, func.count())
            .where(
                UrlCheck.user_id == user.id, UrlCheck.created_at >= datetime.combine(first, time.min, UTC)
            )
            .group_by(day)
        ).all()
    )
    activity = [
        {"date": date, "checks": daily.get(date, 0)}
        for date in (first + timedelta(days=i) for i in range(7))
    ]
    unlocked = sorted(
        (item for item in achievements_view(db, user.id, totals=totals) if item["unlocked_at"]),
        key=lambda item: item["unlocked_at"],
        reverse=True,
    )
    return {
        "checks": totals["checks"],
        "confirmed": confirmed,
        "reports": reports,
        "level": level_view(db, user.id),
        "recent": [check_summary(*row) for row in recent],
        "activity": activity,
        "achievements": unlocked[:3],
    }


@router.get("/achievements")
def achievements(db: DB, user: CurrentUser):
    return {"items": achievements_view(db, user.id), "level": level_view(db, user.id)}


@router.get("/rewards")
def rewards(db: DB, user: CurrentUser):
    rows = db.execute(
        select(ThreatReward)
        .join(Threat)
        .where(Threat.reported_by == user.id)
        .order_by(ThreatReward.created_at.desc(), ThreatReward.threat_id.desc())
        .limit(100)
    )
    return {
        "items": [
            {"threat_id": reward.threat_id, "amount": reward.amount, "created_at": reward.created_at}
            for reward in rows.scalars()
        ]
    }
