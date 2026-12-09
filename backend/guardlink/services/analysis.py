from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import and_, select

from ..models import (
    CheckFeedResult,
    CheckLocalEvidence,
    CheckReason,
    FeedSource,
    FeedUrl,
    Threat,
    ThreatEvidence,
    ThreatStatus,
    Url,
    UrlCheck,
)
from ..repositories.queries import check_rows, current_event, get_or_create_url
from ..security.sessions import GUEST_ACCESS_AGE, lock_session_user
from ..security.urls import InvalidURL, defang, normalize
from .feeds import ACTIVE_FEED, FEEDS
from .progress import unlock
from .risk import REASON_META, calculate, risk_level, website_identity


def valid_url(raw: str):
    try:
        return normalize(raw)
    except InvalidURL as exc:
        raise HTTPException(422, str(exc)) from exc


def visible_check(db, check_id, user_id, guest_hash, *, admin=False):
    row = db.execute(check_rows().where(UrlCheck.id == check_id)).one_or_none()
    if row is not None:
        check = row[0]
        if admin or (user_id is not None and check.user_id == user_id):
            return row
        if (
            guest_hash
            and check.user_id is None
            and check.guest_hash == guest_hash
            and check.created_at > datetime.now(UTC) - GUEST_ACCESS_AGE
        ):
            return row
        if (
            user_id is not None
            and db.scalar(
                select(Threat.id)
                .join(ThreatEvidence)
                .where(ThreatEvidence.check_id == check_id, Threat.reported_by == user_id)
            )
            is not None
        ):
            return row
    raise HTTPException(404, "Проверка не найдена.")


def database_evidence(db, url: str):
    event = db.scalar(
        select(ThreatStatus)
        .select_from(Threat)
        .join(Url, Url.id == Threat.url_id)
        .join(ThreatStatus, ThreatStatus.id == current_event())
        .where(Url.url == url)
    )
    local_updated_at = db.scalar(select(ThreatStatus.created_at).order_by(ThreatStatus.id.desc()).limit(1))
    url_id = select(Url.id).where(Url.url == url).scalar_subquery()
    rows = db.execute(
        select(FeedSource, FeedUrl.url_id).outerjoin(
            FeedUrl, and_(FeedUrl.source == FeedSource.code, FeedUrl.url_id == url_id)
        )
    )
    now = datetime.now(UTC)
    feeds = {feed.code: feed for feed in FEEDS}
    results = []
    for source, match in rows:
        updated = source.updated_at
        status = "match" if match is not None else "no_match" if updated else "no_feed"
        cached = updated is not None and (
            (source.code == ACTIVE_FEED and not source.snapshot_ready)
            or (source.attempted_at is not None and source.attempted_at > updated)
            or now - updated > feeds[source.code].interval
        )
        results.append(
            CheckFeedResult(source=source.code, status=status, updated_at=updated, cached=cached)
        )
    return event, local_updated_at, results


def save_check(db, data, user_id, guest_hash, session_hash, *, local, rules):
    if user_id is not None:
        lock_session_user(db, user_id, session_hash)
    url_id = get_or_create_url(db, data.url)
    event, local_updated_at, sources = local
    matched = {result.source for result in sources if result.status == "match"}
    score, reasons = calculate(
        data,
        confirmed=bool(event and event.status == "confirmed"),
        matched=matched,
        rules=rules,
    )
    check = UrlCheck(
        user_id=user_id,
        guest_hash=guest_hash if user_id is None else None,
        url_id=url_id,
        risk_score=score,
        local_updated_at=local_updated_at,
    )
    db.add(check)
    db.flush()
    if event:
        db.add(CheckLocalEvidence(check_id=check.id, event_id=event.id))
    for result in sources:
        result.check_id = check.id
    db.add_all(sources)
    db.add_all(
        CheckReason(
            check_id=check.id,
            reason_code=reason.code,
            description=reason.description,
            score_contribution=reason.weight,
        )
        for reason in reasons
    )
    if user_id is not None:
        unlock(db, user_id)
    db.commit()
    return check_detail(db, check, db.get(Url, url_id), event)


def check_summary(check, url, event):
    return {
        "id": check.id,
        "url": defang(url.url),
        "risk_score": check.risk_score,
        "risk": risk_level(check.risk_score),
        "created_at": check.created_at,
        "local_status": event.status if event else "unknown",
    }


def check_detail(db, check, url, event):
    evidence = list(
        db.scalars(select(CheckReason).where(CheckReason.check_id == check.id).order_by(CheckReason.id))
    )
    results = {
        row.source: row
        for row in db.scalars(select(CheckFeedResult).where(CheckFeedResult.check_id == check.id))
    }
    sources = []
    for feed in FEEDS:
        row = results.get(feed.code)
        sources.append(
            {
                "code": feed.code,
                "name": feed.label,
                "status": row.status if row else "unknown",
                "updated_at": row.updated_at if row else None,
                "cached": row.cached if row else False,
            }
        )
    return {
        **check_summary(check, url, event),
        "website": website_identity(url.url),
        "reasons": [
            {
                "code": item.reason_code,
                "name": REASON_META.get(item.reason_code, (item.reason_code, ""))[0],
                "source": REASON_META.get(item.reason_code, ("", "GuardLink"))[1],
                "description": item.description,
                "contribution": item.score_contribution,
            }
            for item in evidence
        ],
        "local_updated_at": check.local_updated_at,
        "sources": sources,
    }
