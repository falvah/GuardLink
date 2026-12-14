from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..models import CheckLocalEvidence, Threat, ThreatEvidence, ThreatStatus, Url, UrlCheck, User


def lock_user(db: Session, user_id: int) -> User | None:
    return db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )


def get_or_create_url(db, url: str) -> int:
    new = db.scalar(
        insert(Url).values(url=url).on_conflict_do_nothing(index_elements=["url"]).returning(Url.id)
    )
    return new if new is not None else db.scalar(select(Url.id).where(Url.url == url))


def lock_url(db, url_id):
    # FOR NO KEY UPDATE serializes source changes and permits foreign-key checks.
    db.execute(select(Url.id).where(Url.id == url_id).with_for_update(key_share=True))


def current_event():
    return (
        select(func.max(ThreatStatus.id))
        .where(ThreatStatus.threat_id == Threat.id)
        .correlate(Threat)
        .scalar_subquery()
    )


def check_rows():
    return (
        select(
            UrlCheck,
            Url,
            ThreatStatus,
        )
        .join(Url, Url.id == UrlCheck.url_id)
        .outerjoin(CheckLocalEvidence, CheckLocalEvidence.check_id == UrlCheck.id)
        .outerjoin(ThreatStatus, ThreatStatus.id == CheckLocalEvidence.event_id)
    )


def confirmed_since():
    # A comment on a confirmed record does not change its confirmation date.
    event = ThreatStatus.__table__.alias("decision")
    boundary = ThreatStatus.__table__.alias("prior_status")
    last_unconfirmed = (
        select(func.coalesce(func.max(boundary.c.id), 0))
        .where(boundary.c.threat_id == Threat.id, boundary.c.status != "confirmed")
        .correlate(Threat)
        .scalar_subquery()
    )
    return (
        select(event.c.created_at)
        .where(event.c.threat_id == Threat.id, event.c.status == "confirmed", event.c.id > last_unconfirmed)
        .order_by(event.c.id)
        .limit(1)
        .correlate(Threat)
        .scalar_subquery()
    )


def threat_rows():
    return (
        select(Threat, Url, ThreatStatus, ThreatEvidence.check_id, confirmed_since().label("confirmed_at"))
        .join(Url, Url.id == Threat.url_id)
        .join(ThreatStatus, ThreatStatus.id == current_event())
        .outerjoin(ThreatEvidence, ThreatEvidence.threat_id == Threat.id)
    )


def page(db, query, params, serialize):
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    results = db.execute(query.offset((params.page - 1) * params.limit).limit(params.limit))
    return {
        "items": [serialize(*row) for row in results],
        "total": total,
        "page": params.page,
        "limit": params.limit,
    }


def substring(text_column, text: str):
    return func.lower(text_column).contains(text.lower().strip(), autoescape=True)
