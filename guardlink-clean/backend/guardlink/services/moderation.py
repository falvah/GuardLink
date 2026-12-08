from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from ..models import AuditEvent, Threat, ThreatEvidence, ThreatReward, ThreatStatus
from ..repositories.queries import lock_url
from ..security.urls import defang
from .feeds import known_in_feeds, lock_feed_membership
from .progress import THREAT_XP, lock_user, unlock


def audit(db, action, actor_id=None, target_type="account", target_id=None):
    db.add(AuditEvent(action=action, actor_id=actor_id, target_type=target_type, target_id=target_id))


def create_report(db, url_id, *, reporter_id, actor_id, kind, description, source, check_id=None):
    lock_feed_membership(db)
    lock_url(db, url_id)
    if known_in_feeds(db, url_id):
        raise HTTPException(409, "URL уже известен по импортированной базе угроз.")
    identifier = db.scalar(
        insert(Threat)
        .values(
            url_id=url_id,
            reported_by=reporter_id,
            type=kind,
            description=description.strip(),
            source=source,
        )
        .on_conflict_do_nothing(index_elements=["url_id"])
        .returning(Threat.id)
    )
    if identifier is None:
        raise HTTPException(409, "Этот URL уже зарегистрирован в базе угроз.")
    if check_id:
        db.add(ThreatEvidence(threat_id=identifier, check_id=check_id))
    db.add(ThreatStatus(threat_id=identifier, status="pending", changed_by=actor_id))
    audit(db, "threat_created", actor_id, "threat", identifier)
    db.commit()
    return identifier


def moderate(db, identifier, actor_id, status, comment, published):
    threat = db.get(Threat, identifier)
    if threat is None:
        raise HTTPException(404, "Заявка не найдена.")
    # Other authenticated writes lock the user before the feed and URL locks.
    if status == "confirmed" and threat.reported_by is not None:
        lock_user(db, threat.reported_by)
    url_id = threat.url_id
    lock_feed_membership(db)
    lock_url(db, url_id)
    previous = db.scalar(
        select(ThreatStatus)
        .where(ThreatStatus.threat_id == identifier)
        .order_by(ThreatStatus.id.desc())
        .limit(1)
    )
    comment = comment.strip()
    if (previous.status, previous.published, previous.comment) == (status, published, comment):
        return previous
    event = ThreatStatus(
        threat_id=identifier, status=status, comment=comment, published=published, changed_by=actor_id
    )
    db.add(event)
    if status == "confirmed" and threat.reported_by is not None and not known_in_feeds(db, url_id):
        reward = db.scalar(
            insert(ThreatReward)
            .values(threat_id=identifier, amount=THREAT_XP)
            .on_conflict_do_nothing(index_elements=["threat_id"])
            .returning(ThreatReward.threat_id)
        )
        if reward is not None:
            unlock(db, threat.reported_by)
    audit(db, f"threat_{status}", actor_id, "threat", identifier)
    db.commit()
    return event


def threat_view(threat, url, event, check_id, confirmed_at, *, public=False):
    data = {
        "id": threat.id,
        "url": defang(url.url, public=public),
        "type": threat.type,
        "source": threat.source,
        "status": event.status,
        "created_at": threat.created_at,
        "confirmed_at": confirmed_at,
    }
    if not public:
        data.update(
            description=threat.description,
            published=event.published,
            evidence_check_id=check_id,
            reported_by=threat.reported_by,
        )
    return data


def event_view(event):
    return {
        "id": event.id,
        "status": event.status,
        "comment": event.comment,
        "published": event.published,
        "changed_by": event.changed_by,
        "created_at": event.created_at,
    }
