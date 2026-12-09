from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Path, Query, Request
from sqlalchemy import delete, func, or_, select

from ..models import AuditAction, AuditEvent, LoginSession, Threat, ThreatStatus, Url, User
from ..repositories.queries import get_or_create_url, page, substring, threat_rows
from ..schemas import (
    AdminThreatFilters,
    AdminUserFilters,
    ManualThreatInput,
    ModerationInput,
    PageParams,
    UserAdminInput,
)
from ..security.limits import limit
from ..security.sessions import DB, SESSION_COOKIE, Admin, cookie_hash, lock_session_user, user_view
from ..services.analysis import check_detail, valid_url, visible_check
from ..services.feeds import lock_feed_membership
from ..services.moderation import audit, create_report, event_view, moderate, threat_view
from ..services.progress import lock_user
from .threats import service_stats

router = APIRouter(prefix="/admin", tags=["Администрирование"])


RecordId = Annotated[int, Path(ge=1, le=2**31 - 1)]


def lock_admin_write(request: Request, db: DB, admin: Admin) -> User:
    limit(request, db, "admin-write", 120, 900, str(admin.id))
    db.execute(select(func.pg_advisory_xact_lock(4517512)))
    actor = lock_session_user(db, admin.id, cookie_hash(request, SESSION_COOKIE))
    if actor.role != "admin":
        raise HTTPException(403, "Требуются права администратора.")
    return actor


@router.get("/stats")
def stats(db: DB, admin: Admin):
    query = threat_rows().where(ThreatStatus.status == "pending")
    pending = db.scalar(select(func.count()).select_from(query.subquery()))
    return {**service_stats(db), "pending": pending}


@router.get("/threats")
def threats(params: Annotated[AdminThreatFilters, Query()], db: DB, admin: Admin):
    query = threat_rows()
    if params.status:
        query = query.where(ThreatStatus.status == params.status)
    if params.type:
        query = query.where(Threat.type == params.type)
    if params.q.strip():
        q = params.q.replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")
        query = query.where(substring(func.split_part(Url.url, "?", 1), q))
    order = {
        "new": (ThreatStatus.id.desc(),),
        "old": (ThreatStatus.id.asc(),),
        "detected": (Threat.created_at.desc(), Threat.id.desc()),
    }
    return page(db, query.order_by(*order[params.sort]), params, threat_view)


@router.post("/threats", status_code=201)
def manual_report(payload: ManualThreatInput, request: Request, db: DB, admin: Admin):
    actor = lock_admin_write(request, db, admin)
    lock_feed_membership(db)
    url_id = get_or_create_url(db, valid_url(payload.url).url)
    identifier = create_report(
        db,
        url_id,
        reporter_id=None,
        actor_id=actor.id,
        kind=payload.type,
        description=payload.description,
        source="admin",
    )
    return {"id": identifier, "status": "pending"}


@router.get("/threats/{identifier}")
def threat_detail(identifier: RecordId, db: DB, admin: Admin):
    row = db.execute(threat_rows().where(Threat.id == identifier)).one_or_none()
    if row is None:
        raise HTTPException(404, "Заявка не найдена.")
    events = db.scalars(
        select(ThreatStatus).where(ThreatStatus.threat_id == identifier).order_by(ThreatStatus.id.desc())
    )
    data = threat_view(*row)
    data["history"] = [event_view(event) for event in events]
    if data["evidence_check_id"]:
        data["evidence"] = check_detail(
            db, *visible_check(db, data["evidence_check_id"], None, None, admin=True)
        )
    else:
        data["evidence"] = None
    return data


@router.patch("/threats/{identifier}")
def change_threat(identifier: RecordId, payload: ModerationInput, request: Request, db: DB, admin: Admin):
    actor = lock_admin_write(request, db, admin)
    return event_view(
        moderate(db, identifier, actor.id, payload.status, payload.comment, payload.published)
    )


@router.get("/checks/{check_id}")
def admin_check(check_id: UUID, db: DB, admin: Admin):
    return check_detail(db, *visible_check(db, check_id, None, None, admin=True))


@router.get("/users")
def users(params: Annotated[AdminUserFilters, Query()], db: DB, admin: Admin):
    query = select(User).order_by(User.id.desc())
    if params.q.strip():
        query = query.where(or_(substring(User.email, params.q), substring(User.username, params.q)))
    return page(db, query, params, user_view)


@router.patch("/users/{identifier}")
def change_user(identifier: RecordId, payload: UserAdminInput, request: Request, db: DB, admin: Admin):
    actor = lock_admin_write(request, db, admin)
    if identifier == actor.id:
        raise HTTPException(409, "Изменить свой доступ может другой администратор.")
    target = lock_user(db, identifier)
    if target is None:
        raise HTTPException(404, "Пользователь не найден.")
    if (target.role, target.active) == (payload.role, payload.active):
        return user_view(target)
    target.role = payload.role
    target.active = payload.active
    db.execute(delete(LoginSession).where(LoginSession.user_id == target.id))
    audit(
        db,
        f"user_{payload.role}_{'active' if payload.active else 'blocked'}",
        actor.id,
        target_id=target.id,
    )
    db.commit()
    return user_view(target)


@router.get("/audit")
def audit_log(params: Annotated[PageParams, Query()], db: DB, admin: Admin):
    def serialize(event, target_type):
        return {
            "id": event.id,
            "actor_id": event.actor_id,
            "action": event.action,
            "target_type": target_type,
            "target_id": event.target_id,
            "created_at": event.created_at,
        }

    query = select(AuditEvent, AuditAction.target_type).join(AuditAction)
    return page(db, query.order_by(AuditEvent.id.desc()), params, serialize)
