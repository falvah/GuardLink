import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import LoginSession, User
from ..repositories.queries import lock_user

DB = Annotated[Session, Depends(get_db)]
SESSION_COOKIE = "guardlink_session"
GUEST_COOKIE = "guardlink_guest"
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
GUEST_ACCESS_AGE = timedelta(days=30)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def cookie_hash(request: Request, name: str) -> str | None:
    raw = request.cookies.get(name, "")
    return digest(raw) if TOKEN_PATTERN.fullmatch(raw) else None


def set_cookie(response: Response, name: str, raw: str, max_age: int):
    response.set_cookie(
        name,
        raw,
        max_age=max_age,
        secure=settings().cookie_secure,
        httponly=True,
        samesite="strict",
    )


def issue_session(db: Session, request: Request, response: Response, user_id: int):
    old_token = cookie_hash(request, SESSION_COOKIE)
    if old_token:
        db.execute(delete(LoginSession).where(LoginSession.token_hash == old_token))
    raw = secrets.token_urlsafe(32)
    age = timedelta(hours=settings().session_hours)
    db.add(LoginSession(token_hash=digest(raw), user_id=user_id, expires_at=datetime.now(UTC) + age))
    set_cookie(response, SESSION_COOKIE, raw, int(age.total_seconds()))


def guest_owner(request: Request, response: Response | None = None) -> str | None:
    known = cookie_hash(request, GUEST_COOKIE)
    if known is None and response is not None:
        raw = secrets.token_urlsafe(32)
        set_cookie(response, GUEST_COOKIE, raw, int(GUEST_ACCESS_AGE.total_seconds()))
        return digest(raw)
    return known


def get_user(request: Request, db: DB) -> User | None:
    token = cookie_hash(request, SESSION_COOKIE)
    if not token:
        return None
    return db.scalar(
        select(User)
        .join(LoginSession, LoginSession.user_id == User.id)
        .where(
            LoginSession.token_hash == token,
            LoginSession.expires_at > datetime.now(UTC),
            User.active.is_(True),
        )
    )


def lock_session_user(db: Session, user_id: int, token: str | None) -> User:
    # Read the session after taking the same user lock used by password and access changes.
    user = lock_user(db, user_id)
    if (
        not user
        or not user.active
        or not token
        or db.scalar(
            select(LoginSession.token_hash).where(
                LoginSession.token_hash == token,
                LoginSession.user_id == user_id,
                LoginSession.expires_at > datetime.now(UTC),
            )
        )
        is None
    ):
        raise HTTPException(401, "Сессия истекла. Войдите снова.")
    return user


def require_user(user: Annotated[User | None, Depends(get_user)]) -> User:
    if user is None:
        raise HTTPException(401, "Войдите в аккаунт.")
    return user


def require_admin(user: Annotated[User, Depends(require_user)]) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Требуются права администратора.")
    return user


def user_view(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "active": user.active,
        "created_at": user.created_at,
    }


OptionalUser = Annotated[User | None, Depends(get_user)]
CurrentUser = Annotated[User, Depends(require_user)]
Admin = Annotated[User, Depends(require_admin)]
