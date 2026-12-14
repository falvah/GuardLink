from fastapi import APIRouter, HTTPException, Request, Response
from pydantic_core import PydanticCustomError
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from ..config import settings
from ..models import LoginSession, User
from ..repositories.queries import lock_user
from ..schemas import Credentials, CredentialsUpdate, Registration
from ..security.limits import limit
from ..security.passwords import hash_password, needs_rehash, validate_new_password, verify_password
from ..security.sessions import (
    DB,
    SESSION_COOKIE,
    CurrentUser,
    OptionalUser,
    cookie_hash,
    issue_session,
    lock_session_user,
    user_view,
)
from ..services.moderation import audit

router = APIRouter(prefix="/auth", tags=["Сессии"])


@router.get("/session")
def session(user: OptionalUser):
    return {"user": user_view(user) if user else None}


@router.post("/register", status_code=201)
def register(payload: Registration, request: Request, response: Response, db: DB):
    limit(request, db, "register", 8, 3600)
    user = User(
        username=payload.username, email=payload.email, password_hash=hash_password(payload.password)
    )
    db.add(user)
    try:
        db.flush()
        issue_session(db, request, response, user.id)
        audit(db, "register", user.id)
        db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Имя пользователя или почта уже заняты.") from exc
    return {"user": user_view(user)}


@router.post("/login")
def login(payload: Credentials, request: Request, response: Response, db: DB):
    email = payload.email
    limit(request, db, "login", 20, 900)
    limit(request, db, "login-ip-email", 8, 900, email, per_ip=True)
    user_id = db.scalar(select(User.id).where(func.lower(User.email) == email))
    user = lock_user(db, user_id) if user_id is not None else None
    valid = verify_password(payload.password, user.password_hash if user else None)
    if not valid or not user or not user.active:
        audit(db, "login_failed", user.id if user else None)
        db.commit()
        raise HTTPException(401, "Не удалось войти с указанными данными.")
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    issue_session(db, request, response, user.id)
    audit(db, "login", user.id)
    db.commit()
    return {"user": user_view(user)}


@router.post("/logout")
def logout(request: Request, response: Response, db: DB, user: OptionalUser):
    token = cookie_hash(request, SESSION_COOKIE)
    if token:
        owner_id = db.scalar(select(LoginSession.user_id).where(LoginSession.token_hash == token))
        if owner_id is not None:
            # Authenticated writes hold this user lock through commit.
            lock_user(db, owner_id)
            revoked = db.scalar(
                delete(LoginSession).where(LoginSession.token_hash == token).returning(LoginSession.user_id)
            )
            if user and revoked == user.id:
                audit(db, "logout", user.id)
        db.commit()
    response.delete_cookie(
        SESSION_COOKIE, secure=settings().cookie_secure, samesite="strict", httponly=True
    )
    return {"ok": True}


@router.patch("/profile")
def profile(payload: CredentialsUpdate, request: Request, response: Response, db: DB, user: CurrentUser):
    limit(request, db, "profile", 10, 900, str(user.id))
    user = lock_session_user(db, user.id, cookie_hash(request, SESSION_COOKIE))
    if payload.new_password is not None and payload.current_password is not None:
        if not verify_password(payload.current_password, user.password_hash):
            raise HTTPException(400, "Текущий пароль неверен.")
        if payload.new_password == payload.current_password:
            raise HTTPException(422, "Новый пароль должен отличаться от текущего.")
        try:
            validate_new_password(
                payload.new_password, username=payload.username or user.username, email=user.email
            )
        except PydanticCustomError as exc:
            raise HTTPException(422, str(exc)) from exc
        user.password_hash = hash_password(payload.new_password)
        db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
        issue_session(db, request, response, user.id)
        audit(db, "password_changed", user.id)
    if payload.username:
        user.username = payload.username
    try:
        db.commit()
    except IntegrityError as exc:
        raise HTTPException(409, "Имя пользователя уже занято.") from exc
    return {"user": user_view(user)}
