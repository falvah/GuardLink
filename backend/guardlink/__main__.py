import argparse
from datetime import UTC, datetime, timedelta
from getpass import getpass

from sqlalchemy import delete, func, select

from .database import session_factory
from .models import LoginSession, RateBucket, User
from .schemas import Registration
from .security.passwords import MIN_PASSWORD_LENGTH, hash_password
from .services.moderation import audit


def promote(payload: Registration):
    with session_factory().begin() as db:
        db.execute(select(func.pg_advisory_xact_lock(4517512)))
        user = db.scalar(
            select(User).where(func.lower(User.email) == payload.email).with_for_update(key_share=True)
        )
        if user and user.username.casefold() != payload.username.casefold():
            raise SystemExit("Этот адрес принадлежит пользователю с другим именем.")
        if not user:
            user = User(username=payload.username, email=payload.email)
            db.add(user)
        user.password_hash = hash_password(payload.password)
        user.role, user.active = "admin", True
        db.flush()
        db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
        audit(db, "admin_provisioned", target_id=user.id)
        return user.id


def main():
    parser = argparse.ArgumentParser(prog="python -m guardlink")
    commands = parser.add_subparsers(dest="command", required=True)
    admin_command = commands.add_parser("admin")
    admin_command.add_argument("username")
    admin_command.add_argument("email")
    commands.add_parser("prune")
    args = parser.parse_args()
    if args.command == "prune":
        with session_factory().begin() as db:
            now = datetime.now(UTC)
            db.execute(delete(LoginSession).where(LoginSession.expires_at <= now))
            db.execute(
                delete(RateBucket).where(
                    RateBucket.window_start < int((now - timedelta(days=2)).timestamp())
                )
            )
        return
    password = getpass(f"Пароль администратора (от {MIN_PASSWORD_LENGTH} символов): ")
    try:
        payload = Registration(username=args.username, email=args.email, password=password)
    except ValueError:
        parser.error("Проверьте имя, адрес почты и требования к новому паролю.")
    admin = promote(payload)
    print(f"Администратор готов (ID {admin}).")


if __name__ == "__main__":
    main()
