import asyncio
import logging
from contextlib import asynccontextmanager
from threading import Event

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, TimeoutError

from .api import account, admin, auth, checks, threats
from .config import settings
from .security.middleware import SecurityMiddleware
from .security.sessions import DB
from .services.feeds import refresh_periodically


@asynccontextmanager
async def lifespan(app: FastAPI):
    stop = Event()
    updates = asyncio.create_task(refresh_periodically(stop))
    try:
        yield
    finally:
        stop.set()
        await updates


app = FastAPI(
    lifespan=lifespan,
    title="GuardLink API",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)
app.add_middleware(SecurityMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings().origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "X-GuardLink-Request"],
)

logger = logging.getLogger(__name__)


@app.exception_handler(OperationalError)
@app.exception_handler(TimeoutError)
def database_unavailable(_: Request, error: Exception):
    logger.warning("Database operation unavailable (%s)", type(error).__name__)
    return JSONResponse({"detail": "База данных временно недоступна. Попробуйте ещё раз."}, status_code=503)


for router in (auth.router, checks.router, account.router, threats.router, admin.router):
    app.include_router(router, prefix="/api")


@app.exception_handler(RequestValidationError)
def validation_error(_: Request, error: RequestValidationError):
    # FastAPI's default payload includes rejected input, which can contain passwords and URLs.
    labels = {
        "username": "Имя пользователя",
        "email": "Электронная почта",
        "password": "Пароль",
        "current_password": "Текущий пароль",
        "new_password": "Новый пароль",
        "url": "Адрес ссылки",
        "description": "Описание",
        "comment": "Комментарий",
        "type": "Тип угрозы",
        "q": "Поисковый запрос",
        "status": "Статус",
        "role": "Роль",
        "page": "Страница",
        "limit": "Размер страницы",
        "sort": "Сортировка",
        "risk": "Уровень риска",
        "start": "Начальная дата",
        "end": "Конечная дата",
        "published": "Публикация",
        "active": "Доступ",
        "identifier": "Идентификатор",
        "check_id": "Идентификатор проверки",
    }
    fields = []
    messages = []
    for entry in error.errors():
        name = entry["loc"][-1]
        field = name if name in labels else ""
        code = entry["type"]
        fields.append({"field": field, "code": code})
        ctx = entry.get("ctx", {})
        if code == "guardlink_validation":
            messages.append(entry["msg"])
            continue
        if code in {"string_too_short", "too_short"}:
            hint = f"минимум {ctx['min_length']} симв."
        elif code in {"string_too_long", "too_long"}:
            hint = f"максимум {ctx['max_length']} симв."
        else:
            hint = {
                "missing": "обязательное поле",
                "string_pattern_mismatch": "допустимы буквы, цифры, точка, дефис и подчёркивание",
                "extra_forbidden": "лишнее поле",
                "json_invalid": "проверьте формат JSON",
            }.get(code, "проверьте значение")
        messages.append(f"{labels.get(field, 'Запрос')} — {hint}.")
    return JSONResponse({"detail": " ".join(dict.fromkeys(messages)), "fields": fields}, status_code=422)


@app.get("/api/health")
def health(db: DB):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}
