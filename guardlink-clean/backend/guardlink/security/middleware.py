from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

from ..config import settings

MAX_BODY = 16384
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class SecurityMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_safe(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cache-Control"] = "no-store"
                headers["Content-Security-Policy"] = (
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
                )
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                if settings().cookie_secure:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
            await send(message)

        if scope["method"] in MUTATING_METHODS:
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            if (
                headers.get("x-guardlink-request") != "1"
                or (origin is not None and origin not in settings().origins)
                or headers.get("sec-fetch-site") == "cross-site"
            ):
                await JSONResponse({"detail": "Запрос отклонён проверкой CSRF."}, 403)(
                    scope, receive, send_safe
                )
                return
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_BODY:
                    await JSONResponse({"detail": "Слишком большой запрос."}, 413)(
                        scope, receive, send_safe
                    )
                    return
                body.extend(chunk)
                if not message.get("more_body"):
                    break

            async def replay():
                nonlocal body
                if body is None:
                    return await receive()
                request_message = {"type": "http.request", "body": bytes(body), "more_body": False}
                body = None
                return request_message

            await self.app(scope, replay, send_safe)
            return
        await self.app(scope, receive, send_safe)
