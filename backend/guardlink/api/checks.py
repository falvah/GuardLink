import json
import logging
from contextlib import aclosing
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..schemas import CheckInput
from ..security.limits import limit
from ..security.sessions import DB, SESSION_COOKIE, OptionalUser, cookie_hash, guest_owner
from ..services.analysis import check_detail, valid_url, visible_check
from ..services.check_pipeline import run_check

router = APIRouter(prefix="/checks", tags=["Проверки"])


async def check_response(request, response, data, user_id, guest_id):
    events = run_check(data, user_id, guest_id, cookie_hash(request, SESSION_COOKIE))
    if "application/x-ndjson" not in request.headers.get("accept", ""):
        return await finish(events)

    async def stream():
        try:
            async for event in events:
                yield json.dumps(jsonable_encoder(event), ensure_ascii=False) + "\n"
        except HTTPException as error:
            yield json.dumps({"error": error.detail}, ensure_ascii=False) + "\n"
        except Exception as error:
            logging.getLogger(__name__).error("Check failed: %s", type(error).__name__)
            yield json.dumps({"error": "Не удалось завершить проверку."}, ensure_ascii=False) + "\n"
        finally:
            await events.aclose()

    result = StreamingResponse(
        stream(),
        status_code=201,
        media_type="application/x-ndjson",
        headers={"X-Accel-Buffering": "no"},
    )
    result.raw_headers.extend(
        (name, value) for name, value in response.raw_headers if name == b"set-cookie"
    )
    return result


async def finish(events):
    async with aclosing(events):
        async for event in events:
            if "result" in event:
                return event["result"]
    raise HTTPException(503, "Не удалось завершить проверку.")


@router.post("", status_code=201)
async def create(payload: CheckInput, request: Request, response: Response, db: DB, user: OptionalUser):
    # Release the request transaction before the analysis runs in worker threads.
    await run_in_threadpool(limit, request, db, "check", 60, 900)
    data = valid_url(payload.url)
    user_id = user.id if user else None
    guest_id = None if user else guest_owner(request, response)
    await run_in_threadpool(db.rollback)
    return await check_response(request, response, data, user_id, guest_id)


@router.get("/{check_id}")
def detail(check_id: UUID, request: Request, db: DB, user: OptionalUser):
    row = visible_check(db, check_id, user.id if user else None, guest_owner(request))
    return check_detail(db, *row)


@router.post("/{check_id}/repeat", status_code=201)
async def repeat(check_id: UUID, request: Request, db: DB, user: OptionalUser):
    user_id = user.id if user else None
    guest = guest_owner(request)

    def prepare():
        limit(request, db, "check", 60, 900)
        _, url, _ = visible_check(db, check_id, user_id, guest)
        raw = url.url
        db.rollback()
        return valid_url(raw)

    data = await run_in_threadpool(prepare)
    return await finish(run_check(data, user_id, guest, cookie_hash(request, SESSION_COOKIE)))
