import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO, TextIOWrapper
from threading import Event
from time import monotonic

import httpx
from sqlalchemy import func, select, text, update

from ..database import session_factory
from ..models import FeedSource, FeedUrl
from ..security.urls import InvalidURL, normalize

logger = logging.getLogger(__name__)
IMPORT_LOCK = 4517513
MAX_BYTES = 96 * 1024 * 1024
MAX_DOWNLOAD_SECONDS = 240


@dataclass(frozen=True)
class Feed:
    code: str
    label: str
    interval: timedelta
    urls: tuple[str, ...]


FEEDS = (
    Feed(
        "openphish",
        "OpenPhish",
        timedelta(hours=12),
        (
            "https://openphish.com/feed.txt",
            "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        ),
    ),
    Feed(
        "phishing_database",
        "Phishing.Database",
        timedelta(hours=24),
        (
            "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
            "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
        ),
    ),
)


class RefreshStopped(Exception):
    pass


def check_stop(stop: Event | None):
    if stop is not None and stop.is_set():
        raise RefreshStopped


def download(url: str, *, stop: Event | None = None) -> set[str]:
    started = monotonic()
    content = bytearray()
    with httpx.Client(timeout=12, follow_redirects=False) as client, client.stream("GET", url) as response:
        # If the primary redirects to a mirror, the next configured URL is tried independently.
        response.raise_for_status()
        for chunk in response.iter_bytes():
            check_stop(stop)
            if len(content) + len(chunk) > MAX_BYTES or monotonic() - started > MAX_DOWNLOAD_SECONDS:
                raise ValueError("Feed download limit exceeded")
            content.extend(chunk)

    urls = set()
    invalid = 0
    valid = 0
    with TextIOWrapper(BytesIO(content), encoding="utf-8-sig") as lines:
        del content
        for line in lines:
            check_stop(stop)
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                if not raw.lower().startswith(("http://", "https://")):
                    raise InvalidURL("Expected an absolute HTTP(S) URL")
                urls.add(normalize(raw).url)
            except InvalidURL:
                invalid += 1
            else:
                valid += 1
    if not valid or invalid > valid:
        raise ValueError("Empty feed or unexpected URL list format")
    return urls


def import_urls(db, source: str, urls: set[str], *, stop: Event | None = None):
    # Serialize imports with decisions that may award a reporter XP.
    db.execute(select(func.pg_advisory_xact_lock(IMPORT_LOCK)))
    ordered = sorted(urls)
    added = 0
    for start in range(0, len(ordered), 5000):
        check_stop(stop)
        batch = ordered[start : start + 5000]
        db.execute(
            text("""
            INSERT INTO urls (url) SELECT unnest(CAST(:urls AS text[]))
            ON CONFLICT (url) DO NOTHING
        """),
            {"urls": batch},
        )
        result = db.execute(
            text("""
            INSERT INTO feed_urls (source, url_id)
            SELECT :source, id FROM urls WHERE url = ANY(CAST(:urls AS text[]))
            ON CONFLICT (source, url_id) DO NOTHING
        """),
            {"source": source, "urls": batch},
        )
        added += result.rowcount
    db.execute(
        update(FeedSource).where(FeedSource.code == source).values(updated_at=func.clock_timestamp())
    )
    return added


def lock_feed_membership(db):
    db.execute(select(func.pg_advisory_xact_lock_shared(IMPORT_LOCK)))


def known_in_feeds(db, url_id: int) -> bool:
    return db.scalar(select(FeedUrl.url_id).where(FeedUrl.url_id == url_id).limit(1)) is not None


def refresh(feed: Feed, stop: Event | None = None):
    factory = session_factory()
    now = datetime.now(UTC)
    with factory.begin() as db:
        source = db.scalar(select(FeedSource).where(FeedSource.code == feed.code).with_for_update())
        if source is None or (source.attempted_at and source.attempted_at > now - feed.interval):
            return
        previous_attempt = source.attempted_at
        source.attempted_at = now

    try:
        for url in feed.urls:
            check_stop(stop)
            try:
                urls = download(url, stop=stop)
            except (httpx.HTTPError, ValueError) as error:
                logger.info("Feed %s download failed at %s (%s)", feed.label, url, type(error).__name__)
                continue
            check_stop(stop)
            with factory.begin() as db:
                added = import_urls(db, feed.code, urls, stop=stop)
            logger.info("Feed %s refreshed: %d URLs, %d new", feed.label, len(urls), added)
            return
        check_stop(stop)
    except RefreshStopped:
        with factory.begin() as db:
            db.execute(
                update(FeedSource)
                .where(FeedSource.code == feed.code, FeedSource.attempted_at == now)
                .values(attempted_at=previous_attempt)
            )
        return
    logger.warning("Feed %s unavailable. Existing PostgreSQL data kept.", feed.label)


async def refresh_periodically(stop: Event):
    async def refresh_source(feed):
        try:
            await asyncio.to_thread(refresh, feed, stop)
        except Exception as error:
            logger.error("Feed %s refresh failed (%s)", feed.label, type(error).__name__)

    while not stop.is_set():
        await asyncio.gather(*(refresh_source(feed) for feed in FEEDS))
        await asyncio.to_thread(stop.wait, 300)
