import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

from argon2 import PasswordHasher
from sqlalchemy import delete, func, select, update

from guardlink.api import admin as admin_api
from guardlink.api import auth as auth_api
from guardlink.config import settings
from guardlink.models import LoginSession, Threat, ThreatReward, UrlCheck, User, UserAchievement
from guardlink.security.sessions import SESSION_COOKIE, digest
from guardlink.services import check_pipeline
from guardlink.services.moderation import moderate

PASSWORD = "fixture-password-only"


def register(client, name="member", mail=None):
    return client.post(
        "/api/auth/register",
        json={
            "username": name,
            "email": mail or f"{name}@example.com",
            "password": PASSWORD,
        },
    )


def scan(client, url="http://example.com/verify"):
    return client.post("/api/checks", json={"url": url})


def report(client, check_id):
    return client.post(
        "/api/reports",
        json={
            "check_id": check_id,
            "type": "phishing",
            "description": "A test report for the moderation queue.",
        },
    )


def make_admin(client, postgres):
    admin = register(client, "moderator").json()["user"]
    with postgres.begin() as db:
        db.get(User, admin["id"]).role = "admin"
    return admin["id"]


def test_phishing_signals_are_saved_in_report(clients):
    client = clients()
    url = "https://g00g1e.portal.example.org/verify-identity?return-url=https://other.example"
    response = scan(client, url)
    assert response.status_code == 201
    result = response.json()

    saved = client.get(f"/api/checks/{result['id']}").json()
    assert saved["risk_score"] == 44
    assert saved["risk"] == "moderate"
    assert {reason["code"]: reason["contribution"] for reason in saved["reasons"]} == {
        "brand_subdomain": 24,
        "lure_phrase": 10,
        "redirect": 10,
    }


def test_auth_access_and_csrf(clients, postgres):
    member = clients()
    result = register(member)
    assert result.status_code == 201
    assert "httponly" in result.headers["set-cookie"].lower()
    assert "samesite=strict" in result.headers["set-cookie"].lower()
    with postgres() as db:
        assert db.get(User, result.json()["user"]["id"]).password_hash.startswith("$argon2id$")
    assert register(clients(), "MEMBER", "other@example.com").status_code == 409
    assert register(clients(), "second", "MEMBER@example.com").status_code == 409
    assert member.get("/api/admin/stats").status_code == 403
    assert clients().get("/api/me/overview").status_code == 401
    assert (
        member.post("/api/auth/logout", headers={"Origin": "https://elsewhere.example"}).status_code == 403
    )
    assert member.post("/api/auth/logout", headers={"X-GuardLink-Request": "0"}).status_code == 403
    assert member.post("/api/auth/logout").status_code == 200
    assert member.get("/api/auth/session").json()["user"] is None
    assert (
        member.post(
            "/api/auth/login", json={"email": "member@example.com", "password": "wrong"}
        ).status_code
        == 401
    )
    assert (
        member.post(
            "/api/auth/login", json={"email": "MEMBER@example.com", "password": PASSWORD}
        ).status_code
        == 200
    )
    assert member.get("/api/me/overview").status_code == 200
    assert member.post("/api/checks", content=b"a" * 17000).status_code == 413


def test_password_limits_and_revoking_access(clients, postgres):
    member = clients()
    user_id = register(member).json()["user"]["id"]
    admin = clients()
    make_admin(admin, postgres)
    for _ in range(8):
        result = clients().post(
            "/api/auth/login", json={"email": "member@example.com", "password": "wrong"}
        )
        assert result.status_code == 401
    assert (
        clients()
        .post("/api/auth/login", json={"email": "member@example.com", "password": PASSWORD})
        .status_code
        == 429
    )
    assert (
        clients(ip="198.51.100.34")
        .post("/api/auth/login", json={"email": "member@example.com", "password": PASSWORD})
        .status_code
        == 200
    )
    assert admin.get("/api/admin/users?q=member").json()["total"] == 1
    assert (
        admin.patch(f"/api/admin/users/{user_id}", json={"role": "user", "active": True}).status_code == 200
    )
    assert member.get("/api/me/overview").status_code == 200
    assert (
        admin.patch(f"/api/admin/users/{user_id}", json={"role": "user", "active": False}).status_code
        == 200
    )
    assert member.get("/api/me/overview").status_code == 401


def test_registration_checks_mailbox_and_new_password(clients, postgres):
    member = clients()
    payload = {"username": "member", "email": "member@example.com", "password": PASSWORD}
    for fields in (
        {"email": "Member <member@example.com>"},
        {"email": "member@example.com\r\n"},
        {"password": "short-password"},
        {"password": "passwordpassword"},
        {"password": "a" * 129},
        {"username": "same-as-password", "password": "same-as-password"},
        {"email": "same-as-password@example.com", "password": "same-as-password"},
    ):
        response = member.post("/api/auth/register", json=payload | fields)
        assert response.status_code == 422
        assert (payload | fields)["password"] not in response.text

    first = register(member, mail="  Member@EXAMPLE.COM  ")
    assert first.status_code == 201
    assert first.json()["user"]["email"] == "member@example.com"
    assert "password_hash" not in first.text and PASSWORD not in first.text
    second = register(clients(), "another")
    assert second.status_code == 201
    with postgres() as db:
        hashes = set(db.scalars(select(User.password_hash)))
        assert len(hashes) == 2 and all(value.startswith("$argon2id$") for value in hashes)
        assert db.get(LoginSession, digest(member.cookies[SESSION_COOKIE])) is not None
        assert db.get(LoginSession, member.cookies[SESSION_COOKIE]) is None


def test_password_change_checks_current_password_and_revokes_sessions(clients):
    member, other = clients(), clients()
    assert register(member).status_code == 201
    credentials = {"email": "member@example.com", "password": PASSWORD}
    assert other.post("/api/auth/login", json=credentials).status_code == 200
    previous_cookie = member.cookies[SESSION_COOKIE]
    new_password = "  длинная фраза с пробелами  "

    for current, new, status in (
        ("wrong", new_password, 400),
        (PASSWORD, PASSWORD, 422),
        (PASSWORD, "passwordpassword", 422),
    ):
        response = member.patch(
            "/api/auth/profile", json={"current_password": current, "new_password": new}
        )
        assert response.status_code == status
    assert other.get("/api/me/overview").status_code == 200

    response = member.patch(
        "/api/auth/profile", json={"current_password": PASSWORD, "new_password": new_password}
    )
    assert response.status_code == 200
    assert member.cookies[SESSION_COOKIE] != previous_cookie
    assert other.get("/api/me/overview").status_code == 401
    assert member.get("/api/me/overview").status_code == 200
    wrong = other.post("/api/auth/login", json=credentials)
    unknown = clients().post("/api/auth/login", json=credentials | {"email": "unknown@example.com"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert other.post("/api/auth/login", json=credentials | {"password": new_password}).status_code == 200


def test_legacy_password_can_sign_in_and_its_hash_is_upgraded(clients, postgres):
    password = "legacy-secret"
    old_hash = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1).hash(password)
    with postgres.begin() as db:
        db.add(User(username="legacy", email="legacy@example.com", password_hash=old_hash))
    payload = {"email": "legacy@example.com", "password": password}
    assert clients().post("/api/auth/login", json=payload).status_code == 200
    with postgres() as db:
        current_hash = db.scalar(select(User.password_hash).where(User.email == payload["email"]))
        assert current_hash != old_hash and current_hash.startswith("$argon2id$")
        assert PasswordHasher().verify(current_hash, password)


def test_https_session_cookie_is_secure_when_issued_and_deleted(clients, monkeypatch):
    monkeypatch.setattr(settings(), "cookie_secure", True)
    member = clients()
    member.base_url = "https://testserver"

    issued = register(member)
    assert issued.status_code == 201
    assert member.get("/api/auth/session").json()["user"] is not None
    deleted = member.post("/api/auth/logout")
    assert deleted.status_code == 200 and member.cookies.get(SESSION_COOKIE) is None

    for response in (issued, deleted):
        flags = {part.strip().lower() for part in response.headers["set-cookie"].split(";")[1:]}
        assert {"secure", "httponly", "samesite=strict"} <= flags


def test_logout_locks_account_before_removing_session(clients, monkeypatch):
    member = clients()
    user_id = register(member).json()["user"]["id"]
    token = digest(member.cookies[SESSION_COOKIE])
    original_lock = auth_api.lock_user
    locked_accounts = []

    def check_lock(db, identifier):
        user = original_lock(db, identifier)
        assert db.get(LoginSession, token) is not None
        locked_accounts.append(identifier)
        return user

    monkeypatch.setattr(auth_api, "lock_user", check_lock)
    assert member.post("/api/auth/logout").status_code == 200
    assert locked_accounts == [user_id]
    assert member.get("/api/auth/session").json()["user"] is None


def test_admin_write_rechecks_session_after_rate_limit(clients, postgres, monkeypatch):
    admin = clients()
    actor_id = make_admin(admin, postgres)
    original_limit = admin_api.limit

    def limit_with_revocation(*args):
        original_limit(*args)
        with postgres.begin() as db:
            db.execute(delete(LoginSession).where(LoginSession.user_id == actor_id))

    monkeypatch.setattr(admin_api, "limit", limit_with_revocation)
    result = admin.post(
        "/api/admin/threats",
        json={"url": "https://example.com/", "type": "phishing", "description": "Review fixture."},
    )
    assert result.status_code == 401
    with postgres() as db:
        assert db.scalar(select(func.count()).select_from(Threat)) == 0


def test_check_rechecks_session_before_saving(clients, postgres, monkeypatch):
    member = clients()
    user_id = register(member).json()["user"]["id"]
    original_heuristics = check_pipeline.heuristics

    def heuristics_with_revocation(data):
        with postgres.begin() as db:
            db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))
        return original_heuristics(data)

    monkeypatch.setattr(check_pipeline, "heuristics", heuristics_with_revocation)
    assert scan(member).status_code == 401
    with postgres() as db:
        assert db.scalar(select(func.count()).select_from(UrlCheck)) == 0


def test_guest_analysis_privacy_and_history(clients):
    guest = clients()
    result = scan(guest, "https://example.com/p?token=private#hidden")
    assert result.status_code == 201
    data = result.json()
    assert [source["status"] for source in data["sources"]] == ["no_feed", "no_feed"]
    assert data["url"] == "hxxps://example[.]com/p?…"
    assert guest.get(f"/api/checks/{data['id']}").status_code == 200
    assert clients().get(f"/api/checks/{data['id']}").status_code == 404
    assert report(guest, data["id"]).status_code == 401
    assert register(guest).status_code == 201
    assert report(guest, data["id"]).status_code == 201
    another = clients()
    register(another, "visitor")
    assert report(another, data["id"]).status_code == 404
    second = guest.post(f"/api/checks/{data['id']}/repeat").json()
    assert second["id"] != data["id"]
    assert guest.get("/api/me/history?q=example.com&risk=low&limit=1").json()["total"] == 1
    assert guest.get("/api/me/achievements").json()["level"]["xp"] == 0


def test_guest_report_expiry_keeps_access_for_its_reporter(clients, postgres):
    from datetime import UTC, datetime, timedelta
    from uuid import UUID

    client = clients()
    checked = scan(client).json()["id"]
    register(client)
    assert report(client, checked).status_code == 201
    with postgres.begin() as db:
        db.get(UrlCheck, UUID(checked)).created_at = datetime.now(UTC) - timedelta(days=31)

    assert client.get(f"/api/checks/{checked}").status_code == 200
    client.post("/api/auth/logout")
    assert client.get(f"/api/checks/{checked}").status_code == 404
    assert client.post(f"/api/checks/{checked}/repeat").status_code == 404


def test_history_sort_is_stable_across_pages_with_equal_dates(clients, postgres):
    member = clients()
    user_id = register(member).json()["user"]["id"]
    ids = sorted(scan(member, f"https://example.com/{index}").json()["id"] for index in range(2))
    with postgres.begin() as db:
        db.execute(update(UrlCheck).where(UrlCheck.user_id == user_id).values(created_at=func.now()))

    for sort, expected in (("old", ids), ("new", ids[::-1])):
        actual = []
        for page_number in (1, 2):
            response = member.get("/api/me/history", params={"sort": sort, "limit": 1, "page": page_number})
            assert response.status_code == 200
            actual.append(response.json()["items"][0]["id"])
        assert actual == expected


def test_confirmation_achievements_and_publication(clients, postgres):
    member = clients()
    register(member)
    initial = scan(member).json()
    assert (
        len([item for item in member.get("/api/me/achievements").json()["items"] if item["unlocked_at"]])
        == 1
    )
    identifier = report(member, initial["id"]).json()["id"]
    assert report(member, initial["id"]).status_code == 409
    admin = clients()
    make_admin(admin, postgres)
    entry = f"/api/admin/threats/{identifier}"
    assert admin.get("/api/admin/threats?status=pending").json()["total"] == 1
    assert admin.get(entry).json()["evidence"]["id"] == initial["id"]
    assert member.patch(entry, json={"status": "confirmed"}).status_code == 403
    assert admin.patch(entry, json={"status": "rejected", "comment": "Review needed"}).status_code == 200
    assert member.get("/api/me/achievements").json()["level"]["xp"] == 0
    assert admin.patch(entry, json={"status": "confirmed"}).status_code == 200
    assert admin.get("/api/admin/threats?status=pending").json()["total"] == 0
    assert clients().get("/api/threats").json()["total"] == 0
    assert admin.patch(entry, json={"status": "confirmed", "published": True}).status_code == 200
    assert admin.patch(entry, json={"status": "confirmed", "published": True}).status_code == 200
    public = clients().get("/api/threats?q=example").json()["items"]
    assert len(public) == 1 and public[0]["url"] == "hxxp://example[.]com/…"
    assert "reported_by" not in public[0]
    assert len(admin.get(entry).json()["history"]) == 4
    achievements = member.get("/api/me/achievements").json()
    assert achievements["level"]["xp"] == 100 and achievements["level"]["number"] == 2
    assert sum(bool(item["unlocked_at"]) for item in achievements["items"]) == 2
    assert len(member.get("/api/me/rewards").json()["items"]) == 1
    assert scan(member).json()["risk_score"] == 95
    assert member.get(f"/api/checks/{initial['id']}").json()["risk_score"] == initial["risk_score"]
    events = admin.get("/api/admin/audit").json()["items"]
    event = next(event for event in events if event["action"] == "threat_confirmed")
    assert (event["target_type"], event["target_id"]) == ("threat", identifier)


def test_concurrent_confirmation_is_atomic(clients, postgres):
    member = clients()
    register(member)
    identifier = report(member, scan(member).json()["id"]).json()["id"]
    actor_id = make_admin(clients(), postgres)
    barrier = Barrier(2)

    def approve(comment):
        with postgres() as db:
            barrier.wait(timeout=5)
            return moderate(db, identifier, actor_id, "confirmed", comment, True).status

    with ThreadPoolExecutor(2) as pool:
        assert list(pool.map(approve, ["first reviewer", "second reviewer"])) == ["confirmed", "confirmed"]
    with postgres() as db:
        assert db.scalar(select(func.count()).select_from(ThreatReward)) == 1
        assert db.scalar(select(func.count()).select_from(UserAchievement)) == 2
    assert member.get("/api/me/achievements").json()["level"]["xp"] == 100


def test_invalid_form_inputs_are_rejected_without_writes(clients, postgres):
    member, admin = clients(), clients()
    for payload in [
        {"username": "x", "email": "wrong", "password": PASSWORD},
        {"username": "member", "email": "member@example.com", "password": " " * 12},
        {"username": "member", "email": "member@example.com", "password": PASSWORD, "role": "admin"},
    ]:
        response = member.post("/api/auth/register", json=payload)
        assert response.status_code == 422
        assert PASSWORD not in response.text

    make_admin(admin, postgres)
    register(member)
    check_id = scan(member).json()["id"]
    for path, body in [
        ("/api/auth/login", {"email": "bad", "password": ""}),
        ("/api/checks", {"url": "   "}),
        ("/api/checks", {"url": "example.com", "mode": "other"}),
        ("/api/reports", {"check_id": check_id, "type": "fraud", "description": " " * 10}),
        ("/api/reports", {"check_id": "wrong", "type": "fraud", "description": "valid explanation"}),
    ]:
        assert member.post(path, json=body).status_code == 422
    for payload in [{}, {"username": "a b"}, {"new_password": PASSWORD}]:
        assert member.patch("/api/auth/profile", json=payload).status_code == 422
    for description in [" " * 10, "sample\x00text", "a" * 1001]:
        assert (
            admin.post(
                "/api/admin/threats",
                json={"url": "example.com", "type": "fraud", "description": description},
            ).status_code
            == 422
        )
    for endpoint in [
        "/api/me/history?start=2026-03-02&end=2026-03-01",
        "/api/me/history?risk=other",
        "/api/me/reports?limit=0",
        "/api/threats?page=0",
        "/api/threats?q=%00",
        "/api/threats?sort=other",
    ]:
        assert member.get(endpoint).status_code == 422
    for endpoint in [
        "/api/admin/threats/0",
        "/api/admin/users?q=%00",
        "/api/admin/audit?limit=101",
        "/api/admin/threats?status=other",
    ]:
        assert admin.get(endpoint).status_code == 422
    for payload in [{"status": "confirmed", "published": "yes"}, {"status": "pending", "published": True}]:
        assert admin.patch("/api/admin/threats/1", json=payload).status_code == 422
    assert admin.patch("/api/admin/users/1", json={"role": "user", "active": "no"}).status_code == 422
    assert member.get("/api/me/history").json()["total"] == 1
    assert member.get("/api/me/reports").json()["total"] == 0
    assert admin.get("/api/admin/threats").json()["total"] == 0


def test_conflicting_profile_change_is_atomic(clients):
    member, other = clients(), clients()
    register(member)
    register(other, "another")
    response = member.patch(
        "/api/auth/profile",
        json={
            "username": "another",
            "current_password": PASSWORD,
            "new_password": "different-fixture-password",
        },
    )
    assert response.status_code == 409
    assert member.get("/api/auth/session").json()["user"]["username"] == "member"
    assert (
        clients()
        .post("/api/auth/login", json={"email": "member@example.com", "password": PASSWORD})
        .status_code
        == 200
    )


def test_published_domain_lookup_and_withdrawal(clients, postgres):
    admin = clients()
    make_admin(admin, postgres)
    target = admin.post(
        "/api/admin/threats",
        json={
            "url": "https://sample.example/private?x=sample",
            "description": "Test description",
            "type": "other",
        },
    ).json()["id"]
    endpoint = f"/api/admin/threats/{target}"
    public = clients()
    assert public.get("/api/threats").json()["total"] == 0
    admin.patch(endpoint, json={"status": "confirmed", "published": True}).raise_for_status()
    shown = public.get("/api/threats?limit=3").json()["items"][0]["url"]
    assert public.get("/api/threats", params={"q": shown}).json()["total"] == 1
    admin.patch(endpoint, json={"status": "rejected"}).raise_for_status()
    assert public.get("/api/threats?limit=3").json()["total"] == 0
    decision = admin.patch(endpoint, json={"status": "confirmed", "published": True}).json()
    admin.patch(
        endpoint, json={"status": "confirmed", "published": True, "comment": "Reviewed again"}
    ).raise_for_status()
    assert public.get("/api/threats").json()["items"][0]["confirmed_at"] == decision["created_at"]
    assert admin.get(endpoint).json()["confirmed_at"] == decision["created_at"]


def test_private_routes_enforce_roles(clients):
    guest, member = clients(), clients()
    register(member)
    check_id = scan(member).json()["id"]
    for path in ["overview", "history", "reports", "achievements", "rewards"]:
        assert guest.get(f"/api/me/{path}").status_code == 401
    assert guest.patch("/api/auth/profile", json={"username": "visitor"}).status_code == 401
    for client, expected in [(guest, 401), (member, 403)]:
        for path in ["stats", "threats", "threats/1", "users", "audit", f"checks/{check_id}"]:
            assert client.get(f"/api/admin/{path}").status_code == expected
        assert (
            client.patch("/api/admin/users/1", json={"role": "admin", "active": True}).status_code
            == expected
        )
        assert (
            client.post(
                "/api/admin/threats",
                json={"url": "example.com", "type": "fraud", "description": "test report"},
            ).status_code
            == expected
        )
        assert client.patch("/api/admin/threats/1", json={"status": "confirmed"}).status_code == expected
    assert guest.post(f"/api/checks/{check_id}/repeat", json={}).status_code == 404


def test_stream_and_feed_import(clients, postgres, monkeypatch):
    from datetime import UTC, datetime, timedelta

    import httpx

    from guardlink.models import FeedSource
    from guardlink.services import feeds

    member, admin = clients(), clients()
    make_admin(admin, postgres)
    register(member)
    target = "https://login.example/verify"
    existing = scan(member, target).json()
    identifier = report(member, existing["id"]).json()["id"]

    calls = []

    def fixture_download(url, *, stop=None):
        calls.append(url)
        if url == feeds.FEEDS[0].urls[0]:
            raise httpx.ConnectError("source unavailable")
        return {target}

    monkeypatch.setattr(feeds, "download", fixture_download)
    for feed in feeds.FEEDS:
        feeds.refresh(feed)
        feeds.refresh(feed)
    assert calls == [*feeds.FEEDS[0].urls, feeds.FEEDS[1].urls[0]]
    with postgres.begin() as db:
        for feed in feeds.FEEDS:
            source = db.get(FeedSource, feed.code)
            source.updated_at -= timedelta(days=2)
            source.attempted_at = source.updated_at

    response = member.post("/api/checks", json={"url": target}, headers={"Accept": "application/x-ndjson"})
    assert response.status_code == 201
    events = [json.loads(line) for line in response.iter_lines()]
    assert {event["step"] for event in events[:-1]} == {"database", "heuristics"}
    result = events[-1]["result"]
    assert result["risk_score"] == 95
    assert {row["code"] for row in result["sources"]} == {"openphish", "phishing_database"}
    assert all(row["status"] == "match" and row["updated_at"] for row in result["sources"])

    def offline(_url, *, stop=None):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(feeds, "download", offline)
    with postgres.begin() as db:
        for feed in feeds.FEEDS:
            db.get(FeedSource, feed.code).attempted_at = datetime.now(UTC) - timedelta(days=2)
    for feed in feeds.FEEDS:
        feeds.refresh(feed)

    assert report(member, result["id"]).status_code == 409
    assert admin.patch(f"/api/admin/threats/{identifier}", json={"status": "confirmed"}).status_code == 200
    assert member.get("/api/me/rewards").json()["items"] == []
    overview = member.get("/api/me/overview").json()
    assert overview["confirmed"] == 1 and overview["level"]["xp"] == 0
    overlap = scan(member, target).json()
    assert overlap["local_status"] == "confirmed" and overlap["risk_score"] == 95
    assert sum(item["contribution"] for item in overlap["reasons"]) == 95
    assert all(row["status"] == "match" and row["cached"] for row in overlap["sources"])
    assert [row["updated_at"] for row in overlap["sources"]] == [
        row["updated_at"] for row in result["sources"]
    ]
    archived = member.get(f"/api/checks/{existing['id']}").json()
    assert all(row["status"] == "no_feed" for row in archived["sources"])
    assert admin.get("/api/threats").json()["items"] == []


def test_active_feed_replaces_only_its_membership_and_keeps_old_reports(clients, postgres):
    from guardlink.services import feeds

    client = clients()
    register(client)
    removed = "https://example.org/removed"
    kept = "https://example.org/retained"
    new = "https://example.org/new"
    with postgres.begin() as db:
        feeds.import_urls(db, feeds.ACTIVE_FEED, {removed, kept})
        feeds.import_urls(db, "openphish", {kept})
    before = scan(client, removed).json()
    assert before["risk_score"] == 95

    with postgres.begin() as db:
        assert feeds.import_urls(db, feeds.ACTIVE_FEED, {kept, new}) == 1
        assert feeds.import_urls(db, feeds.ACTIVE_FEED, {kept, new}) == 0
    after = scan(client, removed).json()
    assert after["risk_score"] == 0
    assert [source["status"] for source in after["sources"]] == ["no_match", "no_match"]
    assert client.get(f"/api/checks/{before['id']}").json()["sources"] == before["sources"]
    assert scan(client, kept).json()["risk_score"] == 95
    assert report(client, after["id"]).status_code == 201


def test_suspicious_active_feed_is_kept_and_retried(postgres, monkeypatch):
    from datetime import UTC, datetime, timedelta

    from guardlink.models import FeedSource, FeedUrl
    from guardlink.services import feeds

    feed = next(feed for feed in feeds.FEEDS if feed.code == feeds.ACTIVE_FEED)
    snapshot = {f"https://example.org/{number}" for number in range(100)}
    with postgres.begin() as db:
        feeds.import_urls(db, feed.code, snapshot)
        db.get(FeedSource, feed.code).updated_at = datetime.now(UTC) - timedelta(days=2)
    calls = []

    def incomplete(url, *, stop=None):
        calls.append(url)
        return {"https://example.org/0"}

    monkeypatch.setattr(feeds, "download", incomplete)
    feeds.refresh(feed)
    feeds.refresh(feed)
    assert calls == list(feed.urls)
    with postgres.begin() as db:
        source = db.get(FeedSource, feed.code)
        assert source.updated_at < source.attempted_at
        assert db.scalar(select(func.count()).select_from(FeedUrl)) == 100
        source.attempted_at -= timedelta(minutes=16)

    monkeypatch.setattr(feeds, "download", lambda url, *, stop=None: snapshot)
    feeds.refresh(feed)
    with postgres() as db:
        source = db.get(FeedSource, feed.code)
        assert source.updated_at > source.attempted_at


def test_stopped_feed_refresh_can_retry_immediately(postgres, monkeypatch):
    from guardlink.models import FeedSource
    from guardlink.services import feeds

    feed = feeds.FEEDS[0]
    stop = Event()
    calls = []

    def interrupted_download(url, *, stop=None):
        calls.append(url)
        stop.set()
        return {"https://example.com/"}

    monkeypatch.setattr(feeds, "download", interrupted_download)
    feeds.refresh(feed, stop)
    assert calls == [feed.urls[0]]
    with postgres() as db:
        source = db.get(FeedSource, feed.code)
        assert source.attempted_at is None and source.updated_at is None

    monkeypatch.setattr(feeds, "download", lambda url, *, stop=None: {"https://example.com/"})
    feeds.refresh(feed)
    with postgres() as db:
        assert db.get(FeedSource, feed.code).updated_at is not None
