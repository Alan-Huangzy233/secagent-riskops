"""Server-side matrix, CSRF, fresh confirmation, expiration, isolation and revocation."""

from dataclasses import replace
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
import pytest

from app.team import identity
from app.team.api import create_team_app
from app.team.base import IntegrityError, Site, transaction
from app.team.identity import COOKIE, IDLE, LIFETIME
from team_support import ROOT, account, detail, review, send, session, team as team


def test_separate_opt_in_origin_and_route_set(team):
    with pytest.raises(ValueError, match="disabled"):
        create_team_app(team.site)
    with pytest.raises(ValueError):
        create_team_app(team.site, enabled=1)
    for origin in (
        "http://console.example.invalid",
        "https://console.example.invalid/",
        "https://user@console.example.invalid",
        "https://console.example.invalid?q",
    ):
        with pytest.raises(IntegrityError):
            Site(team.site.directory, origin, team.site.key)
    with pytest.raises(IntegrityError):
        replace(team.site, key=bytes(32))
    c = TestClient(team.app, base_url=team.site.origin)
    assert c.get("/api/soc").status_code == 401
    assert c.get("/investigate").status_code == 401
    for path in (
        "/docs",
        "/openapi.json",
        "/api/notifications",
        "/api/events",
        "/api/ai/status",
        "/api/control",
        "/api/sources",
        "/api/collect",
        "/api/audit",
    ):
        assert c.get(path).status_code == 404
    assert c.get(ROOT + "me", auth=("pilot", team.old.passphrase)).status_code == 403
    assert (
        c.get(ROOT + "me", headers={"Authorization": "Bearer collector"}).status_code
        == 403
    )
    assert (
        c.get(ROOT + "me", headers={"Host": "elsewhere.example.invalid"}).status_code
        == 403
    )
    assert c.get("http://console.example.invalid" + ROOT + "me").status_code == 403
    assert c.get(ROOT + "me?token=none").status_code == 403
    assert c.get(ROOT + "me", headers={"X-Forwarded-Proto": "https"}).status_code == 401
    assert c.get(ROOT + "accounts").status_code == 401
    assert c.post(ROOT + "login", json={}).status_code == 403


def test_cookie_attributes_and_csrf_no_validation_echo(team):
    c = TestClient(team.app, base_url=team.site.origin)
    supplied = dict(name="analyst", passphrase=team.people["analyst"].passphrase)
    c.headers["Origin"] = team.site.origin
    assert c.post(ROOT + "login", json=supplied).status_code == 403
    c.headers["X-RiskOps-CSRF"] = "login"
    assert c.post(ROOT + "login", data=supplied).status_code == 415
    for hdr in (
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "https://elsewhere.example.invalid"},
    ):
        assert c.post(ROOT + "login", json=supplied, headers=hdr).status_code == 403
    marker = secrets.token_urlsafe(24)
    encoded = json.dumps(dict(name="analyst", passphrase=marker))
    for raw in (
        '{"name":"unused",' + encoded[1:],
        json.dumps({"passphrase": marker, "unknown": marker}),
        "[]",
        '{"name":"\\ud800"}',
        "not-json",
    ):
        response = c.post(
            ROOT + "login", content=raw, headers={"content-type": "application/json"}
        )
        assert response.status_code == 422 and marker not in response.text
    login = c.post(ROOT + "login", json=supplied)
    assert login.status_code == 200 and login.headers["cache-control"] == "no-store"
    cookie = login.headers["set-cookie"]
    assert (
        cookie.startswith(COOKIE + "=")
        and "Domain" not in cookie
        and "HttpOnly" in cookie
    )
    assert "Secure" in cookie and "SameSite=strict" in cookie and "Path=/" in cookie
    assert "DENY" in login.headers["x-frame-options"]
    token = c.cookies.get(COOKIE)
    csrf = login.json()["csrf"]
    for path in (ROOT + "logout", "/api/soc/case", ROOT + "plans/list"):
        assert c.post(path, json={}).status_code == 403
        assert (
            c.post(
                path,
                json={},
                headers={
                    "X-RiskOps-CSRF": csrf,
                    "Origin": "https://another.example.invalid",
                },
            ).status_code
            == 403
        )
        assert (
            c.post(
                path,
                json={},
                headers={"X-RiskOps-CSRF": csrf, "Sec-Fetch-Site": "same-site"},
            ).status_code
            == 403
        )
    assert (
        c.get(
            ROOT + "me", headers={"Cookie": f"{COOKIE}={token}; {COOKIE}={token}"}
        ).status_code
        == 400
    )
    assert (
        c.get(
            ROOT + "me", headers=[("Cookie", "a=b"), ("Cookie", f"{COOKIE}={token}")]
        ).status_code
        == 400
    )
    assert c.get(ROOT + "me").json()["csrf"] == csrf
    assert c.post(ROOT + "login", json=supplied).status_code == 200
    assert c.cookies.get(COOKIE) != token
    assert (
        c.get(ROOT + "me", headers={"Cookie": f"{COOKIE}={token}"}).status_code == 401
    )
    for value in (
        token,
        csrf,
        supplied["passphrase"],
        team.site.key.hex(),
        team.old.passphrase,
    ):
        assert value.encode() not in Path(team.site.path).read_bytes()


def test_legacy_generic_failures_rate_limits_and_unicode(team):
    c = TestClient(
        team.app,
        base_url=team.site.origin,
        headers={"Origin": team.site.origin, "X-RiskOps-CSRF": "login"},
    )
    before = []
    for name in ("collector", "pilot", "absent", "analyst"):
        before.append(
            send(
                c,
                "login",
                {"name": name, "passphrase": team.old.passphrase},
                status=401,
            )
        )
    assert all(r == {"code": "credentials"} for r in before)
    for _ in range(identity.LIMIT - 1):
        send(
            c,
            "login",
            {"name": "analyst", "passphrase": team.old.passphrase},
            status=401,
        )
    send(
        c,
        "login",
        {"name": "analyst", "passphrase": team.people["analyst"].passphrase},
        status=429,
    )
    # Re-read the throttle on a new app instance without resetting it.
    denied = TestClient(
        create_team_app(team.site, enabled=True),
        base_url=team.site.origin,
        headers=c.headers,
    )
    response = denied.post(
        ROOT + "login", json={"name": "analyst", "passphrase": team.old.passphrase}
    )
    assert response.status_code == 429
    team.tick.value += 60
    analyst = session(team, "analyst")
    assert analyst.get(ROOT + "me").status_code == 200
    with transaction(team.site) as db:
        body = db.execute(
            "SELECT body FROM team_people WHERE name='analyst'"
        ).fetchone()[0]
        assert (
            json.loads(body)["verifier"].startswith("$argon2id$")
            and analyst.passphrase not in body
        )
    other = session(team, "analyst")
    for bad in ("short", "A" * 28, analyst.passphrase):
        send(analyst, "passphrase", {"new_passphrase": bad}, confirm=True, status=422)
    fresh = secrets.token_urlsafe(24) + "é新"
    send(analyst, "passphrase", {"new_passphrase": fresh}, confirm=True)
    assert (
        analyst.get(ROOT + "me").status_code
        == other.get(ROOT + "me").status_code
        == 401
    )
    send(
        c,
        "login",
        {"name": "analyst", "passphrase": team.people["analyst"].passphrase},
        status=401,
    )
    assert (
        c.post(
            ROOT + "login",
            json={"name": "analyst", "passphrase": fresh.replace("é", "e\u0301")},
        ).status_code
        == 200
    )


def test_idle_absolute_logout_and_restart(team):
    a = session(team, "analyst")
    b = session(team, "checker")
    start = team.tick.value
    team.tick.value += IDLE - 1
    assert a.get(ROOT + "me").status_code == 200
    team.tick.value += 1
    assert b.get(ROOT + "me").status_code == 401
    assert a.get(ROOT + "me").status_code == 200
    restarted = TestClient(
        create_team_app(team.site, enabled=True), base_url=team.site.origin
    )
    restarted.cookies.update(a.cookies)
    assert restarted.get(ROOT + "me").json()["name"] == "analyst"
    while team.tick.value < start + LIFETIME - 1:
        team.tick.value = min(team.tick.value + IDLE - 1, start + LIFETIME - 1)
        assert a.get(ROOT + "me").status_code == 200
    team.tick.value += 1
    assert a.get("/api/soc").status_code == 401
    assert restarted.get(ROOT + "me").status_code == 401
    b = session(team, "checker")
    saved = b.cookies.get(COOKIE)
    assert send(b, "logout")["changed"]
    assert (
        b.get(ROOT + "me", headers={"Cookie": f"{COOKIE}={saved}"}).status_code == 401
    )
    c = session(team, "analyst")
    team.tick.value -= 2
    assert c.get(ROOT + "me").status_code == 401


def test_session_isolation_revocation_and_fresh_confirmation(team):
    a = session(team, "analyst")
    b = session(team, "analyst")
    foreign = session(team, "checker")
    me = a.get(ROOT + "me").json()
    assert (
        len(me["sessions"]) == 2
        and len(foreign.get(ROOT + "me").json()["sessions"]) == 1
    )
    sid = next(i["sid"] for i in me["sessions"] if not i["current"])
    assert foreign.headers["X-RiskOps-CSRF"] != me["csrf"]
    assert (
        b.post(
            ROOT + "logout", json={}, headers={"X-RiskOps-CSRF": me["csrf"]}
        ).status_code
        == 403
    )
    send(foreign, "sessions/revoke", {"sid": sid}, confirm=True, status=404)
    send(
        a, "sessions/revoke", {"sid": sid, "passphrase": foreign.passphrase}, status=401
    )
    assert b.get(ROOT + "me").status_code == 200
    assert send(a, "sessions/revoke", {"sid": sid}, confirm=True)["changed"]
    assert (
        b.get(ROOT + "me").status_code == 401 and b.get("/api/soc").status_code == 401
    )
    send(b, "plans/list", status=401)
    assert len(a.get(ROOT + "me").json()["sessions"]) == 1


def test_account_change_refresh_disables_and_prevents_privilege_race(team, monkeypatch):
    manager = session(team, "manager")
    analyst = session(team, "analyst")
    second = session(team, "analyst")
    stale = detail(analyst, team.east)["case"]["version"]
    started, release = threading.Event(), threading.Event()
    original = identity.verify

    def delay(encoded, supplied):
        valid = original(encoded, supplied)
        if supplied == analyst.passphrase:
            started.set()
            assert release.wait(8)
        return valid

    monkeypatch.setattr(identity, "verify", delay)
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(review, analyst, team.east, version=stale, status=401)
        try:
            assert started.wait(8)
            edited = account(manager, "analyst", role="viewer")
        finally:
            release.set()
        assert task.result(timeout=10)["code"] == "login"
    assert edited["epoch"] == 2
    assert second.get(ROOT + "me").status_code == 401
    c = session(team, "analyst")
    assert detail(c, team.east)["case"]["triage"] == "pending"
    review(c, team.east, status=403)
    account(manager, "analyst", enabled=False)
    assert c.get("/api/soc").status_code == 401
    c.headers["X-RiskOps-CSRF"] = "login"
    send(c, "login", {"name": "analyst"}, confirm=True, status=401)
    account(manager, "analyst", enabled=True, sources=["ssh/west"])
    c = session(team, "analyst")
    detail(c, team.east, status=404)
    assert detail(c, team.west)["case"]["triage"] == "acknowledged"


def test_settings_and_budget_are_full_admin_only_and_never_enable_payments(team):
    c = session(team, "manager")
    assert c.get("/api/soc").status_code == 403
    assert c.get(ROOT + "budget").json()["accounting"]["reserved_micro"] == 20
    initial = c.get(ROOT + "settings").json()
    assert initial["paid"] is False and initial["automatic"] is False
    assert c.post(ROOT + "budget", json={}).status_code == 404
    send(
        c,
        "settings",
        {"history": False, "version": 1, "paid": True},
        confirm=True,
        status=422,
    )
    send(c, "settings", {"history": False, "version": 1}, status=422)
    send(
        c,
        "settings",
        {"history": False, "version": 1, "passphrase": team.old.passphrase},
        status=401,
    )
    settings = send(c, "settings", {"history": False, "version": 1}, confirm=True)
    assert settings == {**initial, "history": False, "version": 2}
    send(c, "settings", {"history": True, "version": 1}, confirm=True, status=409)
    observer = session(team, "observer")
    assert detail(observer, team.east)["ai"]["jobs"] == []
    assert observer.get("/api/soc").json()["recent"] == []
    for action in ("budget", "accounts", "settings", "audit/anchor"):
        assert observer.get(ROOT + action).status_code == 403
    record = next(i for i in c.get(ROOT + "accounts").json() if i["name"] == "manager")
    send(c, "accounts", {**record, "enabled": False}, confirm=True, status=403)
    send(
        c,
        "accounts",
        {**record, "name": "analyst", "sources": ["ssh/east"]},
        confirm=True,
        status=422,
    )
    send(
        c,
        "accounts",
        {**record, "name": "analyst", "role": "analyst", "sources": ["ssh/foreign"]},
        confirm=True,
        status=422,
    )
    with transaction(team.site) as db:
        assert tuple(
            db.execute("SELECT count(*),sum(reserved) FROM ai_calls").fetchone()
        ) == (2, 35)


def test_identity_and_session_corruption_fail_closed(team):
    c = session(team, "analyst")
    with transaction(team.site, write=True) as db:
        db.execute("UPDATE team_sessions SET body='{}'")
    for path in (ROOT + "me", "/api/soc"):
        assert c.get(path).status_code == 503
    with transaction(team.site, write=True) as db:
        db.execute("UPDATE team_people SET body='{}' WHERE name='checker'")
    c.headers["X-RiskOps-CSRF"] = "login"
    assert (
        c.post(
            ROOT + "login",
            json={"name": "checker", "passphrase": team.people["checker"].passphrase},
        ).status_code
        == 503
    )
    with sqlite3.connect(team.site.path) as db:
        db.execute("DROP TABLE team_sessions")
    assert c.get(ROOT + "me").status_code == 503
