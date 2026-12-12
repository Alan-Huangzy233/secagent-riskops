"""In-process HTTPS clients with separate cookie jars. Only fresh random synthetic secrets."""

import secrets
from fastapi.testclient import TestClient
import pytest

from app.team.api import create_team_app
from scripts.team_fixture import fixture

ROOT = "/api/team/"


@pytest.fixture
def team(tmp_path):
    t = fixture(tmp_path)
    t.install()
    t.app = create_team_app(t.site, enabled=True)
    return t


def session(team, name, *, app=None):
    client = TestClient(app or team.app, base_url=team.site.origin)
    client.headers.update(
        {
            "Origin": team.site.origin,
            "X-RiskOps-CSRF": "login",
            "Sec-Fetch-Site": "same-origin",
        }
    )
    client.passphrase = team.people[name].passphrase
    result = client.post(
        ROOT + "login", json={"name": name, "passphrase": client.passphrase}
    )
    assert result.status_code == 200, result.text
    client.headers["X-RiskOps-CSRF"] = result.json()["csrf"]
    return client


def send(client, path, params=None, *, status=200, confirm=False):
    values = dict(params or {})
    if confirm:
        values["passphrase"] = client.passphrase
    response = client.post(path if path.startswith("/") else ROOT + path, json=values)
    assert response.status_code == status, (
        path,
        response.status_code,
        response.text[:150],
    )
    return response.json()


def detail(client, iid, **kwargs):
    return send(client, "/api/soc/case", {"incident_id": iid}, **kwargs)


def review(
    client,
    iid,
    state="acknowledged",
    note="synthetic-private-review",
    *,
    version=None,
    status=200,
):
    if version is None:
        version = detail(client, iid)["case"]["version"]
    return send(
        client,
        "/api/soc/review",
        dict(incident_id=iid, state=state, note=note, version=version),
        confirm=True,
        status=status,
    )


def proposal(client, iid, *, label="watch", version=None, replaces=None, ttl=300):
    params = dict(
        incident_id=iid,
        version=version or detail(client, iid)["case"]["version"],
        label=label,
        ttl=ttl,
        reason="follow_up",
        replaces=replaces,
    )
    data = send(client, "plans/preview", params)
    return {
        **params,
        "idem": secrets.token_hex(16),
        "ticket": data["ticket"],
        "issued": data["issued"],
    }


def request(client, iid, **kwargs):
    return send(client, "plans/submit", proposal(client, iid, **kwargs), confirm=True)


def decision(plan, action):
    reason = {
        "approve": "checked",
        "reject": "insufficient",
        "revoke": "withdrawn",
        "simulate": "manual_test",
    }[action]
    return dict(
        id=plan["id"],
        version=plan["version"],
        plan_hash=plan["plan_hash"],
        idem=secrets.token_hex(16),
        reason=reason,
        action=action,
    )


def vote(client, plan, action="approve", *, status=200):
    return send(
        client, "plans/decide", decision(plan, action), confirm=True, status=status
    )


def read(client, plan, *, status=200):
    return send(client, "plans/read", dict(id=plan["id"]), status=status)


def account(manager, name, **updates):
    record = next(
        item for item in manager.get(ROOT + "accounts").json() if item["name"] == name
    )
    return send(manager, "accounts", {**record, **updates}, confirm=True)
