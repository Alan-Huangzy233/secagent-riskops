"""Real joint store revisions in a copied multi-source enrollment."""

import secrets
from types import SimpleNamespace

from app.team.api import create_team_app
from app.team.base import Site
from app.team.identity import Member
from app.team.migration import migrate, keys
from app.telemetry.config import SourceConfig
from scripts.team_fixture import ORIGIN
from team_support import detail, session
from test_joint_api import (
    PASSWORD,
    password_hash as password_hash,
    setup as setup,
    sources as sources,
    store_digest,
)


def test_separate_joint_copies_and_both_channel_scopes(setup, tmp_path):
    config, derived, (net, ssh, _, _, _), case_id = setup
    before = store_digest(derived.path)
    config = config.model_copy(
        update={
            "sources": config.sources
            + (
                SourceConfig(
                    id="auth-b",
                    hostname="second.example.invalid",
                    token_sha256=secrets.token_hex(32),
                ),
            )
        }
    )
    all_sources = keys(config)
    ssh_only = frozenset(k for k in all_sources if k.startswith("ssh/"))
    net_only = all_sources - ssh_only
    members = [
        Member(name, role, scopes, secrets.token_urlsafe(24))
        for name, role, scopes in (
            ("manager", "admin", all_sources),
            ("allstaff", "viewer", all_sources),
            ("authstaff", "viewer", ssh_only),
            ("netstaff", "viewer", net_only),
        )
    ]
    site = Site(tmp_path / "joint-team", ORIGIN, secrets.token_bytes(32))
    migrate(site, config, operator="operator", passphrase=PASSWORD, members=members)
    app = create_team_app(site, enabled=True)
    assert app.state.network_store.path != net.path
    t = SimpleNamespace(app=app, site=site, people={m.name: m for m in members})
    iid = ssh.list_incidents()[0]["incident_id"]
    partial = detail(session(t, "authstaff"), iid)
    assert case_id not in str(partial) and not partial["joint"]["items"]
    detail(session(t, "netstaff"), iid, status=404)
    facts = detail(session(t, "allstaff"), iid)
    (joint,) = facts["joint"]["items"]
    assert joint["case_id"] == case_id and joint["revision"] == 1
    assert len(joint["network"]) == 10 and joint["network"][0]["received_us"]
    assert store_digest(derived.path) == before
