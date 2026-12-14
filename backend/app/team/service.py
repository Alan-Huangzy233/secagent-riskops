"""Explicit resource matrix and adapters used by both the SOC and collaboration UI."""

from __future__ import annotations

from ..evaluation import blind
from ..investigation import cases, http_timeline, search
from ..investigation.access import Rejected
from . import audit, briefing, evidence, generation_view, migration, plans, shifts
from .base import metadata, require, transaction
from .identity import (
    Account,
    ChangePassword,
    Command,
    Confirm,
    Directory,
    Login,
    Revoke,
)

# (strict input, required operation, fresh passphrase). Read-only POST routes keep
# sensitive filters and object IDs out of URLs and server access logs.
POST = {
    **shifts.POST,
    **briefing.POST,
    **blind.POST,
    "login": (Login, None, False),
    "logout": (Command, None, False),
    "sessions/revoke": (Revoke, None, True),
    "passphrase": (ChangePassword, None, True),
    "accounts": (Account, "accounts", True),
    "settings": (evidence.Setting, "settings", True),
    "cases/export": (evidence.ExportCase, "cases.export", True),
    "http/export": (http_timeline.Export, "cases.export", True),
    "plans/preview": (plans.Preview, "request", False),
    "plans/submit": (plans.Apply, "request", True),
    "plans/list": (plans.Page, "decisions", False),
    "plans/read": (plans.Select, "decisions", False),
    "plans/decide": (plans.Decide, "decisions", True),
    "audit/trace": (plans.Select, "audit", False),
    "audit/export": (Confirm, "audit.export", True),
}
GET = {
    "me": None,
    "accounts": "accounts",
    "settings": "settings",
    "budget": "budget",
    "audit/anchor": "audit.export",
}


class Team:
    review_schema = evidence.Review

    def __init__(
        self,
        site,
        config,
        *,
        shifts_enabled=False,
        blind_enabled=False,
        guided_enabled=False,
        briefs_enabled=False,
        planning_enabled=False,
    ):
        self.site = site
        self.shifts_enabled = shifts_enabled
        self.blind_enabled = blind_enabled
        self.guided_enabled = guided_enabled
        self.planning_enabled = planning_enabled is True and shifts_enabled is True
        self.briefs_enabled = briefs_enabled is True and shifts_enabled is True
        self.auth = Directory(site, migration.keys(config))

    def _bound(self, db, state, viewer):
        meta = metadata(db, self.site)
        require(bool(meta.get("shifts")) == self.shifts_enabled, "unavailable", 503)
        if self.shifts_enabled:
            return generation_view.pin(db, self.site, state, viewer)
        return state

    def session(self, request):
        with transaction(self.site) as db:
            p = self.auth.check(db, request.state.actor.session)
            migration._archives(self.site, metadata(db, self.site))
            return self.auth.viewer(p), self.auth.csrf(p.session)

    def _validate(self, db, viewer):
        current = self.auth.check(db, viewer.session)
        require(self.auth.viewer(current) == viewer, "login", 401)
        return current

    def recent(self, state, viewer):
        with transaction(self.site) as db:
            self._validate(db, viewer)
            return evidence.recent(
                db, self.site, self._bound(db, state, viewer), viewer
            )

    def search(self, state, viewer, command):
        return self._read(search.search, state, viewer, command)

    def timeline(self, state, viewer, command):
        return self._read(http_timeline.timeline, state, viewer, command)

    def observation(self, state, viewer, command):
        return self._read(http_timeline.observation, state, viewer, command)

    def _read(self, reader, state, viewer, command, *, history=False):
        with transaction(self.site) as db:
            self._validate(db, viewer)
            bound = self._bound(db, state, viewer)
        result = reader(bound, viewer, command)
        with transaction(self.site) as db:
            self._validate(db, viewer)
            migration._archives(self.site, metadata(db, self.site))
            if self.shifts_enabled:
                generation_view.validate_read(db, self.site, bound)
            if history:
                current = self._bound(db, state, viewer)
                evidence.history(db, self.site, current, viewer, result)
        return result

    def detail(self, state, viewer, command):
        return self._read(cases.detail, state, viewer, command, history=True)

    def review(self, state, viewer, command):
        with transaction(self.site) as db:
            p = self._validate(db, viewer)
        return self.auth.sensitive(
            p,
            command,
            "review",
            lambda db, a, c: evidence.review(
                db,
                self.site,
                self._bound(db, state, self.auth.viewer(a)),
                a,
                self.auth.viewer(a),
                c,
            ),
        )

    def get(self, actor, resource):
        if resource == "me":
            data = self.auth.me(actor)
            if self.shifts_enabled and actor.can("read"):
                data["shifts"] = True
            if self.shifts_enabled or self.blind_enabled:
                current = next((s for s in data["sessions"] if s["current"]), None)
                now = self.site.now()
                require(current and current["expires"] > now, "login", 401)
                data["lease_seconds"] = current["expires"] - now
            if self.briefs_enabled and briefing.mode(actor):
                data["brief"] = dict(kind=briefing.mode(actor), now=self.site.now())
            if self.blind_enabled and actor.can("review"):
                with transaction(self.site) as db:
                    reviewer = self.auth.check(db, actor.session)
                    if blind.assigned(db, self.site, reviewer):
                        data["blind"] = True
            if self.guided_enabled and (actor.can("review") or actor.can("vote")):
                data["guided"] = True
            if self.planning_enabled and (actor.can("review") or actor.can("vote")):
                data["review_planning"] = True
            return data
        if resource == "accounts":
            return self.auth.accounts(actor)
        with transaction(self.site) as db:
            self.auth.check(db, actor.session).need(GET[resource])
            if resource == "settings":
                return evidence.visible_settings(db, self.site)
            if resource == "budget":
                return evidence.budget(db, self.site)
            if resource == "audit/anchor":
                return audit.anchor(db, self.site)
        raise Rejected()

    def post(self, state, actor, resource, command):
        _, permission, fresh = POST[resource]
        if resource == "logout":
            return self.auth.logout(actor)
        if permission:
            actor.need(permission)

        def run(db, a, c):
            site = self.site
            if resource == "settings":
                return evidence.configure(db, site, a, c)
            if resource == "audit/export":
                a.need("audit.export")
                audit.record(db, site, a, "audit.exported", reason="independent_check")
                return dict(events=audit.export(db, site))
            if resource in blind.POST:
                require(self.blind_enabled, "not_found", 404)
                return blind.handle(db, site, a, resource, c)
            if resource in briefing.POST:
                require(self.briefs_enabled, "not_found", 404)
                # The budget role has no case permission. Never grant it a viewer.
                if resource in {"brief/fee", "brief/fees"}:
                    return briefing.handle(db, site, None, a, None, resource, c)
                recipient = self.auth.viewer(a)
                return briefing.handle(
                    db,
                    site,
                    self._bound(db, state, recipient),
                    a,
                    recipient,
                    resource,
                    c,
                )
            viewer = self.auth.viewer(a)
            bound = self._bound(db, state, viewer)
            if resource in shifts.POST:
                require(self.shifts_enabled, "not_found", 404)
                if resource == "shifts/groups":
                    require(self.guided_enabled, "not_found", 404)
                if resource == "shifts/plan":
                    require(self.planning_enabled, "not_found", 404)
                return shifts.handle(
                    db, site, bound, a, viewer, resource, c, guided=self.guided_enabled
                )
            if resource == "cases/export":
                return evidence.export_case(db, site, bound, a, viewer, c)
            if resource == "http/export":
                migration._archives(site, metadata(db, site))
                return http_timeline.export_case(db, site, bound, a, viewer, c)
            if resource == "plans/preview":
                return plans.preview(db, site, bound, a, viewer, c)
            fn = {
                "plans/submit": plans.submit,
                "plans/list": plans.listing,
                "plans/read": plans.read,
                "plans/decide": plans.decide,
                "audit/trace": plans.trace,
            }.get(resource)
            if fn:
                return fn(db, site, bound, self.auth.enrolled, a, viewer, c)
            raise Rejected()

        if fresh:
            handler = {
                "sessions/revoke": self.auth.revoke,
                "passphrase": self.auth.change,
                "accounts": self.auth.change,
            }.get(resource, run)
            return self.auth.sensitive(actor, command, permission, handler)
        with transaction(
            self.site,
            write=resource not in {"plans/preview", "blind/list"}
            and resource not in shifts.POST
            and resource not in briefing.POST,
        ) as db:
            current = self.auth.check(db, actor.session)
            current.need(permission)
            return run(db, current, command)
