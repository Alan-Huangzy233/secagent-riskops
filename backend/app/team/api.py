"""Opt-in ASGI factory for offline collaboration. No legacy, worker or ingestion routes."""

from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers

from ..investigation import api as investigation, search
from ..investigation.access import Rejected
from ..live_api import RequestBoundaryMiddleware
from . import audit, evidence, generation_view, migration, plans
from .base import Principal, metadata, require, transaction, update_meta
from .identity import COOKIE, LIFETIME
from .service import Team, POST, GET

STORAGE = (
    sqlite3.Error,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    OverflowError,
    AttributeError,
    RecursionError,
    search.Limited,
)


def error(code, status):
    return JSONResponse({"code": code}, status_code=status)


def _guard(scope, origin):
    headers = Headers(scope=scope)
    for name in (
        "host",
        "content-type",
        "content-length",
        "cookie",
        "origin",
        "x-riskops-csrf",
        "sec-fetch-site",
    ):
        require(len(headers.getlist(name)) <= 1, "bad_request", 400)
    require(
        scope["scheme"] == "https"
        and headers.get("host") == origin[8:]
        and not scope.get("query_string")
        and "authorization" not in headers
        and headers.get("origin", origin) == origin
        and headers.get("sec-fetch-site", "none") in ("same-origin", "none")
    )
    if scope["method"] == "POST":
        require(headers.get("origin") == origin, "origin", 403)
        require(
            headers.get("content-type", "").split(";")[0].strip().lower()
            == "application/json",
            "json_required",
            415,
        )
    require(
        sum(
            part.strip().partition("=")[0] == COOKIE
            for part in headers.get("cookie", "").split(";")
        )
        <= 1,
        "ambiguous_cookie",
        400,
    )


class Boundary:
    def __init__(self, app, origin):
        self.app, self.origin = app, origin

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        try:
            _guard(scope, self.origin)
        except Rejected as exc:
            return await error(exc.code, exc.status)(scope, receive, send)
        await self.app(scope, receive, send)


def parse(raw, model):
    try:
        if len(raw) > 16384:
            raise ValueError
        doc = json.loads(raw.decode(), object_pairs_hook=investigation._object)
        value = model.model_validate(doc)
        # Reject unpaired surrogates before users or evidence reach a DB.
        json.dumps(doc, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return value
    except (ValueError, TypeError, RecursionError):
        raise Rejected("invalid_request", 422) from None


def create_team_app(
    site,
    *,
    enabled=False,
    http_timeline=False,
    shifts=False,
    blind_review=False,
    guided_review=False,
    briefs=False,
    review_planning=False,
):
    """Call only on an explicitly prepared private copy with a separate HTTPS origin."""
    if enabled is not True:
        raise ValueError("collaboration_disabled")
    with transaction(site, write=True, activate=True) as db:
        meta = metadata(db, site)
        require(bool(meta.get("shifts")) == (shifts is True), "unavailable", 503)
        if blind_review is True:
            require(meta.get("blind"), "unavailable", 503)
        if guided_review is True or briefs is True or review_planning is True:
            require(shifts is True, "unavailable", 503)
        if shifts is True:
            generation_view.active(db, site, full=True)
        # Expensive full digests and chain verification run on explicit inspect,
        # export or policy upgrade. Ordinary startup only checks signed anchors.
        migration._archives(site, meta)
        audit.head(db, site)
        imported = audit.entry(db, site, 1)
        require(
            imported["event_type"] == "snapshot.imported"
            and imported["payload"]["manifest"] == meta["id"],
            "unavailable",
            503,
        )
        config = migration.configuration(site.directory, meta["sources"])
        if meta["policy_version"] < site.policy_version:
            audit.export(db, site)
            # Invalidate outstanding decisions and fence off older app instances
            # in the same commit. A failed activation leaves the old revision intact.
            actor = Principal(
                "system", "runtime", site.policy_version, frozenset(), False, ""
            )
            audit.record(
                db,
                site,
                actor,
                "policy.changed",
                reason="policy_changed",
                before=meta["policy_version"],
                after=site.policy_version,
            )
            plans.invalidate_all(db, site, actor, reason="policy_changed")
            update_meta(db, site, {**meta, "policy_version": site.policy_version})
    service = Team(
        site,
        config,
        shifts_enabled=shifts is True,
        blind_enabled=blind_review is True,
        guided_enabled=guided_review is True,
        briefs_enabled=briefs is True,
        planning_enabled=review_planning is True,
    )
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(Boundary, origin=site.origin)
    app.add_middleware(RequestBoundaryMiddleware)
    state = app.state
    state.team = service
    state.config = config
    state.store = evidence.Snapshot(config)
    state.ai = None
    state.network_store = (
        SimpleNamespace(path=config.network_ingest.database_path)
        if config.network_ingest
        else None
    )
    state.http_store = (
        SimpleNamespace(path=config.http_ingest.database_path)
        if config.http_ingest
        else None
    )

    @app.exception_handler(Rejected)
    async def rejected(request, exc):
        return error(exc.code, exc.status)

    def authenticate(request, write):
        actor = service.auth.lookup(
            request.cookies.get(COOKIE),
            csrf=request.headers.get("X-RiskOps-CSRF", "") if write else None,
        )
        request.state.actor = actor
        return actor

    def operator(request: Request):
        try:
            authenticate(request, False).need("read")
        except STORAGE:
            raise Rejected("unavailable", 503) from None

    def operator_write(request: Request):
        try:
            authenticate(request, True).need("read")
        except STORAGE:
            raise Rejected("unavailable", 503) from None

    investigation.register(
        app, operator, operator_write, service=service, http_enabled=http_timeline
    )

    @app.get("/")
    def index():
        from .workspace import HTML, CSP

        return HTMLResponse(HTML, headers={"Content-Security-Policy": CSP})

    def workspace_page(html, csp):
        return HTMLResponse(
            html,
            headers={
                "Content-Security-Policy": csp,
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
            },
        )

    if service.briefs_enabled:

        @app.get("/brief")
        def shift_brief():
            from .brief_workspace import HTML, CSP

            return workspace_page(HTML, CSP)

    if service.blind_enabled:

        @app.get("/blind")
        def blind_desk():
            from .blind_workspace import HTML, CSP

            return workspace_page(HTML, CSP)

    if service.shifts_enabled:

        @app.get("/shifts")
        def shift_desk():
            from .shift_workspace import HTML, CSP

            return workspace_page(HTML, CSP)

    @app.get("/api/team/{resource:path}")
    def get(request: Request, resource: str):
        try:
            require(resource in GET, "not_found", 404)
            actor = authenticate(request, False)
            return JSONResponse(service.get(actor, resource))
        except STORAGE:
            return error("unavailable", 503)

    def handle(request, resource, raw):
        actor = None
        try:
            require(resource in POST, "not_found", 404)
            if resource.startswith("brief/"):
                require(service.briefs_enabled, "not_found", 404)
            if resource.startswith("blind/"):
                require(service.blind_enabled, "not_found", 404)
            if resource.startswith("shifts/"):
                require(service.shifts_enabled, "not_found", 404)
            if resource == "shifts/groups":
                require(service.guided_enabled, "not_found", 404)
            if resource == "shifts/plan":
                require(service.planning_enabled, "not_found", 404)
            if resource == "http/export":
                require(state.soc_http, "not_found", 404)
            if resource == "login":
                require(request.headers.get("X-RiskOps-CSRF") == "login", "csrf", 403)
                command = parse(raw, POST[resource][0])
                cookie, csrf = service.auth.login(command, request.cookies.get(COOKIE))
                response = JSONResponse({"csrf": csrf})
                response.set_cookie(
                    COOKIE,
                    cookie,
                    max_age=LIFETIME,
                    secure=True,
                    httponly=True,
                    samesite="strict",
                    path="/",
                )
                return response
            actor = authenticate(request, True)
            command = parse(raw, POST[resource][0])
            result = service.post(state, actor, resource, command)
            response = JSONResponse(result)
            if resource in ("passphrase", "logout"):
                response.delete_cookie(
                    COOKIE, path="/", secure=True, httponly=True, samesite="strict"
                )
            return response
        except Rejected as exc:
            if actor and exc.status in (403, 409):
                with transaction(site, write=True) as db:
                    audit.record(
                        db,
                        site,
                        actor,
                        "request.denied",
                        operation=resource.replace("/", "."),
                        reason=exc.code,
                    )
            return error(exc.code, exc.status)

    @app.post("/api/team/{resource:path}")
    async def post(request: Request, resource: str):
        try:
            return await run_in_threadpool(
                handle, request, resource, await request.body()
            )
        except STORAGE:
            return error("unavailable", 503)

    return app
