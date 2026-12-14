"""Local investigation endpoints. No model submission or response action."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from ..telemetry.http_incident_search import HttpIncidentSearchUnavailable
from ..telemetry.network_classify import PROTOCOL_FILTERS
from ..telemetry.store import SearchQueryUnavailable
from .access import Navigation, Rejected, Viewer, catalog
from . import cases, http_timeline, model, search


def _single(request):
    return Viewer(request.app.state.config.operator_username, "pilot", None, True, True)


class Pilot:
    def session(self, request):
        return _single(request), request.app.state.control.csrf_token

    def recent(self, state, viewer):
        return cases.recent(state, viewer)

    search = staticmethod(search.search)
    detail = staticmethod(cases.detail)
    review = staticmethod(cases.review)
    timeline = staticmethod(http_timeline.timeline)
    observation = staticmethod(http_timeline.observation)


def _safe(fn, *args):
    try:
        return JSONResponse(fn(*args))
    except Rejected as exc:
        return JSONResponse({"code": exc.code}, exc.status)
    except (search.Limited, SearchQueryUnavailable):
        return JSONResponse({"code": "timeout"}, 503)
    except (
        OSError,
        sqlite3.Error,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OverflowError,
        RecursionError,
        HttpIncidentSearchUnavailable,
    ):
        return JSONResponse({"code": "unavailable"}, 503)


def _object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


async def _submit(request, schema, fn, service):
    try:
        raw = await request.body()
        if len(raw) > 16384:
            raise ValueError
        command = schema.model_validate(
            json.loads(raw.decode(), object_pairs_hook=_object)
        )
        command.model_dump_json()
    except (ValidationError, ValueError, TypeError, RecursionError):
        return JSONResponse({"code": "invalid_query"}, 422)

    def handle():
        viewer, _ = service.session(request)
        return fn(request.app.state, viewer, command)

    return await run_in_threadpool(_safe, handle)


def register(
    app, operator, operator_write, *, service=None, index=None, http_enabled=False
):
    from .workspace import HTML, CSP

    pilot = service is None
    service = service or Pilot()
    app.state.soc_index = os.environ.get("RISKOPS_SOC_INDEX") if pilot else index
    app.state.soc_navigation = Navigation(secrets.token_bytes(32))
    app.state.soc_http = http_enabled is True

    @app.get("/investigate", dependencies=[Depends(operator)])
    def page():
        return HTMLResponse(HTML, headers={"Content-Security-Policy": CSP})

    @app.get("/api/soc", dependencies=[Depends(operator)])
    def options(request: Request):
        def summary():
            viewer, csrf = service.session(request)
            state = request.app.state
            try:
                jobs = service.recent(state, viewer)
            except model.UNAVAILABLE:
                jobs = None
            return dict(
                sources=catalog(state.config, viewer),
                protocols=list(PROTOCOL_FILTERS),
                actor=viewer.actor,
                evidence_epoch=getattr(state, "evidence_epoch", None),
                pilot=pilot,
                review=viewer.review,
                csrf=csrf,
                recent=jobs,
                ai=model.status(state.ai, viewer),
                raw_http="unsupported",
                http_timeline=state.soc_http,
                http_export=state.soc_http and not pilot and viewer.can_export,
            )

        return _safe(summary)

    @app.post("/api/soc/search", dependencies=[Depends(operator_write)])
    async def lookup(request: Request):
        return await _submit(request, search.Query, service.search, service)

    @app.post("/api/soc/case", dependencies=[Depends(operator_write)])
    async def detail(request: Request):
        return await _submit(request, cases.Case, service.detail, service)

    if app.state.soc_http:

        @app.post("/api/soc/http/timeline", dependencies=[Depends(operator_write)])
        async def http_list(request: Request):
            return await _submit(
                request, http_timeline.Timeline, service.timeline, service
            )

        @app.post("/api/soc/http/event", dependencies=[Depends(operator_write)])
        async def http_event(request: Request):
            return await _submit(
                request, http_timeline.Observation, service.observation, service
            )

    @app.post("/api/soc/review", dependencies=[Depends(operator_write)])
    async def review(request: Request):
        schema = getattr(service, "review_schema", cases.Review)
        return await _submit(request, schema, service.review, service)
