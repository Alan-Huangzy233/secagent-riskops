"""Authenticated live telemetry API, deliberately independent of the demo app."""
from __future__ import annotations

import hashlib
import hmac
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, StrictInt, ValidationError, field_validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders

from .telemetry.config import LiveConfig, load_config
from .telemetry.dashboard import DASHBOARD_HTML, CONTENT_SECURITY_POLICY
from .telemetry.operator_auth import OperatorVerifier
from .telemetry.console_cache import ConsoleCache, build_bootstrap, build_summary, with_source_context

MAX_BODY_BYTES = 1024 * 1024
_basic = HTTPBasic(auto_error=False)
_bearer = HTTPBearer(auto_error=False)


class RequestBoundaryMiddleware:
    """Cap streamed bodies before JSON parsing, including requests without Content-Length."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cache-Control"] = "no-store"
                headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
            await send(message)

        declared = Headers(scope=scope).get("content-length")
        if declared is not None:
            try:
                size = int(declared)
                if size < 0:
                    raise ValueError
            except ValueError:
                return await JSONResponse({"detail": "Invalid content length"}, 400)(scope, receive, secure_send)
            if size > MAX_BODY_BYTES:
                return await JSONResponse({"detail": "Request body too large"}, 413)(scope, receive, secure_send)

        if scope["method"] in {"POST", "PUT", "PATCH"}:
            chunks = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunks.extend(message.get("body", b""))
                if len(chunks) > MAX_BODY_BYTES:
                    return await JSONResponse({"detail": "Request body too large"}, 413)(scope, receive, secure_send)
                if not message.get("more_body", False):
                    break
            consumed = False

            async def bounded_receive():
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {"type": "http.request", "body": bytes(chunks), "more_body": False}
                return await receive()

            return await self.app(scope, bounded_receive, secure_send)
        return await self.app(scope, receive, secure_send)


def _valid_time(value: str) -> str:
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise ValueError
        moment = moment.astimezone(timezone.utc)
        if moment > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError
        return moment.isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError) as exc:
        raise ValueError("Timestamp must be a timezone-aware ISO timestamp, no more than 5 minutes ahead") from exc


class TelemetryRecord(BaseModel):
    model_config = {"extra": "forbid"}
    event_id: str = Field(min_length=1, max_length=512)
    timestamp: str = Field(min_length=1, max_length=64)
    message: str = Field(max_length=16384)
    unit: str | None = Field(default=None, max_length=256)
    priority: StrictInt | Annotated[str, Field(max_length=16)] | None = None
    identifier: str | None = Field(default=None, max_length=256)

    _timestamp = field_validator("timestamp")(_valid_time)


class CollectorReport(BaseModel):
    model_config = {"extra": "forbid"}
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(min_length=1, max_length=1024)


class IPCheckRequest(BaseModel):
    model_config = {"extra": "forbid"}
    ip: str = Field(min_length=1, max_length=128)


class TriageRequest(BaseModel):
    model_config = {"extra": "forbid"}
    incident_ids: list[Annotated[str, Field(min_length=1, max_length=256)]] = Field(min_length=1, max_length=100)
    state: Literal["pending", "acknowledged", "resolved"]
    note: str | None = Field(default=None, max_length=300)


NoticeKind = Literal["incident", "http_incident", "network_incident", "network_scan", "access", "network_collection",
                     "collection", "health", "briefing", "not_scans"]


class ReadNotificationsRequest(BaseModel):
    model_config = {"extra": "forbid"}
    ids: list[Annotated[StrictInt, Field(ge=1)]] = Field(min_length=1, max_length=100)


class ReadAllNotificationsRequest(BaseModel):
    model_config = {"extra": "forbid"}
    upto: Annotated[StrictInt, Field(ge=1, le=2**63 - 1)]
    kind: NoticeKind | None = None


class AnalysisRequest(BaseModel):
    model_config = {"extra": "forbid"}
    preview_key: str = Field(pattern=r"^[a-f0-9]{64}$")


class AnalysisFeedback(BaseModel):
    model_config = {"extra": "forbid"}
    verdict: Literal["agree", "disagree", "needs_more"]
    note: str = Field(default="", max_length=1000)


class TelemetryBatch(BaseModel):
    model_config = {"extra": "forbid"}
    source_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    batch_id: str = Field(min_length=1, max_length=128)
    hostname: str | None = Field(default=None, min_length=1, max_length=253)
    collected_at: str | None = Field(default=None, max_length=64)
    records: list[TelemetryRecord] = Field(max_length=500)
    reports: list[CollectorReport] = Field(default_factory=list, max_length=5)
    error: str | None = Field(default=None, max_length=2048)

    @field_validator("collected_at")
    @classmethod
    def collected_time(cls, value):
        return _valid_time(value) if value is not None else None


def _joint_ai_service(config, ai, control):
    """Load joint review with separate approval and the existing budget owner."""
    from .telemetry.joint_ai_service import Service
    if not os.environ.get("RISKOPS_JOINT_AI_CONFIG"):
        return Service(None)
    from .telemetry.joint_config import compile_joint_config
    try:
        excluded = [os.environ.get(name) for name in
                    ("RISKOPS_CONFIG", "RISKOPS_AI_CONFIG", "RISKOPS_CONTROL_CONFIG")]
        settings = getattr(ai, "settings", None)
        excluded.extend(getattr(settings, name, None) for name in
                        ("database_path", "context_file", "profile_path", "recording_path", "keys_file"))
        excluded.extend((getattr(getattr(ai, "jobs", None), "path", None),
                         getattr(control, "path", None),
                         getattr(getattr(control, "transport", None), "config_path", None)))
        return Service.from_environment(compile_joint_config(config),
            aliases=getattr(ai, "aliases", None), ssh_service=ai,
            excluded_paths=tuple(p for p in excluded if p))
    except Exception:
        # Invalid optional review settings must not stop telemetry collection.
        return Service(None, error="joint_ai_configuration_unavailable")


def create_app(config: LiveConfig | None = None, store: Any | None = None,
               control: Any | None = None, ai: Any | None = None,
               joint_ai: Any | None = None, *, http_timeline: bool = False) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI):
        from .telemetry.store import TelemetryStore

        application.state.config = config or load_config()
        application.state.operator_verifier = OperatorVerifier()
        from .telemetry.geoip import GeoIPLookup
        application.state.geoip = GeoIPLookup(os.environ.get("RISKOPS_GEOIP_DIRECTORY"))
        from .telemetry.abuseipdb import AbuseIPDBClient
        application.state.abuseipdb = AbuseIPDBClient(os.environ.get("RISKOPS_ABUSEIPDB_KEY_FILE"))
        application.state.store = store or TelemetryStore(
            application.state.config.database_path,
            retention_days=application.state.config.retention_days,
        )
        if not await run_in_threadpool(application.state.store.healthcheck):
            raise RuntimeError("Live telemetry database is unavailable")
        from .telemetry.http_store import HttpStore
        http_config = application.state.config.http_ingest
        application.state.http_store = (HttpStore(http_config.database_path, http_config.retention_days)
                                        if http_config else None)
        from .telemetry.network_failures import SourceFailures
        from .telemetry.network_store import NetworkStore
        application.state.network_failures = SourceFailures()
        network_config = application.state.config.network_ingest
        application.state.network_store = (NetworkStore(network_config.database_path,
            retention_days=network_config.retention_days, max_receipts=network_config.max_receipts,
            max_batches=network_config.max_batches, max_storage_bytes=network_config.max_storage_bytes)
            if network_config else None)
        from .telemetry.control import ControlService
        live_store = application.state.store

        def resolve_blocked(event: dict[str, Any]) -> None:
            # A verified SSH-covering block on every participating source
            # marks the peer's open incidents as handled, with the job as reference.
            live_store.resolve_blocked_incidents(event["ip"], event["source_ids"], actor=event["actor"],
                                                 reference=event["job_id"], note=event.get("reason"))
            if hasattr(application.state, "console_cache"):
                application.state.console_cache.invalidate()

        application.state.control = control or ControlService.from_environment(
            application.state.config.sources, block_listener=resolve_blocked)
        if application.state.control.block_listener is None:
            application.state.control.block_listener = resolve_blocked
        if control is None:
            application.state.control.start()
        from .telemetry.source_totals import FillWorker
        totals_worker = FillWorker(live_store)
        totals_worker.start()
        from .telemetry.receipt_trim import TrimWorker
        receipts_worker = TrimWorker(live_store)
        receipts_worker.start()
        from .telemetry.notifications import NotificationWorker

        def own_address(address):
            return application.state.control.source_context(address)["management_protected"]

        notification_worker = None
        if application.state.config.notifications_enabled:
            notification_worker = NotificationWorker(live_store, application.state.config, protected=own_address,
                                                     wrong_logins=application.state.operator_verifier.wrong_logins,
                                                     network=application.state.network_store)
            notification_worker.start()
        from .telemetry.ai_triage import Service as AIService
        application.state.ai = ai if ai is not None else AIService.from_environment(live_store)
        if isinstance(application.state.ai, AIService):
            application.state.ai.map_state = application.state
        if ai is None:
            application.state.ai.start()
        application.state.joint_ai = (joint_ai if joint_ai is not None else
            _joint_ai_service(application.state.config, application.state.ai,
                              application.state.control))
        if joint_ai is None:
            try:
                application.state.joint_ai.start()
            except Exception:
                try:
                    application.state.joint_ai.close()
                except Exception:
                    pass
                from .telemetry.joint_ai_service import Service as JointAIService
                application.state.joint_ai = JointAIService(None, error="joint_ai_worker_unavailable")
        from .telemetry.http_worker import HttpWorker
        http_worker = None
        if application.state.http_store is not None:
            http_worker = HttpWorker(application.state.http_store, live_store,
                                     notify=application.state.config.notifications_enabled)
            http_worker.start()
        application.state.http_worker = http_worker
        from .telemetry.network_worker import NetworkWorker
        network_worker = None
        if application.state.network_store is not None:
            network_worker = NetworkWorker(application.state.network_store, live_store,
                sources=network_config.sources,
                heartbeat_timeout=application.state.config.heartbeat_timeout_seconds,
                notify=application.state.config.notifications_enabled,
                failures=application.state.network_failures,
                protected=own_address)
            network_worker.start()
        application.state.network_worker = network_worker
        application.state.console_cache = ConsoleCache(
            lambda: build_bootstrap(live_store, application.state.config, application.state.control),
            enabled=application.state.config.console_cache_enabled)
        application.state.console_cache.start()
        try:
            yield
        finally:
            if network_worker:
                await run_in_threadpool(network_worker.close)
            if http_worker:
                await run_in_threadpool(http_worker.close)
            await run_in_threadpool(application.state.console_cache.close)
            if joint_ai is None:
                await run_in_threadpool(application.state.joint_ai.close)
            if ai is None:
                await run_in_threadpool(application.state.ai.close)
            if notification_worker:
                await run_in_threadpool(notification_worker.close)
            await run_in_threadpool(receipts_worker.close)
            await run_in_threadpool(totals_worker.close)
            if control is None:
                await run_in_threadpool(application.state.control.close)
            if store is None and hasattr(application.state.store, "close"):
                await run_in_threadpool(application.state.store.close)

    application = FastAPI(title="SecAgent RiskOps live telemetry", lifespan=lifespan,
                          docs_url=None, redoc_url=None, openapi_url=None)

    from .telemetry.store import SearchQueryUnavailable

    @application.exception_handler(SearchQueryUnavailable)
    async def search_unavailable(_request: Request, _exc: SearchQueryUnavailable):
        return JSONResponse({"code": "search_temporarily_unavailable",
                             "detail": "查询耗时过长或数据库暂忙，请缩短时间范围或稍后重试；未返回部分结果。"},
                            status_code=503, headers={"Retry-After": "2"})
    application.add_middleware(RequestBoundaryMiddleware)

    def operator(request: Request, credentials: HTTPBasicCredentials | None = Depends(_basic)) -> None:
        cfg = request.app.state.config
        if credentials is None or len(credentials.password) > 1024:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": 'Basic realm="RiskOps"'})
        if not request.app.state.operator_verifier.verify(credentials.username, credentials.password,
                                                         cfg.operator_username, cfg.operator_password_pbkdf2):
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": 'Basic realm="RiskOps"'})

    from .telemetry.http_api import register_routes
    register_routes(application, operator)
    from .telemetry.network_api import register_routes as register_network_routes
    register_network_routes(application, operator)
    from .telemetry.traffic_map import register_routes as register_traffic_map_routes
    register_traffic_map_routes(application, operator)
    from .telemetry.joint_api import register_routes as register_joint_routes
    register_joint_routes(application, operator)

    @application.get("/health")
    def health(request: Request):
        try:
            ready = request.app.state.store.healthcheck()
            if request.app.state.http_store is not None:
                ready = ready and request.app.state.http_store.healthcheck()
            if request.app.state.network_store is not None:
                ready = ready and request.app.state.network_store.healthcheck()
        except Exception:
            ready = False
        return JSONResponse({"status": "ok" if ready else "unavailable"}, status_code=200 if ready else 503)

    @application.get("/", response_class=HTMLResponse, dependencies=[Depends(operator)])
    def dashboard():
        return HTMLResponse(DASHBOARD_HTML)

    @application.get("/api/summary", dependencies=[Depends(operator)])
    def summary(request: Request):
        cached = request.app.state.console_cache.read()
        if cached["state"] == "disabled":
            return build_summary(request.app.state.store, request.app.state.config)
        if cached["data"] is None:
            # Do not turn a cold/failed cache into parallel full-history scans.
            raise HTTPException(503, "Console summary is warming or unavailable; retry shortly",
                                headers={"Retry-After": str(cached["refresh_seconds"])})
        return {**cached["data"]["summary"], "cache": {key: value for key, value in cached.items() if key != "data"}}

    @application.get("/api/console/bootstrap", dependencies=[Depends(operator)])
    def console_bootstrap(request: Request):
        result = request.app.state.console_cache.read()
        status = {"warming": 202, "unavailable": 503}.get(result["state"], 200)
        return JSONResponse(result, status_code=status)

    def source_filter(request: Request, source_id: str | None) -> str | None:
        if source_id is not None and source_id not in {source.id for source in request.app.state.config.sources}:
            raise HTTPException(404, "Source not found")
        return source_id

    def search_filters(ip: str | None = Query(None, max_length=64),
                       username: str | None = Query(None, min_length=1, max_length=256),
                       event_type: str | None = Query(None, min_length=1, max_length=64),
                       q: str | None = Query(None, min_length=1, max_length=256),
                       start: str | None = Query(None, max_length=64),
                       end: str | None = Query(None, max_length=64),
                       snapshot: str | None = Query(None, max_length=128)):
        filters = {"ip": ip, "username": username, "event_type": event_type, "q": q,
                   "start": start, "end": end, "snapshot": snapshot}
        from .telemetry.store import TelemetryStore
        try:
            TelemetryStore._event_filter(**filters)
        except (ValueError, OverflowError, TypeError):
            raise HTTPException(422, "查询参数无效，请检查 IP、时间范围和查询快照") from None
        return filters

    @application.get("/api/collection-issues", dependencies=[Depends(operator)])
    def collection_issues(request: Request, source_id: str | None = Query(None, max_length=64),
                          page: int = Query(1, ge=1, le=1_000_000_000), limit: int = Query(50, ge=1, le=200)):
        """Collection gaps and delays per source, newest first; nothing is ever overwritten."""
        return request.app.state.store.paginate_collection_issues(source_filter(request, source_id), limit, page)

    @application.get("/api/events", dependencies=[Depends(operator)])
    def events(request: Request, source_id: str | None = Query(None, max_length=64),
               limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0),
               page: int | None = Query(None, ge=1, le=1_000_000_000),
               filters: dict = Depends(search_filters)):
        if page is not None:
            return request.app.state.store.paginate_events(source_id=source_filter(request, source_id), limit=limit, page=page, **filters)
        return request.app.state.store.list_events(source_id=source_filter(request, source_id), limit=limit, offset=offset, **filters)

    def triage_filter(triage: str | None = Query(None, max_length=16)) -> str | None:
        if triage is not None and triage not in ("all", "pending", "acknowledged", "resolved"):
            raise HTTPException(422, "处置状态筛选无效")
        return triage

    def incident_search_filters(ip: str | None = Query(None, max_length=64),
                                start: str | None = Query(None, max_length=64),
                                end: str | None = Query(None, max_length=64)):
        filters = {"ip": ip, "start": start, "end": end}
        from .telemetry.store import TelemetryStore
        try:
            TelemetryStore._incident_filter(None, **filters)
        except (ValueError, OverflowError, TypeError):
            raise HTTPException(422, "告警查询参数无效，请检查完整 IP 和带时区的时间范围") from None
        return filters

    @application.get("/api/incidents", dependencies=[Depends(operator)])
    def incidents(request: Request, source_id: str | None = Query(None, max_length=64),
                  limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0),
                  page: int | None = Query(None, ge=1, le=1_000_000_000),
                  include_evidence: bool = Query(True), triage: str | None = Depends(triage_filter),
                  focus: Literal["all", "attention", "low", "unscored"] = "all",
                  sort: Literal["recent", "score"] = "recent",
                  filters: dict = Depends(incident_search_filters)):
        if page is not None:
            result = request.app.state.store.paginate_incidents(source_id=source_filter(request, source_id), limit=limit, page=page,
                                                              include_evidence=include_evidence, triage=triage, focus=focus, sort=sort, **filters)
        else:
            result = request.app.state.store.list_incidents(source_id=source_filter(request, source_id), limit=limit, offset=offset, triage=triage, focus=focus, sort=sort, **filters)
        return with_source_context(result, request.app.state.control)

    @application.get("/api/dashboard", dependencies=[Depends(operator)])
    def dashboard_snapshot(request: Request, source_id: str | None = Query(None, max_length=64),
                           event_page: int = Query(1, ge=1, le=1_000_000_000),
                           incident_page: int = Query(1, ge=1, le=1_000_000_000),
                           limit: int = Query(50, ge=1, le=200),
                           filters: dict = Depends(search_filters),
                           incident_triage: str | None = Query(None, max_length=16),
                           incident_focus: Literal["all", "attention", "low", "unscored"] = "all",
                           incident_sort: Literal["recent", "score"] = "recent",
                           incident_ip: str | None = Query(None, max_length=64),
                           incident_start: str | None = Query(None, max_length=64),
                           incident_end: str | None = Query(None, max_length=64)):
        # One authenticated HTTP request avoids three expensive password checks
        # when the operator returns after the short verification cache expires.
        selected = source_filter(request, source_id)
        incident_filters = incident_search_filters(incident_ip, incident_start, incident_end)
        store = request.app.state.store
        return {"summary": summary(request),
                "events": store.paginate_events(source_id=selected, limit=limit, page=event_page, **filters),
                "incidents": with_source_context(store.paginate_incidents(source_id=selected, limit=limit, page=incident_page,
                                                      include_evidence=False, triage=triage_filter(incident_triage),
                                                      focus=incident_focus, sort=incident_sort, **incident_filters), request.app.state.control)}

    @application.get("/api/incidents/{incident_id}", dependencies=[Depends(operator)])
    def incident_detail(request: Request, incident_id: str):
        result = request.app.state.store.get_incident(incident_id)
        if result is None:
            raise HTTPException(404, "事件不存在")
        return with_source_context(result, request.app.state.control)

    @application.get("/api/incidents/{incident_id}/evidence", dependencies=[Depends(operator)])
    def incident_evidence(request: Request, incident_id: str,
                          page: int = Query(1, ge=1, le=1_000_000_000),
                          limit: int = Query(50, ge=1, le=200),
                          source_id: str | None = Query(None, max_length=64)):
        result = request.app.state.store.paginate_incident_evidence(
            incident_id, limit=limit, page=page, source_id=source_filter(request, source_id))
        if result is None:
            raise HTTPException(404, "事件不存在")
        return result

    def operator_write(request: Request, _: None = Depends(operator)):
        # Basic credentials alone are ambient browser credentials. Requiring a
        # secret custom header prevents CSRF; no cross-origin CORS is enabled.
        supplied = request.headers.get("x-riskops-csrf", "")
        if not hmac.compare_digest(supplied.encode("utf-8"), request.app.state.control.csrf_token.encode("ascii")):
            raise HTTPException(403, "操作校验已过期，请刷新控制区域")
        origin = request.headers.get("origin")
        if request.headers.get("sec-fetch-site") == "cross-site" or (origin and origin != str(request.base_url).rstrip("/")):
            raise HTTPException(403, "不允许跨站操作")
        if request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/json":
            raise HTTPException(415, "Expected application/json")

    from .telemetry.joint_api import register_workflow_routes
    register_workflow_routes(application, operator, operator_write)
    from .investigation.api import register as register_investigation
    register_investigation(application, operator, operator_write, http_enabled=http_timeline)

    def ai_service(request: Request):
        service = request.app.state.ai
        if not service.enabled:
            raise HTTPException(503, "人工 AI 分析尚未启用或配置不可用")
        return service

    def ai_result(action):
        try:
            return action()
        except KeyError:
            raise HTTPException(404, "事件或分析记录不存在") from None
        except ValueError:
            raise HTTPException(409, "分析请求无效、队列已满或证据已更新，请重新预览") from None
        except OSError:
            raise HTTPException(503, "分析资料暂不可用，请稍后重试") from None

    @application.get("/api/ai/status", dependencies=[Depends(operator)])
    def ai_status(request: Request):
        return {**request.app.state.ai.status(), "csrf_token": request.app.state.control.csrf_token}

    @application.get("/api/incidents/{incident_id}/ai/preview", dependencies=[Depends(operator)])
    def ai_preview(request: Request, incident_id: str):
        return ai_result(lambda: ai_service(request).preview(incident_id))

    @application.post("/api/incidents/{incident_id}/ai", dependencies=[Depends(operator_write)], status_code=202)
    def ai_enqueue(request: Request, incident_id: str, body: AnalysisRequest):
        return ai_result(lambda: ai_service(request).enqueue(
            incident_id, body.preview_key, request.app.state.config.operator_username))

    @application.get("/api/ai/jobs/{job_id}", dependencies=[Depends(operator)])
    def ai_job(request: Request, job_id: str):
        return ai_result(lambda: ai_service(request).job(job_id))

    @application.post("/api/ai/jobs/{job_id}/review", dependencies=[Depends(operator_write)])
    def ai_review(request: Request, job_id: str, body: AnalysisFeedback):
        return ai_result(lambda: ai_service(request).feedback(
            job_id, body.verdict, body.note, request.app.state.config.operator_username))

    from .telemetry.ai_monitor_api import register_routes as register_monitor
    register_monitor(application, operator, operator_write, ai_service, ai_result)

    def control_write(request: Request, _: None = Depends(operator_write)):
        if not request.app.state.control.enabled:
            raise HTTPException(503, "手动控制尚未配置")

    @application.post("/api/incidents/triage", dependencies=[Depends(operator_write)])
    async def triage_incidents(request: Request):
        # Triage is bookkeeping on the control centre only; it never contacts a
        # source and does not depend on the block channel being configured.
        try:
            body = TriageRequest.model_validate_json(await request.body())
        except ValidationError:
            raise HTTPException(422, "处置请求无效：需要 1–100 个告警 ID、目标状态和不超过 300 字的备注") from None
        try:
            result = await run_in_threadpool(request.app.state.store.set_triage, body.incident_ids, body.state,
                                            actor=request.app.state.config.operator_username, note=body.note)
            request.app.state.console_cache.invalidate()
            return result
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @application.get("/api/notifications", dependencies=[Depends(operator)])
    def notification_inbox(request: Request, page: int = Query(1, ge=1, le=1_000_000_000),
                           limit: int = Query(20, ge=1, le=100), unread: bool = False, kind: NoticeKind | None = None):
        result = request.app.state.store.list_notifications(page=page, limit=limit, unread=unread, kind=kind)
        enabled = request.app.state.config.notifications_enabled
        return {**result, "enabled": enabled, "late": enabled and result["late"],
                "backup_monitor_configured": bool(request.app.state.config.notification_backup_directories)}

    @application.get("/api/notifications/unread", dependencies=[Depends(operator)])
    def unread_notifications(request: Request):
        """Two numbers for the tab in the background, which asks every minute, and whether the job behind them stands still."""
        result = request.app.state.store.unread_notifications()
        return {**result, "late": request.app.state.config.notifications_enabled and result["late"]}

    @application.post("/api/notifications/read-all", dependencies=[Depends(operator_write)])
    async def read_all_notifications(request: Request):
        try:
            body = ReadAllNotificationsRequest.model_validate_json(await request.body())
        except ValidationError:
            raise HTTPException(422, "需要列表里最新一条通知的 ID 和有效的类型") from None
        return await run_in_threadpool(request.app.state.store.read_all_notifications, body.upto, body.kind)

    @application.post("/api/notifications/read", dependencies=[Depends(operator_write)])
    async def read_notifications(request: Request):
        try:
            body = ReadNotificationsRequest.model_validate_json(await request.body())
        except ValidationError:
            raise HTTPException(422, "需要 1–100 个有效通知 ID") from None
        return await run_in_threadpool(request.app.state.store.read_notifications, body.ids)

    @application.get("/api/controls", dependencies=[Depends(operator)])
    def controls(request: Request):
        return request.app.state.control.capabilities()

    @application.post("/api/controls/preview", dependencies=[Depends(control_write)])
    async def preview_control(request: Request):
        try:
            body = await request.json()
            return await run_in_threadpool(request.app.state.control.preview,
                request.app.state.config.operator_username, body,
                operator_ip=request.client.host if request.client else None)
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(422, str(exc) if isinstance(exc, ValueError) else "操作请求无效") from None

    @application.post("/api/controls/execute", dependencies=[Depends(control_write)])
    async def execute_control(request: Request):
        try:
            body = await request.json()
            if not isinstance(body, dict) or set(body) != {"plan_id"} or not isinstance(body["plan_id"], str) or len(body["plan_id"]) > 64:
                raise ValueError("操作请求无效")
            result = await run_in_threadpool(request.app.state.control.execute,
                                            request.app.state.config.operator_username, body["plan_id"])
            return JSONResponse(result, status_code=202)
        except (ValueError, TypeError):
            raise HTTPException(422, "预览无效或已过期，请重新预览") from None

    @application.get("/api/controls/jobs/{job_id}", dependencies=[Depends(operator)])
    def control_job(request: Request, job_id: str):
        if not request.app.state.control.enabled:
            raise HTTPException(503, "手动控制尚未配置")
        result = request.app.state.control.job(job_id)
        if result is None:
            raise HTTPException(404, "操作记录不存在")
        return result

    @application.get("/api/ip-info", dependencies=[Depends(operator)])
    def ip_info(request: Request, ip: str = Query(min_length=1, max_length=128)):
        try:
            result = request.app.state.geoip.lookup(ip)
            result = {**result, "source_context": request.app.state.control.source_context(ip)}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return JSONResponse(result, status_code=503 if result["status"] == "unavailable" else 200)

    @application.post("/api/abuseipdb/check", dependencies=[Depends(operator)])
    def abuseipdb_check(request: Request, body: IPCheckRequest):
        # This explicit action may send only the selected IP to AbuseIPDB CHECK.
        # The page never calls it while loading, refreshing, or looking up location.
        try:
            result = request.app.state.abuseipdb.lookup(body.ip)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        status = {"not_configured":503, "rate_limited":429, "unavailable":502}.get(result["status"],200)
        return JSONResponse(result, status_code=status)

    @application.post("/api/telemetry/batches")
    async def ingest(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
        if credentials is None or not 24 <= len(credentials.credentials) <= 512:
            raise HTTPException(401, "Invalid source credentials", headers={"WWW-Authenticate": "Bearer"})
        # Resolve the source from its token before parsing any attacker-controlled source id.
        token_hash = hashlib.sha256(credentials.credentials.encode("utf-8")).hexdigest()
        source = None
        for candidate in request.app.state.config.sources:
            if hmac.compare_digest(token_hash, candidate.token_sha256):
                source = candidate
        if source is None:
            raise HTTPException(401, "Invalid source credentials", headers={"WWW-Authenticate": "Bearer"})
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected application/json")
        try:
            batch = TelemetryBatch.model_validate_json(await request.body())
        except ValidationError:
            raise HTTPException(422, "Invalid telemetry batch") from None
        if batch.source_id != source.id or (batch.hostname is not None and batch.hostname != source.hostname):
            raise HTTPException(403, "Source identity does not match credentials")
        errors = ([batch.error] if batch.error else []) + [f"{report.code}: {report.message}" for report in batch.reports]
        error = "\n".join(errors)[:2048] or None
        try:
            result = await run_in_threadpool(request.app.state.store.ingest, source.id, source.hostname,
                                            batch.batch_id, [record.model_dump() for record in batch.records], error=error,
                                            reports=[report.model_dump() for report in batch.reports],
                                            collected_at=batch.collected_at)
        except ValueError:
            raise HTTPException(422, "Invalid telemetry batch") from None
        except Exception:
            # Never acknowledge a batch whose transaction did not commit.
            raise HTTPException(503, "Telemetry storage unavailable; retry this batch") from None
        request.app.state.console_cache.invalidate()
        return {**result, "batch_id": batch.batch_id, "durable": True}

    return application


app = create_app()
