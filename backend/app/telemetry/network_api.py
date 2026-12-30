"""Opt-in authenticated network ingestion and operator-only inspection."""
import hashlib
import hmac
import ipaddress
import time
from typing import Literal

from fastapi import Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool

from . import capacity, network_failures, network_scans, notifications
from .network_classify import with_protocols
from .network_protocol import MAX_BATCH_BYTES, decode, validate_batch
from .network_store import NetworkStoreError
from .network_search import NetworkSearchInvalid, NetworkSearchUnavailable, search_events

MAX_REPORT_BYTES = 1024


def register_routes(application, operator):
    bearer = HTTPBearer(auto_error=False)

    def enabled(request):
        config = request.app.state.config.network_ingest
        if config is None:
            raise HTTPException(404, "Network ingestion is not configured")
        return config

    def sender(request, credentials):
        """The source whose collector sends this JSON."""
        config = enabled(request)
        if credentials is None or not 24 <= len(credentials.credentials) <= 512:
            raise HTTPException(401, "Invalid network source credentials", headers={"WWW-Authenticate": "Bearer"})
        digest = hashlib.sha256(credentials.credentials.encode()).hexdigest()
        source = None
        for candidate in config.sources:
            if hmac.compare_digest(digest, candidate.token_sha256):
                source = candidate
        if source is None:
            raise HTTPException(401, "Invalid network source credentials", headers={"WWW-Authenticate": "Bearer"})
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected application/json")
        return source

    @application.post("/api/network/batches")
    async def ingest(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        source = sender(request, credentials)
        # The shared ASGI middleware also bounds the body before buffering it.
        raw = await request.body()
        if len(raw) > MAX_BATCH_BYTES:
            raise HTTPException(413, "Network batch exceeds its byte limit")
        try:
            batch = decode(raw)
            if type(batch) is not dict:
                raise ValueError
            if batch.get("source_id") != source.id:
                raise HTTPException(403, "Network source does not match credentials")
            profile = source.profile_for(batch.get("profile_revision"))
            validate_batch(batch, profile)
        except ValueError:
            raise HTTPException(422, "Invalid network batch or unenrolled profile") from None
        try:
            receipt = await run_in_threadpool(request.app.state.network_store.ingest, batch, profile)
            request.app.state.network_failures.clear(source.id)
            return receipt
        except NetworkStoreError as exc:
            status = (409 if exc.code in {"network_batch_conflict", "network_event_conflict",
                                          "network_cursor_conflict"}
                      else 422 if exc.code == "network_collection_time_in_future" else 503)
            raise HTTPException(status, exc.code) from None
        except ValueError:
            raise HTTPException(422, "Invalid network batch") from None
        except Exception:
            raise HTTPException(503, "Network storage unavailable; retain and retry this batch") from None

    @application.post("/api/network/failures")
    async def failure(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        source = sender(request, credentials)
        raw = await request.body()
        if len(raw) > MAX_REPORT_BYTES:
            raise HTTPException(413, "Failure report exceeds its byte limit")
        try:
            report = network_failures.validate(decode(raw))
        except ValueError:
            raise HTTPException(422, "Invalid failure report") from None
        if report["source_id"] != source.id:
            raise HTTPException(403, "Network source does not match credentials")
        request.app.state.network_failures.record(source.id, report["code"], report["detail"], time.time())
        return {"recorded": True}

    @application.get("/api/network/events", dependencies=[Depends(operator)])
    @application.get("/api/network/batches", dependencies=[Depends(operator)])
    def page(request: Request, source_id: str = Query(max_length=64),
             after: int = Query(0, ge=0, le=2**63-1), limit: int = Query(100, ge=1, le=200),
             snapshot: int | None = Query(None, ge=0, le=2**63-1)):
        config = enabled(request)
        if not any(source.id == source_id for source in config.sources):
            raise HTTPException(404, "Network source is not configured")
        try:
            batches = request.url.path.endswith("/batches")
            result = request.app.state.network_store.page(source_id, after=after, limit=limit,
                                                          snapshot=snapshot, batches=batches)
            return result if batches else with_protocols(result)
        except Exception:
            raise HTTPException(503, "Network evidence unavailable") from None

    @application.get("/api/network/events/search", dependencies=[Depends(operator)])
    def event_search(request: Request, source_id: str = Query(min_length=1, max_length=64),
                     ip: str = Query(min_length=1, max_length=64),
                     start: str = Query(min_length=1, max_length=64),
                     end: str = Query(min_length=1, max_length=64),
                     limit: int = Query(50, ge=1, le=100),
                     protocol: str | None = Query(None, min_length=1, max_length=16),
                     cursor: str | None = Query(None, min_length=1, max_length=2048)):
        config = enabled(request)
        if not any(source.id == source_id for source in config.sources):
            raise HTTPException(404, "Network source is not configured")
        try:
            result = search_events(request.app.state.network_store, source_id=source_id, ip=ip,
                                   start=start, end=end, protocol=protocol, limit=limit, cursor=cursor)
            return with_protocols(result)
        except NetworkSearchInvalid:
            raise HTTPException(422, "invalid_network_search") from None
        except NetworkSearchUnavailable:
            raise HTTPException(503, "network_search_unavailable") from None
        except Exception:
            raise HTTPException(503, "network_search_unavailable") from None

    def source_status(request):
        config = enabled(request)
        rows = {row["source_id"]: row for row in request.app.state.network_store.sources()}
        quiet = notifications.quiet_since(request.app.state.store, request.app.state.config,
                                          ["network-source:" + source.id for source in config.sources])
        result = []
        now_us = time.time_ns() // 1000
        for source in config.sources:
            row = rows.get(source.id)
            item = {"source_id": source.id, "hostname": source.hostname, "status": "never_seen",
                    "last_failure": request.app.state.network_failures.get(source.id),
                    "quiet_since": quiet.get("network-source:" + source.id)}
            if row:
                last = row["last_report"]
                timeout = request.app.state.config.heartbeat_timeout_seconds * 1_000_000
                status = ("stale" if now_us - row["received_at_us"] > timeout
                          else "delayed" if now_us - last["collected_at_us"] > timeout
                          else "degraded" if last["reports"] or not last["caught_up"]
                          or any(result["code"] is not None for result in last["results"])
                          else "current")
                item.update(row, status=status)
            result.append(item)
        return result

    @application.get("/api/network/sources", dependencies=[Depends(operator)])
    def sources(request: Request):
        enabled(request)
        try:
            return {"items": source_status(request)}
        except Exception:
            raise HTTPException(503, "Network collection status unavailable") from None

    @application.get("/api/network/status", dependencies=[Depends(operator)])
    def status(request: Request):
        if request.app.state.config.network_ingest is None:
            return {"enabled": False}
        try:
            usage = request.app.state.network_store.status()
            return {"enabled": True, "analysis_enabled": True,
                    **usage, "forecast": capacity.overview(request.app.state.store, usage, time.time()),
                    "sources": source_status(request),
                    "analysis": request.app.state.network_store.analysis_status()}
        except Exception:
            raise HTTPException(503, "Network storage status unavailable") from None


    @application.get("/api/network/scans", dependencies=[Depends(operator)])
    def scans(request: Request, page: int = Query(1, ge=1, le=1_000_000), limit: int = Query(50, ge=1, le=100),
              source_id: str | None = Query(None, max_length=64), ip: str | None = Query(None, min_length=1, max_length=64),
              surveys: bool = Query(True)):
        config = request.app.state.config.network_ingest
        if config is None:
            return {"enabled": False}
        if source_id is not None and not any(source.id == source_id for source in config.sources):
            raise HTTPException(404, "Network source is not configured")
        try:
            address = None if ip is None else str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            raise HTTPException(422, "请输入完整的 IPv4 或 IPv6 地址。") from None

        def protected(address):
            return request.app.state.control.source_context(address)["management_protected"]
        try:
            result = request.app.state.network_store.scans(page=page, limit=limit, source_id=source_id, address=address, surveys=surveys, protected=protected)
            status = {item["source_id"]: item for item in source_status(request)}
        except Exception:
            raise HTTPException(503, "扫描名单暂时无法读取。") from None
        for scan in result["items"]:
            scan["management_protected"] = protected(scan["ip"])
            place = request.app.state.geoip.lookup(scan["ip"])
            scan["place"] = " · ".join(filter(None, (place["country"], place["network_name"])))
        return {**result, "enabled": True, "sight": [network_scans.sight(source, status[source.id]) for source in config.sources]}

    @application.get("/api/network/incidents", dependencies=[Depends(operator)])
    def incidents(request: Request, page: int = Query(1, ge=1, le=1_000_000),
                  limit: int = Query(20, ge=1, le=100), source_id: str | None = Query(None, max_length=64),
                  focus: Literal["all", "attention", "low", "retracted", "stale"] = "all"):
        config = enabled(request)
        if source_id is not None and not any(source.id == source_id for source in config.sources):
            raise HTTPException(404, "Network source is not configured")
        try:
            return request.app.state.network_store.incidents(page=page, limit=limit,
                                                             source_id=source_id, focus=focus)
        except Exception:
            raise HTTPException(503, "Network incidents unavailable") from None

    @application.get("/api/network/incidents/{identity}", dependencies=[Depends(operator)])
    def incident(request: Request, identity: str,
                 revision: int | None = Query(None, ge=1, le=2**31-1)):
        enabled(request)
        try:
            result = request.app.state.network_store.incident(identity, revision=revision)
        except Exception:
            raise HTTPException(503, "Network incident unavailable") from None
        if result is None:
            raise HTTPException(404, "Network incident revision not found")
        return result

    @application.get("/api/network/incidents/{identity}/evidence", dependencies=[Depends(operator)])
    def evidence(request: Request, identity: str,
                 revision: int | None = Query(None, ge=1, le=2**31-1),
                 page: int = Query(1, ge=1, le=1_000_000), limit: int = Query(50, ge=1, le=100)):
        enabled(request)
        try:
            result = request.app.state.network_store.evidence(identity, revision=revision, page=page, limit=limit)
        except Exception:
            raise HTTPException(503, "Network evidence unavailable") from None
        if result is None:
            raise HTTPException(404, "Network incident revision not found")
        return with_protocols(result)
