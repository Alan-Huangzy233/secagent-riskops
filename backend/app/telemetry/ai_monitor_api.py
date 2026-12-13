"""Operator-only, same-origin writes. No secret enters validation error bodies."""
import json

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from . import ai_monitor, ai_policy, model_updates


class QueryApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    preview_key: str = Field(pattern=r"^[0-9a-f]{64}$")


class TrafficRequest(QueryApproval):
    end_us: int = Field(ge=0, lt=2**53)
    minutes: int
    source_id: str = Field(min_length=1, max_length=72)
    protocol: str = Field(min_length=1, max_length=24)


class PaymentControl(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    paused: bool


class Approval(QueryApproval):
    approve: bool


async def _connection_body(request):
    # Keep malformed secrets out of framework validation errors and logs.
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError
        return values

    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 12288:
            raise ValueError
        raw.extend(chunk)
    data = json.loads(raw, object_pairs_hook=unique)
    if type(data) is not dict or ("key" in data and type(data["key"]) is not str):
        raise ValueError
    return data


def register_routes(app, operator, operator_write, ai_service, ai_result):
    async def save(request, *, legacy):
        service = ai_service(request)
        actor = request.app.state.config.operator_username
        try:
            data = await _connection_body(request)
            if legacy:
                if set(data) != {"key"}:
                    raise ValueError
                await run_in_threadpool(ai_policy.replace_key, service, data["key"], actor)
            else:
                fields = set(data) - {"key"}
                if fields == {"model", "provider", "base_url", "confirm_provider"} and type(data["provider"]) is str:
                    options = {k: data[k] for k in ("provider", "base_url", "confirm_provider")}
                elif fields == {"model"}:
                    options = {}
                else:
                    raise ValueError
                await run_in_threadpool(ai_policy.save_connection, service, data["model"],
                                        data.get("key"), actor, request.app.state.joint_ai, **options)
        except ai_policy.ProfileBusy:
            raise HTTPException(409, "正在分析，请稍后再切换模型") from None
        except (ValueError, OSError, RecursionError):
            raise HTTPException(400, "请核对服务商、官方地址、模型和密钥，切换服务商需要确认") from None
        return {"saved": True}

    @app.post("/api/ai/settings", dependencies=[Depends(operator_write)])
    async def settings(request: Request):
        return await save(request, legacy=False)

    @app.post("/api/ai/key", dependencies=[Depends(operator_write)])
    async def credential(request: Request):
        return await save(request, legacy=True)

    async def update_models(request, *, auto):
        service = ai_service(request)
        updates = service.model_updates
        if not updates:
            raise HTTPException(409, "当前不支持在线更新模型")
        try:
            data = await _connection_body(request)
            if auto and set(data) == {"enabled"} and type(data["enabled"]) is bool:
                await run_in_threadpool(updates.set_auto, data["enabled"], request.app.state.config.operator_username)
            elif not auto and set(data) == {"provider"}:
                await run_in_threadpool(updates.refresh, data["provider"])
            else:
                raise ValueError
            cfg = await run_in_threadpool(service.status)
        except model_updates.RefreshBusy:
            raise HTTPException(409, "模型列表正在更新或密钥已变更，请稍后重试") from None
        except model_updates.RefreshLimit:
            raise HTTPException(429, "请间隔十秒再更新该服务商的模型") from None
        except (ValueError, RecursionError, OSError):
            raise HTTPException(400, "无法更新模型，请检查服务商和配置") from None
        return {name: cfg[name] for name in ("providers", "model_auto_update")}

    @app.post("/api/ai/models/refresh", dependencies=[Depends(operator_write)])
    async def refresh_models(request: Request):
        return await update_models(request, auto=False)

    @app.post("/api/ai/models/auto", dependencies=[Depends(operator_write)])
    async def auto_models(request: Request):
        return await update_models(request, auto=True)

    @app.post("/api/ai/payments", dependencies=[Depends(operator_write)])
    def payment_control(request: Request, body: PaymentControl):
        service = ai_service(request)
        if not service.settings.manage_openai_key:
            raise HTTPException(409, "当前不支持在线配置")
        with service.jobs.connection(write=True) as db:
            if body.paused:
                db.execute("INSERT OR REPLACE INTO ai_meta VALUES('payments_paused','1')")
            else:
                db.execute("DELETE FROM ai_meta WHERE name='payments_paused'")
            service.jobs._audit(db, "settings", "payment_control", paused=body.paused,
                                actor=request.app.state.config.operator_username)
        service.payments_paused = body.paused
        return {"paused": body.paused}

    @app.get("/api/ai/traffic/preview", dependencies=[Depends(operator)])
    def preview(request: Request, minutes: int = 60, source_id: str = Query("all", max_length=72),
                protocol: str = Query("all", max_length=24)):
        def action():
            service = ai_service(request)
            bundle = ai_monitor.traffic_bundle(service, minutes=minutes, source_id=source_id, protocol=protocol)
            status = service.status()
            return {**bundle, "execution": {k: status[k] for k in (
                "enabled", "mode", "external_calls", "paid_available", "blockers", "reservation_micro", "budget")}}
        return ai_result(action)

    @app.post("/api/ai/traffic", dependencies=[Depends(operator_write)], status_code=202)
    def submit(request: Request, body: TrafficRequest):
        def action():
            service = ai_service(request)
            bundle = ai_monitor.traffic_bundle(service, **body.model_dump(exclude={"preview_key"}))
            if body.preview_key != bundle["preview_key"] or not bundle["case"]["evidence"]:
                raise ValueError("traffic_changed")
            return service.submit(bundle, request.app.state.config.operator_username)
        return ai_result(action)

    @app.get("/api/ai/recent", dependencies=[Depends(operator)])
    def recent(request: Request):
        return ai_result(lambda: {"items": ai_monitor.recent(ai_service(request))})

    @app.post("/api/incidents/{iid}/ai/authorization", dependencies=[Depends(operator_write)])
    def approve(request: Request, iid: str, body: Approval):
        return ai_result(lambda: ai_policy.approve_snapshot(
            ai_service(request), iid, body.preview_key, request.app.state.config.operator_username, body.approve))
