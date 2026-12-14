"""Opt-in triage with manual review, scheduled summaries and guarded SSH closure.

No environment configuration means no worker, files, credentials or model calls.
Offline and recorded modes never instantiate a network client.
"""
from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import threading
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..agents import triage_evidence
from ..agents.model_triage import BudgetExceeded, RecordedTriage, TriageCall
from ..agents.triage_api import APIConfig, APIError, APITriage, read_key
from ..agents.triage_budget import CallUncertain
from . import ai_connections, ai_monitor, ai_policy, traffic_review
from .ai_jobs import Jobs, Ledger, InvalidAnalysisReceipt
from .ai_weekly import WeeklyPolicy
from .model_updates import ModelUpdates
from .ai_summary import Aliases, VERSION, build, canonical, inventory


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)
    mode: Literal["offline", "recorded", "api"] = "offline"
    database_path: Path
    context_file: Path | None = None
    profile_path: Path | None = None
    recording_path: Path | None = None
    keys_file: Path | None = None
    allow_external: bool = Field(default=False, strict=True)
    approved_summary_version: Literal[1] | None = None
    total_budget_usd: Decimal = Field(default=Decimal(0), ge=0, le=1000)
    daily_budget_usd: Decimal = Field(default=Decimal(0), ge=0, le=1000)
    budget_period: Literal["lifetime", "monthly"] = "lifetime"
    weekly: WeeklyPolicy | None = None
    approved_traffic_version: Literal["traffic-v1"] | None = None
    model_profiles: tuple[APIConfig, ...] = Field(default=(), max_length=16)
    manage_openai_key: bool = Field(default=False, strict=True)
    background_analysis: bool = Field(default=False, strict=True)
    auto_resolve: bool = Field(default=False, strict=True)
    auto_daily_limit: int = Field(default=10, strict=True, ge=1, le=100)
    http_paths: tuple[str, ...] = Field(default=(), max_length=50)
    max_events: int = Field(default=40, strict=True, ge=1, le=40)
    queue_limit: int = Field(default=100, strict=True, ge=1, le=1000)
    lease_seconds: int = Field(default=300, strict=True, ge=240, le=600)
    max_attempts: int = Field(default=2, strict=True, ge=1, le=3)

    @field_validator("approved_summary_version", mode="before")
    @classmethod
    def explicit_version(cls, value):
        if value is not None and type(value) is not int:
            raise ValueError("invalid_summary_version")
        return value

    @model_validator(mode="after")
    def valid(self):
        paths = [self.database_path, self.context_file, self.profile_path, self.recording_path, self.keys_file]
        supplied = [p.resolve() for p in paths if p is not None]
        if any(p is not None and not p.is_absolute() for p in paths) or len(set(supplied)) != len(supplied):
            raise ValueError("analysis paths must be absolute and distinct")
        if any(not p.startswith("/") or len(p) > 2048 or "?" in p or "#" in p for p in self.http_paths):
            raise ValueError("approved HTTP paths must be bounded exact paths without query or fragment")
        if self.mode != "offline" and self.profile_path is None:
            raise ValueError("a model profile is required")
        if self.mode == "recorded" and self.recording_path is None:
            raise ValueError("a recording is required")
        if self.mode == "api" and (not self.allow_external or self.approved_summary_version != VERSION
                                  or self.keys_file is None or not 0 < self.daily_budget_usd <= self.total_budget_usd):
            raise ValueError("API mode requires explicit field approval, keys and positive total/daily budgets")
        if self.model_profiles and not self.manage_openai_key:
            raise ValueError("model choice requires managed credentials")
        if self.background_analysis and not self.approved_traffic_version:
            raise ValueError("background traffic analysis requires summary approval")
        if self.mode != "api" and (self.background_analysis or self.manage_openai_key or self.auto_resolve):
            raise ValueError("automation requires API mode")
        if self.mode != "api" and (self.allow_external or self.weekly is not None):
            raise ValueError("offline modes cannot allow external calls")
        return self


def _ceiling(amount):
    # Decimal multiplication at the default precision can round a cap up.
    if amount < Decimal("0.000001"):
        raise ValueError("analysis budget below one micro-USD")
    numerator, denominator = amount.as_integer_ratio()
    return numerator * 1_000_000 // denominator


class _ScheduledSkip(Exception):
    """The job's original evidence or authority to spend has expired."""


def _restore_paid(record):
    """Validate the persisted envelope separately from the model's proposal."""
    try:
        call = TriageCall.from_record(record)
        if (not isinstance(call.metadata, dict)
                or not isinstance(call.metadata.get("evidence_validation"), dict)
                or "proposal" not in call.metadata["evidence_validation"]
                or not all(type(record[k]) is list and all(isinstance(v, str) for v in record[k])
                           for k in ("attack_techniques", "evidence_ids"))
                or not all(isinstance(v, str) for v in (call.model, call.verdict, call.confidence,
                                                        call.rationale, call.stop_reason))
                or not all(type(v) is int and v >= 0 for v in (
                    call.input_tokens, call.output_tokens, call.cache_read_input_tokens,
                    call.cache_creation_input_tokens))
                or not all(type(v) in (int, float) and math.isfinite(v) and v >= 0
                           for v in (call.usd, call.latency_seconds))):
            raise ValueError
        json.dumps(record, ensure_ascii=False, allow_nan=False).encode()
        return call
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
        raise InvalidAnalysisReceipt() from None


class Service:
    def __init__(self, telemetry, settings: Settings | None = None, *, provider=None, clock=None, error=None, transport=None):
        self.telemetry, self.settings, self.provider, self.error = telemetry, settings, provider, error
        self.transport = transport
        self.key_rejected = self.payments_paused = False
        self.profile_gate = ai_policy.ProfileGate()
        self.has_managed_key = False
        self.profiles = {}
        self.model_updates = None
        self.selections = {}
        self.configured_keys = frozenset()
        self.rejected_providers = set()
        self.map_state = None
        self.stop = threading.Event()
        self.thread = None
        self.jobs = self.profile = None
        if settings is None:
            return
        settings = self.settings = Settings.model_validate(settings.model_dump())
        if settings.weekly and settings.weekly.approval:
            # Never bootstrap a new live pool or allow aliasing an existing one.
            path = settings.database_path
            if (not path.is_file() or path.resolve() != path or path.stat().st_nlink != 1
                    or not path.stat().st_size or provider is not None or transport is not None):
                raise ValueError("weekly_owner_required")
        if settings.database_path.resolve() == Path(telemetry.path).resolve():
            raise ValueError("analysis queue must use a separate database")
        self.profile = APIConfig.load(settings.profile_path) if settings.profile_path else None
        inventory(settings.context_file)  # Validate private context before enabling the feature.
        self.jobs = Jobs(settings.database_path, **({"clock": clock} if clock else {}))
        if settings.auto_resolve or settings.manage_openai_key or settings.background_analysis:
            if (self.profile.provider != "openai" or self.profile.api_format != "openai-responses"
                    or self.profile.endpoint != ai_policy.OPENAI_ENDPOINT):
                raise ValueError("automation requires a direct OpenAI Responses profile")
        if settings.manage_openai_key:
            self.default_model = self.profile.model
            if self.profile.key_name != ai_connections.KEY_FIELDS["openai"]:
                raise ValueError("invalid managed key field")
            for candidate in (self.profile, *settings.model_profiles):
                if (candidate.provider != "openai" or candidate.api_format != "openai-responses"
                        or candidate.endpoint != ai_policy.OPENAI_ENDPOINT or candidate.key_name != self.profile.key_name
                        or candidate.model in self.profiles):
                    raise ValueError("invalid managed profile")
                self.profiles[candidate.model] = candidate
            self.profile = ai_policy.load_selection(self)
            self.model_updates = ModelUpdates(self)
            with self.jobs.connection() as db:
                self.payments_paused = bool(db.execute("SELECT 1 FROM ai_meta WHERE name='payments_paused'").fetchone())
        self.aliases = Aliases(self.jobs.secret())
        self.bind_profile(self.profile)
        if settings.mode == "api":
            self.jobs.set_budget(_ceiling(settings.total_budget_usd), _ceiling(settings.daily_budget_usd),
                                 monthly=settings.budget_period == "monthly", weekly=settings.weekly)
            ai_policy.verify_approval_key(self)

    def bind_profile(self, profile):
        self.profile = profile
        settings = self.settings
        # Only the selected profile affects the request and the preview.
        excluded = {"model_profiles"} if settings.weekly else {"model_profiles", "weekly"}
        material = {"settings": settings.model_dump(mode="json", exclude=excluded),
                    "profile": self.profile.model_dump(mode="json") if self.profile else None,
                    "summary_version": VERSION, "dossier_version": triage_evidence.VERSION,
                    "validator_version": triage_evidence.VALIDATOR_VERSION,
                    "system_sha256": hashlib.sha256(triage_evidence.SYSTEM.encode()).hexdigest()}
        if settings.approved_traffic_version:
            material["traffic"] = [traffic_review.VALIDATOR_VERSION, traffic_review.SYSTEM, traffic_review.SCHEMA]
        self.config_sha = hashlib.sha256(canonical(material).encode()).hexdigest()

    @classmethod
    def from_environment(cls, telemetry):
        path = os.environ.get("RISKOPS_AI_CONFIG")
        if not path:
            return cls(telemetry)
        try:
            p = Path(path)
            if not p.is_absolute() or p.stat().st_mode & 0o077 or p.stat().st_size > 64 * 1024:
                raise ValueError
            return cls(telemetry, Settings.model_validate_json(p.read_bytes()))
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            # Collection and manual handling remain available if optional AI is misconfigured.
            return cls(telemetry, error="analysis_configuration_unavailable")

    @property
    def enabled(self):
        return self.settings is not None

    @ai_policy.bound_profile
    def status(self):
        api = self.enabled and self.settings.mode == "api"
        ready = ai_policy.credential_ready(self) if api else ai_policy.key_ready(self)
        if api:
            try:
                money, blockers = ai_policy.admission(self)
                money = ai_policy.visible_budget(money, blockers)
            except (ValueError, sqlite3.Error, OSError, KeyError, OverflowError):
                money, blockers = None, ["unavailable"]
        else:
            money, blockers = self.jobs.budget() if self.jobs else None, []
        allowed = bool(api and not blockers)
        return {"enabled": self.enabled,
                "provider": self.profile.provider if self.profile else None,
                "providers": ai_connections.choices(self, ready),
                "model_auto_update": bool(self.model_updates and self.model_updates.enabled),
                "models": [dict(model=p.model, input_usd=float(p.prices.input), output_usd=float(p.prices.output))
                           for p in self.profiles.values()],
                "key_managed": bool(self.enabled and self.settings.manage_openai_key),
                "key_ready": ready, "key_rejected": self.key_rejected,
                "payments_paused": self.payments_paused or bool(money and money.get("paused")),
                "traffic_enabled": bool(self.enabled and (self.settings.mode != "api" or self.settings.approved_traffic_version)),
                "background_analysis": bool(self.enabled and self.settings.background_analysis),
                "auto_resolve": bool(self.enabled and self.settings.auto_resolve),
                "auto_daily_limit": self.settings.auto_daily_limit if self.enabled else 0, "mode": self.settings.mode if self.enabled else "disabled",
                "model": self.profile.model if self.profile else ("offline-review" if self.enabled else None),
                "external_calls": allowed, "blockers": blockers,
                "reservation_micro": self.profile.reservation() if api and money and money["weekly"]["known"] else None,
                "paid_available": allowed and not money["weekly"]["simulation"],
                "summary_version": VERSION, "error": self.error,
                "budget": money}

    def _require(self):
        if not self.enabled:
            raise ValueError("manual AI analysis is not configured")

    @ai_policy.bound_profile
    def _bundle(self, incident_id, *, snapshot=None):
        self._require()
        snapshot = snapshot or self.telemetry.ai_snapshot(incident_id, self.settings.max_events)
        if snapshot is None:
            raise KeyError("incident not found")
        context, context_sha = inventory(self.settings.context_file)
        approval = None
        if self.settings.auto_resolve:
            with self.jobs.connection() as db:
                approval = ai_policy.approval_record(self, snapshot, db)
            if approval:
                context.append(approval)
        bundle = build(snapshot, self.aliases, context, context_sha, http_paths=self.settings.http_paths)
        bundle["meta"].update(execution_mode=self.settings.mode,
                              provider=self.profile.provider if self.profile else None,
                              model=self.profile.model if self.profile else "offline-review")
        if self.settings.auto_resolve:
            bundle["meta"]["authorization_expires"] = approval["valid_until"] if approval else None
        bundle["incident_id"] = snapshot["incident_id"]
        bundle["related_incident_ids"] = snapshot["related_incident_ids"]
        bundle["preview_key"] = hashlib.sha256(canonical([bundle["case"], self.config_sha]).encode()).hexdigest()
        return bundle

    def preview(self, incident_id):
        bundle = self._bundle(incident_id)
        return {**bundle, "execution": self.status(),
                "history": [self.job(jid, current=bundle) for jid in self.jobs.history(bundle["related_incident_ids"])]}

    def request_sha(self, case):
        return self.profile.fingerprint(case) if self.profile else hashlib.sha256(
            canonical(["offline-review-v1", self.config_sha, case]).encode()).hexdigest()

    @ai_policy.bound_profile
    def enqueue(self, incident_id, preview_key, actor):
        bundle = self._bundle(incident_id)
        if preview_key != bundle["preview_key"]:
            raise ValueError("evidence or configuration changed; preview again")
        return self.submit(bundle, actor)

    @ai_policy.bound_profile
    def submit(self, bundle, actor):
        if self.settings.mode == "api":
            _, blocked = ai_policy.admission(self)
            if blocked:
                # Retain the legacy local daily/total-denial job for inspection.
                # No live worker or unknown week may enter this compatibility path.
                local_denial = (self.settings.weekly and self.settings.weekly.scope == "synthetic"
                                and "insufficient_budget" in blocked
                                and set(blocked) <= {"insufficient_budget", "simulation_only", "credentials_unavailable"})
                if not local_denial:
                    raise ValueError(blocked[0])
        if not ai_policy.key_ready(self) or self.payments_paused:
            raise ValueError("key_required")
        if bundle["preview_key"] != hashlib.sha256(canonical([bundle["case"], self.config_sha]).encode()).hexdigest():
            raise ValueError("stale_submission")
        job_id = self.jobs.enqueue(bundle["incident_id"], bundle, self.config_sha,
                                   self.request_sha(bundle["case"]), actor, queue_limit=self.settings.queue_limit)
        return self.job(job_id, current=bundle)

    def job(self, job_id, *, current=None):
        self._require()
        job = self.jobs.get(job_id)
        if job is None:
            raise KeyError("analysis job not found")
        if job["case"].get("kind") == "traffic_review":
            # Historical aggregate reports describe a fixed, labelled time slot.
            job["stale"] = job["config_sha"] != self.config_sha or job["state"] == "stale"
            job["execution_mode"] = job["local"]["meta"]["execution_mode"]
            return job
        if current is None:
            try:
                current = self._bundle(job["incident_id"])
            except (KeyError, ValueError, OSError):
                current = None
        if self.settings.auto_resolve:
            job["resolution"] = self.telemetry.ai_resolution_status(job["incident_id"])
        job["stale"] = current is None or current["preview_key"] != job["cache_key"]
        job["execution_mode"] = job["local"]["meta"]["execution_mode"]
        return job

    def feedback(self, job_id, verdict, note, actor):
        self._require()
        self.jobs.feedback(job_id, verdict, note, actor)
        return self.job(job_id)

    def _offline_call(self, case, fingerprint):
        proposal = {"verdict": "abstain", "confidence": "low",
                    "rationale": "Offline workflow check only; no model was called. Human review is required.",
                    "evidence_ids": [], "attack_techniques": [], "revision": case["revision"],
                    "dismissal_basis": "none", "claims": []}
        validator = triage_evidence
        if case["kind"] == "traffic_review":
            proposal.pop("attack_techniques")
            proposal.pop("dismissal_basis")
            proposal.pop("claims")
            proposal["focus"] = "insufficient_evidence"
            validator = traffic_review
        verdict, details = validator.validate(canonical(proposal), case)
        return TriageCall(
            incident_id=case["incident_id"], prompt_sha256=fingerprint,
            verdict=verdict["verdict"], confidence=verdict["confidence"], rationale=verdict["rationale"],
            evidence_ids=(), attack_techniques=(), model="offline-review", stop_reason="offline",
            input_tokens=0, output_tokens=0, cache_creation_input_tokens=0, cache_read_input_tokens=0,
            usd=0.0, latency_seconds=0.0, metadata={"evidence_validation": details, "offline": True})

    def _checked(self, call, case, fingerprint, mode):
        if call.incident_id != case["incident_id"] or call.prompt_sha256 != fingerprint:
            raise ValueError("result does not match the requested dossier")
        proposal = (call.metadata or {}).get("evidence_validation", {}).get("proposal")
        validator = traffic_review if case["kind"] == "traffic_review" else triage_evidence
        verdict, details = validator.validate(canonical(proposal), case)
        code = details["reasons"][0]["code"] if details["reasons"] else "valid"
        checked = replace(call, verdict=verdict["verdict"], confidence=verdict["confidence"],
                          rationale=verdict["rationale"], evidence_ids=tuple(verdict["evidence_ids"]),
                          attack_techniques=tuple(verdict["attack_techniques"]),
                          metadata={**(call.metadata or {}), "evidence_validation": details, "validation": code,
                                    "execution_mode": mode,
                                    "additional_usd": call.usd if mode == "api" else 0.0})
        if len(canonical(checked.to_record()).encode()) > 256 * 1024:
            raise ValueError("analysis record exceeds limit")
        return checked

    def _scheduled_ssh(self, job):
        now = self.jobs.clock()
        if (not self.settings.background_analysis or not 0 <= now - job["created"] <= 900
                or self.payments_paused or not ai_policy.key_ready(self)):
            raise _ScheduledSkip
        with self.jobs.connection() as db:
            if db.execute("SELECT 1 FROM ai_meta WHERE name IN ('payments_paused','credential_rejected')").fetchone():
                raise _ScheduledSkip
        _, blocked = ai_policy.admission(self)
        if blocked:
            raise BudgetExceeded(blocked[0])
        iid = job["incident_id"]
        snapshot = self.telemetry.scheduled_ai_snapshot(iid, now, self.settings.max_events)
        if not snapshot:
            raise _ScheduledSkip
        bundle = self._bundle(iid, snapshot=snapshot)
        if bundle["preview_key"] != job["cache_key"] or bundle["case"]["evidence_status"] != "complete":
            raise _ScheduledSkip
        return bundle

    @ai_policy.bound_profile
    def run_once(self):
        if not self.enabled:
            return False
        job = self.jobs.claim(lease_seconds=self.settings.lease_seconds, max_attempts=self.settings.max_attempts,
                              recover_only=self.payments_paused or not ai_policy.key_ready(self)
                              or (self.settings.mode == "api" and self.settings.weekly is None))
        if job is None:
            return False
        key = None
        case = json.loads(job["dossier_json"])
        try:
            cached = self.jobs.cached_call(job)
            guard = None
            if cached is None:
                if job["actor"] == "scheduler:ssh":
                    current = self._scheduled_ssh(job)

                    def guard():
                        self._scheduled_ssh(job)
                elif case.get("kind") == "traffic_review":
                    scope = json.loads(job["local_json"])["meta"]["scope"]
                    current = ai_monitor.traffic_bundle(self, queued=True, **scope)
                else:
                    current = self._bundle(job["incident_id"])
                if (current["case"] != case or current["preview_key"] != job["cache_key"]
                        or job["config_sha"] != self.config_sha or self.request_sha(case) != job["request_sha"]):
                    self.jobs.finish(job, "stale", error="evidence_or_configuration_changed")
                    return True
            if cached is None and self.settings.mode == "api":
                _, blocked = ai_policy.admission(self)
                if blocked:
                    raise BudgetExceeded(blocked[0])
            ledger = Ledger(self.jobs, job, before_reserve=guard, service=self)
            if cached is not None:
                call = _restore_paid(cached)
            elif self.provider is not None:
                call = self.provider(case, job, ledger)
            elif self.settings.mode == "offline":
                call = self._offline_call(case, job["request_sha"])
            elif self.settings.mode == "recorded":
                call = RecordedTriage(self.settings.recording_path).lookup(case, request_sha256=job["request_sha"])
                if call is None:
                    self.jobs.finish(job, "review", error="recording_missing")
                    return True
            else:
                key = read_key(self.settings.keys_file, self.profile.key_name)
                call = APITriage(self.profile, key, ledger=ledger, tape=Path(job["run_id"]),
                                 transport=self.transport).triage(case)
            try:
                call = self._checked(call, case, job["request_sha"], json.loads(job["local_json"])["meta"]["execution_mode"])
                if cached is not None:
                    call = replace(call, metadata={**call.metadata, "recovered": True, "additional_usd": 0.0})
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
                self.jobs.finish(job, "review", error="invalid_analysis_record")
                return True
            state = "review" if call.verdict == "abstain" else "complete"
            self.jobs.finish(job, state, record=call.to_record())
            if cached is None and self.settings.auto_resolve and case["kind"] == "ssh" and state == "complete":
                # The paid job is already durable. Never re-submit to handle
                # a policy failure, a changed dossier or a local write error.
                try:
                    outcome = ai_policy.decision(self, job, case, call)
                except Exception:
                    outcome = "policy_unavailable"
                with self.jobs.connection(write=True) as db:
                    self.jobs._audit(db, job["id"], "resolution_policy", outcome=outcome)
        except _ScheduledSkip:
            self.jobs.finish(job, "stale", error="scheduled_not_eligible")
        except InvalidAnalysisReceipt:
            # Preserve the settled row, attempt and charge. Only this job is terminal.
            self.jobs.finish(job, "review", error="invalid_analysis_record")
        except BudgetExceeded as exc:
            self.jobs.finish(job, "budget_exhausted", error=ai_policy.skip_reason(exc))
        except (APIError, CallUncertain) as exc:
            if str(exc) in ("http_401", "http_403"):
                ai_policy.reject_key(self, key)
            self.jobs.finish(job, "uncertain", error="provider_outcome_unknown")
        except KeyError:
            self.jobs.finish(job, "stale", error="incident_no_longer_available")
        except Exception:
            # No raw log, key, remote body or exception text enters user-facing errors.
            self.jobs.retry_unsubmitted(job, max_attempts=self.settings.max_attempts)
        return True

    def start(self):
        if not self.enabled or self.thread:
            return
        def work():
            check_at = 0
            while not self.stop.is_set():
                try:
                    busy = self.run_once()
                    if self.settings.background_analysis and not busy and time.monotonic() >= check_at:
                        check_at = time.monotonic() + 30
                        ai_monitor.scheduled(self)
                except Exception:
                    busy = False
                self.stop.wait(0.1 if busy else 1.0)
        self.thread = threading.Thread(target=work, name="manual-ai-triage", daemon=True)
        self.thread.start()
        if self.model_updates:
            self.model_updates.start()

    def close(self):
        self.stop.set()
        if self.model_updates:
            self.model_updates.close()
        if self.thread:
            self.thread.join(timeout=5)
