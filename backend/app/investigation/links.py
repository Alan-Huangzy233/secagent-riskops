"""Visible joint revisions for one SSH incident. No cross-store inference by IP."""

from __future__ import annotations

from dataclasses import dataclass
import sqlite3
import time

from ..telemetry.evidence_review import joint_review
from ..telemetry.joint_case_contract import CaseStoreError
from ..telemetry.joint_case_query import JointCaseQuery, WindowLimit
from ..telemetry.joint_config import compile_joint_config
from ..telemetry.joint_reader_io import EvidenceReadError
from ..telemetry.joint_ssh_reader import _peer, _timestamp
from .access import Rejected, catalog, digest

PAGE_SIZE = 6
MAX_PAGES = 4
MAX_SECONDS = 2.0
MAX_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class Position:
    snapshot: str | None = None
    offset: int = 0
    missing: bool = False


def retain(references, item, raw):
    """Use the same timestamp and identity contract as the saved SSH reader."""
    try:
        references.add(
            (
                item["source_id"],
                item["event_id"],
                _timestamp(raw["timestamp"], item["event_ts"]),
                _peer(raw["src_ip"]),
                raw["event_type"],
            )
        )
    except (EvidenceReadError, ValueError, TypeError, KeyError):
        # This record cannot prove a cross-store reference. Keep the original
        # SSH view available and mark a corresponding saved link incomplete.
        return


def _link(viewer, row, detail, facts, family, references):
    projection = detail["projection"]
    observations = projection["timeline"]
    if (
        projection["asset_id"] != row["asset_id"]
        or projection["anchor"]["src_ip"] != row["peer_ip"]
        or not all(viewer.allows(obs["kind"], obs["source_id"]) for obs in observations)
    ):
        raise CaseStoreError("joint_store_corrupt")
    candidates = [
        obs
        for obs in observations
        if obs["kind"] == "ssh"
        and obs["source_id"] in facts["source_ids"]
        and any(
            ref["canonical_incident_id"] in family or ref["incident_id"] in family
            for ref in obs["incident_refs"]
        )
    ]
    if not candidates:
        return None, False
    if not all(
        (
            obs["source_id"],
            obs["event_id"],
            obs["event_ts_us"],
            obs["src_ip"],
            obs["event_type"],
        )
        in references
        for obs in candidates
    ):
        return None, True
    network = [
        dict(
            kind="network",
            event_id=obs["event_id"],
            source_id=obs["source_id"],
            occurred_us=obs["event_ts_us"],
            received=None,
            case_id=row["case_id"],
            revision=row["revision"],
        )
        for obs in observations
        if obs["kind"] == "network"
    ]
    return dict(
        case_id=row["case_id"],
        asset=row["asset_id"],
        revision=row["revision"],
        state=projection["state"],
        evidence=joint_review(detail),
        network=network[:20],
        limited=len(network) > 20,
    ), False


def _scan(query, assets, viewer, facts, family, references, position, until, items):
    filters = dict(
        ip=facts["src_ip"], start=facts["first_seen"], end=facts["last_seen"]
    )
    try:
        with query.investigation(
            filters, assets=assets, until=until, byte_limit=MAX_BYTES
        ) as window:
            for _ in range(MAX_PAGES):
                page, skip = divmod(position.offset, PAGE_SIZE)
                result = window.list_cases(
                    page=page + 1, limit=PAGE_SIZE, snapshot=position.snapshot
                )
                if result["total"] < position.offset:
                    raise CaseStoreError("joint_refresh_required")
                for row in result["items"][skip:]:
                    detail = window.detail(row)
                    link, changed = _link(
                        viewer, row, detail, facts, family, references
                    )
                    window.check()
                    if link:
                        items.append(link)
                    position = Position(
                        result["snapshot"],
                        position.offset + 1,
                        position.missing
                        or changed
                        or not detail["projection"]["timeline_complete"],
                    )
                    if len(items) == PAGE_SIZE:
                        break
                if position.offset == result["total"]:
                    return position, None
                if len(items) == PAGE_SIZE:
                    break
            return position, "window"
    except WindowLimit:
        return position, "budget"
    except CaseStoreError as exc:
        if exc.code == "joint_store_busy":
            return position, "timeout"
        raise


def linked_cases(state, viewer, facts, family, references, cursor, receipt_times):
    until = time.monotonic() + MAX_SECONDS
    if not getattr(state.config, "joint_cases", None):
        if cursor:
            raise Rejected("expired", 409)
        return dict(status="unavailable", items=[])
    try:
        spec = compile_joint_config(state.config)
        assets = {
            m.asset_id
            for m in spec.scope.mappings
            if set(m.ssh_source_ids).intersection(facts["source_ids"])
            and all(viewer.allows("ssh", s) for s in m.ssh_source_ids)
            and all(viewer.allows("network", n.source_id) for n in m.network_bindings)
        }
        if not assets:
            if cursor:
                raise Rejected("expired", 409)
            return dict(status="outside_scope", items=[])
        binding = digest(
            [
                "joint",
                viewer.binding,
                catalog(state.config, viewer),
                spec.scope.sha256,
                spec.catalog_min_seq,
                getattr(state, "evidence_epoch", None),
                facts["incident_id"],
                facts["version"],
                sorted(family),
            ]
        )
        nav = state.soc_navigation
        start, expires = (
            nav.read_private(cursor, binding) if cursor else (Position(), None)
        )
        query = JointCaseQuery(
            spec.database_path, spec.scope, spec.limits, spec.catalog_min_seq
        )
        items = []
        position, reason = _scan(
            query, assets, viewer, facts, set(family), references, start, until, items
        )
        receipt_times(state, items, until)
        if reason:
            result = dict(
                status="incomplete", reason=reason, items=items, action="restart"
            )
            # Never mint a token that cannot make progress on this window.
            if position.offset > start.offset:
                result.update(
                    action="continue", next=nav.save_private(binding, position, expires)
                )
            return result
        if position.missing:
            return dict(
                status="incomplete", items=items, reason="timeline", action="refresh"
            )
        return dict(status="ok" if items else "no_match", items=items)
    except CaseStoreError as exc:
        if exc.code == "joint_refresh_required" or cursor:
            raise Rejected("expired", 409) from None
        return dict(status="unavailable", items=[])
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error):
        return dict(status="unavailable", items=[])
