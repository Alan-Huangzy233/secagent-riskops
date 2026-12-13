"""Real, bounded team switches and job receipts, with two separate owners."""

import pytest

from app.team import migration, shift_state
from app.team.base import transaction
from scripts.soak_r2_hooks import Hooks


def test_reopen_and_settle_without_modifying_the_old_accounts(tmp_path):
    hooks = Hooks(tmp_path)
    expected = dict(
        evidence_switches=1, evidence_replays=1, evidence_mismatches=0,
        reservations=1, settlements=1, receipt_replays=1, duplicate_charges=0,
        charged_microusd=7, expected_microusd=7, unresolved=0,
    )
    for cycle in range(1, 3):
        assert hooks.cycle(cycle) == expected
        with transaction(hooks.t.site) as db:
            case = shift_state.load(db, hooks.t.site, hooks.t.east)
            assert case["version"] == 2 + 3 * cycle
            assert case["recheck"] and case["facts"]["count"] == 4 + cycle
            archive = migration.accounting(db)
            assert archive["reserved_micro"] == 20 and archive["charged_micro"] == 12
        assert hooks._open().budget()["weekly"]["left"] == 50000 - cycle * 7
        with pytest.raises(RuntimeError, match="soak_business_reconciliation"):
            hooks.cycle(cycle)
        assert hooks._open().budget()["weekly"]["all_unsettled"] == 0
