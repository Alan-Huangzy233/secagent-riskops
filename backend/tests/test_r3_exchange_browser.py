"""A short-lived suggestion cannot reorder, transfer or approve any case."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from app.team import migration
from soc_browser import run_browser
from team_support import account, session
from test_r3_day_exchange import exchange_team
from test_r3_planning_browser import ALLOWED, COMMON, _trace

COMPARE = (
    COMMON
    + r"""
await p.clock.install({time:new Date(cfg.at)});
const projection=await doPlan(2),items=await keys();
assert.equal(items.length,2);
const opt=projection.projection.today_option;
assert.deepEqual(opt.order,[2,1]);
assert.deepEqual([opt.saved,opt.delayed,opt.usable_seconds],[1,1,209]);
assert.deepEqual(projection.items.map(r=>r.estimate.rank),[1,2]);
assert.deepEqual(projection.items.map(r=>r.estimate.category),['in_time','at_risk']);
assert.equal(projection.projection.shortfall.missing,0);
const plan=p.locator('#todayOption');
await plan.locator('summary').press('Enter');
await text('#todayOption','可转按时');
await text('#todayOption','推迟 15 分，仍按时');
assert.deepEqual(await plan.locator('button').evaluateAll(ns=>ns.map(n=>n.dataset.original)),['2','1']);
assert.deepEqual(await keys(),items);
assert.equal((await rpc({step:'unchanged'})).data,true);
await snap('option','#todayOption');
await plan.locator('button').first().press('Enter');
await focus('caseName');
await text('#planDetail','第 2 件');
await text('#planDetail','预计等待中越限');
assert.ok(await p.isVisible('#operations [data-act=accept]'));
assert.ok(!await p.isVisible('#dialog'));
assert.equal((await rpc({step:'unchanged'})).data,true);
await p.press('#back','Enter');
assert.deepEqual(await keys(),items);
// Fast-forward only the offline client to check local expiry (server unchanged).
await p.clock.fastForward(210000);
await text('#todayOption','换序对照已失效');
assert.equal(await plan.locator('button').count(),0);
assert.deepEqual(await keys(),items);
const one=await doPlan(1);
assert.equal(one.projection.today_option,null);
assert.equal(await plan.count(),0);
await doPlan(2);
await plan.locator('summary').click();
assert.equal((await rpc({step:'restrict'})).data,true);
await plan.locator('button').first().press('Enter');
await text('#notice','重新登录');
assert.equal(await p.locator('#list article,#todayOption,#todayAgenda button,#planDetail [data-rank]').count(),0);
assert.equal(await p.inputValue('#todaySlots'),'');
assert.equal(await p.innerText('#identity'),'');
assert.equal(await p.evaluate(()=>location.hash),'');
assert.deepEqual(await p.evaluate(()=>[sessionStorage.length,localStorage.length]),[0,0]);
assert.equal((await rpc({step:'unchanged'})).data,true);
outcome={events,gain:opt.saved,later:opt.delayed,unchanged:true,revoked:true,optionExpired:true};
"""
)


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_personal_deadline_exchange_is_only_a_comparison(tmp_path, width):
    team = exchange_team(tmp_path, duration=1110)
    before = _trace(team)
    inputs = migration._inputs(team.config, team.sample.source.jobs)

    def step(key):
        if key == "unchanged":
            return _trace(team) == before
        assert key == "restrict"
        with session(team, "manager") as boss:
            account(boss, "alice", sources=["ssh/west"])
        return True

    data = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        dict(
            width=width,
            at=datetime.fromtimestamp(team.site.now(), timezone.utc).isoformat(),
            proof=team.people["alice"].passphrase,
        ),
        COMPARE,
        ALLOWED - {"/api/team/shifts/action"},
        step=step,
        prefix="r3-compare-day",
    )
    assert data["gain"] == data["later"] == 1
    assert data["unchanged"] and data["revoked"] and data["optionExpired"]
    assert all(not path.endswith("shifts/action") for _, path, _ in data["requests"])
    assert _trace(team) == before
    assert migration._inputs(team.config, team.sample.source.jobs) == inputs
