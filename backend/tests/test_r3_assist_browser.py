"""The hypothetical helper has no action token, action side effect or identity."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from app.team import migration
from scripts.r3_fixture import desk
from soc_browser import run_browser
from team_support import account, session
from test_r3_planning_browser import ALLOWED, COMMON, _trace

SHARE = (
    COMMON
    + r"""
await p.clock.install({time:new Date(cfg.at)});
const initial=await doPlan(0),listBefore=await keys();
const trials=initial.projection.help_today;
assert.deepEqual(trials.map(x=>x.extra),[1,2,3,4]);
assert.deepEqual(trials.map(x=>x.saved),[1,2,3,3]);
assert.equal(initial.projection.today,0);
for(const t of trials){
 assert.equal(t.today,t.extra);
 assert.equal(t.slots.length,t.extra);
 for(const x of t.slots)assert.deepEqual(Object.keys(x).sort(),['page','rank','start']);
}
const helper=p.locator('#assistToday');
assert.ok(!await helper.evaluate(d=>d.open));
await helper.locator('summary').press('Enter');
await text('#assistToday','未查询同事的日程或权限');
assert.equal(await p.inputValue('#assistCount'),'4');
const jump=helper.locator('.helpSlots button');
assert.equal(await jump.count(),4);
assert.deepEqual(await jump.evaluateAll(ns=>ns.map(e=>Number(e.dataset.helpRank))),trials[3].slots.map(s=>s.rank));
await p.selectOption('#assistCount','2');
assert.equal(await jump.count(),2);
await text('#assistToday summary','挽回 2 件');
assert.deepEqual(await keys(),listBefore);
assert.ok((await rpc({step:'unchanged'})).data);
await snap('assistance','#assistToday');
const choice=trials[1].slots[1];
assert.ok(!p.url().includes(choice.page));
await jump.last().press('Enter');
await p.waitForFunction(n=>document.activeElement.closest('article')?.querySelector('.estimateLine')?.dataset.rank===String(n),choice.rank);
assert.equal(await p.locator('#dialog:visible').count(),0);
assert.ok((await rpc({step:'unchanged'})).data);
const current=await doPlan(0);
await helper.locator('summary').click();
const life=Math.min(...current.projection.help_today.map(t=>t.usable_seconds));
assert.ok(life>1&&life<280);
await p.clock.fastForward((life+1)*1000);
await p.waitForFunction(()=>document.querySelectorAll('#assistCount option').length===2);
assert.equal(await jump.count(),2);
assert.equal(await p.inputValue('#assistCount'),'2');
await snap('assistance-expiry','#assistToday');
assert.ok((await rpc({step:'unchanged'})).data);
assert.ok((await rpc({step:'limit'})).data);
await jump.first().press('Enter');
await text('#notice','重新登录');
assert.equal(await p.locator('#assistToday,#assistCount,#list article,#estimateResult button').count(),0);
assert.equal(await p.inputValue('#todaySlots'),'');
assert.ok((await rpc({step:'unchanged'})).data);
assert.deepEqual(await p.evaluate(()=>[sessionStorage.length,localStorage.length,location.hash]),[0,0,'']);
outcome={events,options:trials.length,timely:trials.map(t=>t.saved),located:choice.rank,
 unchanged:true,expired:true,revoked:true};
"""
)


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_assistance_is_read_only_and_expires_by_slot(tmp_path, width):
    team = desk(tmp_path / "exercise")
    before = _trace(team)

    def step(label):
        if label == "unchanged":
            return _trace(team) == before
        assert label == "limit"
        account(session(team, "manager"), "alice", sources=["ssh/east"])
        return True

    result = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        dict(
            width=width,
            at=datetime.fromtimestamp(team.site.now(), timezone.utc).isoformat(),
            proof=team.people["alice"].passphrase,
        ),
        SHARE,
        ALLOWED - {"/api/team/shifts/action"},
        step=step,
        prefix="r3-assistance",
    )
    assert result["timely"] == [1, 2, 3, 3]
    assert result["unchanged"] and result["expired"] and result["revoked"]
    assert _trace(team) == before
    assert team.initial == migration._inputs(team.config, None)
