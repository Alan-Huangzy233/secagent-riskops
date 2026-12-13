"""Personal planning through a real, isolated Chromium and a synthetic HTTPS origin."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from app.team import audit, migration, shift_state
from app.team.base import transaction
from scripts.r3_fixture import desk
from soc_browser import run_browser
from team_support import account, session

ALLOWED = {"/", "/shifts", "/api/soc/case"} | {
    "/api/team/" + name
    for name in (
        "login",
        "me",
        "plans/list",
        "shifts/list",
        "shifts/groups",
        "shifts/plan",
        "shifts/read",
        "shifts/action",
    )
}

COMMON = r"""
const p=await openBrowser(),events=[];
const url='/api/team/shifts/plan';
const text=async(selector,word)=>p.locator(selector).filter({hasText:word}).first().waitFor();
const focus=async id=>p.waitForFunction(id=>document.activeElement.id===id,id);
const firstPage=async()=>p.waitForSelector('#list [data-rank="1"]:visible');
const getRow=rank=>p.locator('#list article').filter({has:p.locator('[data-rank="'+rank+'"]')});
const keys=async()=>p.locator('#list article').evaluateAll(ns=>ns.map(n=>n.dataset.case));
const snap=async(label,root)=>{
 await checkWidth(p,label);
 const target=p.locator(root);
 await target.evaluate(e=>e.scrollIntoView({block:'start'}));
 const dest=process.env.RISKOPS_BROWSER_ARTIFACTS;
 if(dest)await p.screenshot({path:path.join(dest,'r3-'+label+'-'+cfg.width+'.png'),animations:'disabled'});
};
async function login(){
 await p.goto(origin+'/');
 await p.fill('#user','alice');await p.fill('#pass',cfg.proof);
 await p.press('#pass','Enter');await p.click('#shifts');
 await p.waitForSelector('#openEstimate:visible');
}
async function doPlan(n){
 if(!await p.isVisible('#planPanel')){
  await p.press('#openEstimate','Enter');await focus('todaySlots');
  assert.equal(await p.inputValue('#todaySlots'),'');
  assert.equal(await p.locator('#capacityForm').evaluate(f=>f.checkValidity()),false);
 }
 await p.selectOption('#todaySlots',String(n));
 const ready=p.waitForResponse(r=>r.url().endsWith(url));
 await p.press('#estimate','Enter');
 const response=await ready;
 assert.equal(response.status(),200);
 const request=response.request();
 assert.equal(request.method(),'POST');
 assert.ok(!request.url().includes('?'));
 assert.equal((await response.allHeaders())['cache-control'],'no-store');
 assert.deepEqual(Object.keys(request.postDataJSON()).sort(),['cursor','day_utc','filters','remaining_today']);
 const doc=await response.json();
 await focus('estimateResult');await firstPage();
 assert.equal(doc.projection.remaining_today,n);
 assert.equal(await p.locator('#export:visible,#splitGroups:visible').count(),0);
 assert.ok(!p.url().includes(doc.here)&&!p.url().includes('remaining'));
 assert.deepEqual(await p.evaluate(()=>[sessionStorage.length,localStorage.length]),[0,0]);
 events.push(['estimate',n,doc.projection.visible,doc.projection.eligible]);
 return doc;
}
await login();
"""

WORKFLOW = (
    COMMON
    + r"""
assert.ok(await p.isVisible('#splitGroups'));
const baseline=await keys();
assert.equal(baseline.length,20);
const original=await doPlan(4);
const a=original.projection;
assert.deepEqual([a.visible,a.eligible,a.today,a.newly_in_time],[27,25,4,3]);
assert.deepEqual(a.categories,{expired:0,too_late:1,at_risk:21,in_time:3,unknown:0});
assert.equal(a.shortfall.considered,24);
assert.equal(a.shortfall.missing,21);
assert.equal(a.shortfall.peak.required-a.shortfall.peak.available,21);
assert.ok(a.shortfall.target_rank>=4);
assert.ok(!p.url().includes(a.shortfall.target_page));
await text('#shortage','至少缺 21 个');
assert.equal(original.groups.length,20);
assert.ok(original.groups.every(g=>g.total===1));
const initial=await keys();
assert.deepEqual(initial,original.items.map(t=>t.incident_id));
await snap('schedule',cfg.width===1440?'#tabs':'#planPanel');
assert.equal(await p.locator('#todayAgenda button').count(),4);
await p.press('#locateShortage','Enter');
await p.waitForFunction(rank=>document.activeElement.closest('article')?.querySelector('.estimateLine')?.dataset.rank===String(rank),a.shortfall.target_rank);
const pressureRow=getRow(a.shortfall.target_rank);
assert.equal(await pressureRow.locator('.estimateLine').getAttribute('data-kind'),'at_risk');
assert.ok(!await p.isVisible('#record'));
await p.press('#todayAgenda [data-slot="2"]','Enter');await text('#planDetail','第 2 件');
assert.ok((await p.innerText('#facts')).includes(initial[1]));
await p.press('#back','Enter');
await p.locator('#estimateNav').getByText('定位等待中可能越限的案件').press('Enter');
await p.waitForFunction(()=>document.activeElement.closest('article')?.querySelector('[data-rank]')?.dataset.rank==='4');
await snap('risk','#list article:has([data-rank="4"])');
await p.locator('#estimateNav').getByText('查看未排入的案件').click();
await p.waitForFunction(()=>document.activeElement.closest('article')?.querySelector('.excluded'));
const more=await keys();
assert.equal(more.length,7);assert.equal(new Set(initial.concat(more)).size,27);
assert.equal(await p.locator('#list .estimateLine.excluded').count(),2);
await text('#list','等待对方处理');await text('#list','当前无可用操作');
await snap('retained','#list article:has(.excluded) >> nth=0');
await p.locator('#pageNav').getByText('上一页').click();
await focus('heading');await firstPage();
const last=getRow(20);
await last.locator('.open').press('Enter');
await text('#planDetail','第 20 件');await focus('caseName');
assert.equal(await p.locator('#observations li').count(),4);
assert.equal(await p.locator('#list [aria-current=true]').count(),1);
await p.press('#nextTask','Enter');
await text('#planDetail','第 21 件');await focus('caseName');
assert.equal(await p.locator('#observations li').count(),4);
assert.equal(await p.getAttribute('#record','data-version'),'1');
assert.ok((await p.innerText('#facts')).includes(more[0]));
await snap('next','#overview');
await p.press('#back','Enter');
assert.ok(await getRow(21).locator('.open').evaluate(b=>document.activeElement===b));
events.push(['pageBoundary',20,21]);
await p.locator('#todayAgenda').getByText('返回今日时段').click();
await firstPage();await p.waitForFunction(()=>document.activeElement.dataset.slot==='1');
const zero=await doPlan(0);
assert.equal(zero.projection.today,0);
assert.equal(zero.projection.shortfall.missing,24);
await text('#shortage','至少缺 24 个');
assert.equal(await p.locator('#todayAgenda button').count(),0);
await text('#todayAgenda','没有剩余名额');
assert.equal(zero.items[0].estimate.start,(a.day_utc+1)*86400+21600);
await snap('no-slots','#planPanel');
const again=await doPlan(2);
assert.deepEqual(await keys(),initial);
assert.equal(again.projection.today,2);
assert.equal((await rpc({step:'unchanged'})).data,true);
await getRow(1).locator('.open').press('Enter');await focus('caseName');
await p.click('#operations [data-act=claim]');
assert.equal(await p.locator('#proof').inputValue(),'');
await p.fill('#reason','逐件核对本班合成记录');await p.fill('#proof',cfg.proof);
dropActionReceipt=true;await p.click('#confirmAction');
await text('#err','原请求号');
await p.fill('#proof',cfg.proof);await p.click('#confirmAction');
await text('#notice','旧估算已清除');
await p.waitForSelector('#record[data-version="2"]:visible');
assert.equal(await p.inputValue('#todaySlots'),'');
assert.equal(await p.locator('.estimateLine').count(),0);
assert.ok(!await p.isVisible('#planPanel'));
assert.ok(await p.isVisible('#export')||cfg.width<970);
await p.click('#back');
assert.ok(await p.isVisible('#splitGroups'));
events.push(['claim',1,2,'replay']);
await doPlan(1);
const sensitive=await keys();
assert.equal((await rpc({step:'limit'})).data,true);
await p.click('#estimate');await text('#notice','重新登录');
assert.equal(await p.locator('#list article,.estimateLine,#estimateNumbers,#shortage').count(),0);
assert.equal(await p.inputValue('#todaySlots'),'');
assert.equal(await p.innerText('#identity'),'');
assert.equal(await p.getAttribute('#investigate','href'),null);
assert.ok(!await p.isVisible('#openEstimate'));
assert.ok(!sensitive.some(k=>p.url().includes(k)));
await snap('cleared','main');
await login();const restricted=await doPlan(2);
assert.equal(restricted.counts.all,14);
assert.ok(restricted.projection.shortfall.considered<=14);
assert.ok(!(await p.innerText('#shortage')).includes('至少缺 21 个'));
assert.ok(restricted.items.every(i=>i.sources.length===1&&i.sources[0]==='ssh/east'));
assert.ok(!(await p.innerText('body')).includes('ssh/west'));
await p.click('#leaveEstimate');await focus('openEstimate');
assert.equal(await p.locator('.estimateLine').count(),0);
assert.ok(await p.isVisible('#splitGroups'));
events.push(['restricted',14]);
outcome={events,kept:initial.length+more.length,unplanned:2,confirmed:1,approvalBypass:false};
"""
)

BASIC = (
    COMMON
    + r"""
assert.ok(!await p.isVisible('#splitGroups'));
await doPlan(3);
await p.locator('#pageNav').getByText('下一页').click();await focus('heading');
await getRow(21).locator('.open').press('Enter');await text('#planDetail','第 21 件');
assert.ok(!await p.isVisible('#reading'));
await p.click('#back');
await p.click('#leaveEstimate');await focus('openEstimate');
await p.click('[data-tab=incoming]');
await text('#heading','待我接班');
const handoff=await doPlan(1);
assert.equal(handoff.items.length,1);
assert.equal(handoff.projection.shortfall.considered,0);
assert.equal(await p.locator('#locateShortage').count(),0);
await text('#shortage','无法估算名额缺口');
assert.equal(handoff.items[0].estimate.category,'too_late');
assert.equal((await rpc({step:'offer-expiry'})).data,true);
await p.click('#todayAgenda [data-slot="1"]');
await text('#notice','交接状态或时限已变化');
assert.equal(await p.locator('.estimateLine,#list article').count(),0);
await p.click('#refresh');await p.waitForSelector('#openEstimate:visible');
await p.click('[data-tab=open]');await text('#heading','待处理');
await p.selectOption('#source','ssh/west');
await p.locator('#filters [type=submit]').click();await p.waitForFunction(()=>document.querySelector('#heading').textContent.includes('14 件'));
const narrow=await doPlan(2);
assert.equal(narrow.projection.visible,14);
assert.ok(narrow.items.every(r=>r.sources[0]==='ssh/west'));
const all=await keys();
await p.evaluate(()=>window.dispatchEvent(new Event('offline')));
await text('#notice','连接已断开');
assert.equal(await p.locator('.estimateLine,#estimateNumbers,#list article').count(),0);
assert.equal(await p.inputValue('#todaySlots'),'');
await p.click('#refresh');await p.waitForSelector('#openEstimate:visible');
await doPlan(2);
assert.equal((await rpc({step:'advance'})).data,true);
await p.locator('#estimateNav').getByText('定位等待中可能越限的案件').click();
await text('#notice','快照已失效');
assert.equal(await p.locator('.estimateLine,#list article').count(),0);
assert.ok(!(await p.isVisible('#planPanel')));
assert.equal((await rpc({step:'unchanged'})).data,true);
outcome={events,offlineCleared:true,expired:true,offerRechecked:true,narrow:all.length};
"""
)


def _trace(t):
    with transaction(t.site) as db:
        return (
            {r["id"]: r["version"] for r in shift_state.rows(db, t.site)},
            [
                e
                for e in audit.export(db, t.site)
                if e["event_type"].startswith("shift.")
            ],
            db.execute("select count(*) from team_shift_receipts").fetchone()[0],
        )


def observe(tmp_path, width, guided=True):
    t = desk(tmp_path / "exercise", guided=guided)
    initial = _trace(t)

    def step(key):
        if key == "unchanged":
            return _trace(t) == initial
        if key == "offer-expiry":
            t.tick.value += 90
            return True
        if key == "advance":
            t.tick.value += 301
            return True
        assert key == "limit"
        account(session(t, "manager"), "alice", sources=["ssh/east"])
        return True

    data = run_browser(
        TestClient(t.app, base_url=t.site.origin),
        dict(
            width=width,
            at=datetime.fromtimestamp(t.site.now(), timezone.utc).isoformat(),
            proof=t.people["alice"].passphrase,
        ),
        WORKFLOW if guided else BASIC,
        ALLOWED,
        step=step,
        prefix="r3-hours" if guided else "r3-calendar-basic",
    )
    versions, events, receipts = _trace(t)
    assert set(versions) == set(initial[0])
    changes = [k for k in versions if versions[k] != initial[0][k]]
    assert (
        len(changes)
        == receipts - initial[2]
        == len(events) - len(initial[1])
        == int(guided)
    )
    if guided:
        assert events[-1]["event_type"] == "shift.claim"
        assert versions[changes[0]] == 2
    assert t.initial == migration._inputs(t.config, None)
    return data


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_personal_projection_page_boundary_and_revocation(tmp_path, width):
    data = observe(tmp_path, width)
    assert data["kept"] == 27 and data["unplanned"] == 2 and data["confirmed"] == 1
    assert sum(path.endswith("shifts/action") for _, path, _ in data["requests"]) == 2


def test_ungrouped_planning_filters_offline_and_clock_expiry(tmp_path):
    data = observe(tmp_path, 320, guided=False)
    assert data["expired"] and data["offlineCleared"] and data["narrow"] == 14
    assert data["offerRechecked"]
    assert all(not path.endswith("shifts/action") for _, path, _ in data["requests"])
