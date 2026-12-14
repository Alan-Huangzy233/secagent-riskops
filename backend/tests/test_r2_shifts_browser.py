"""Three viewports, separate browser storage, a real switch and an account downgrade."""

from datetime import timedelta
import json

from fastapi.testclient import TestClient
import pytest

from app.team import audit, generations, migration, shift_state
from app.team.base import transaction
from scripts.r2_fixture import START, late_config, shift_team
from soc_browser import run_browser
from team_support import account, session

SCRIPT = r"""
const users={},events=[];
const row=key=>'[data-open="'+key+'"]';
const tab=key=>'[data-tab="'+key+'"]';
const act=key=>'#operations [data-act="'+key+'"]';
const caseVersion=n=>'#record[data-version="'+n+'"]:visible';
const text=(p,s,word)=>p.locator(s).filter({hasText:word}).first().waitFor();
const select=async(p,id,v)=>{await p.click(row(id));await p.waitForSelector(caseVersion(v))};
async function login(name){
 const p=await openBrowser();users[name]=p;
 await p.goto(origin+'/');await p.fill('#user',name);await p.fill('#pass',cfg.keys[name]);
 await p.press('#pass','Enter');await p.waitForSelector('#shifts:visible');await p.click('#shifts');
 await p.waitForSelector(row(cfg.east));await text(p,'#identity',name);return p;
}
async function press(p,name,reason,target){
 if(target)await p.fill('#target',target);
 await p.fill('#reason',reason);await p.fill('#proof',cfg.keys[name]);await p.click('#confirmAction');
}
async function op(name,action,v,reason,target){
 const p=users[name];await p.click(act(action));await press(p,name,reason,target);
 await p.waitForSelector(caseVersion(v));events.push([action,v]);
}
async function refresh(p){
 const r=p.waitForResponse(r=>r.url().endsWith('/shifts/list'));
 await p.click('#refresh');await r;
}
const pages=[await login('alice'),await login('bob')],names=['alice','bob'];
for(const p of pages){
 await p.selectOption('#source','ssh/east');
 await p.selectOption('#priority','unranked');await p.click('#filters [type=submit]');
 await text(p,'#heading','1 件');assert.equal(await p.locator('#list article').count(),1);
 await select(p,cfg.east,1);await p.click('#back');
 assert.ok(await p.locator(row(cfg.east)).evaluate(e=>document.activeElement===e));
 await select(p,cfg.east,1);
 await p.click(act('claim'));
}
const races=await Promise.all(pages.map(async(p,i)=>{
 const result=p.waitForResponse(r=>r.url().endsWith('/shifts/action'));
 await press(p,names[i],'核对来源与时段');return (await result).status();
}));
assert.deepEqual([...races].sort(),[200,409]);
const k=races.indexOf(200),a=pages[k],b=pages[1-k],A=names[k],B=names[1-k];
events.push(['claim',2]);await a.waitForSelector(caseVersion(2));await text(b,'#notice','版本已变化');
for(const [index,kind] of ['http','network','joint'].entries()){
 await a.click(act('attach'));
 const target=a.locator('#candidates [data-kind="'+kind+'"]').first();
 await target.locator('summary').click();
 if(kind==='joint')assert.ok((await target.innerText()).includes(cfg.joint));
 await target.locator('button').click();if(index===0)dropActionReceipt=true;
 await press(a,A,'核对登记资产、事件时窗和来源记录');
 if(index===0){
  await text(a,'#err','原请求号');await a.fill('#proof',cfg.keys[A]);await a.click('#confirmAction');
  await text(a,'#notice','原回执');
 }
 await a.waitForSelector(caseVersion(3+index));events.push([kind,3+index]);
}
assert.equal(await a.locator('#links details').count(),3);
await a.locator('#links [data-kind=joint] summary').click();
await checkWidth(a,'linked');await capture(a,'r2-evidence-'+cfg.width);
await op(A,'offer',6,'请复核三类记录后接班',B);
await refresh(b);await b.click(tab('incoming'));await text(b,'#heading','待我接班');
await select(b,cfg.east,6);assert.ok((await b.innerText('#facts')).includes(A));
await checkWidth(b,'handoff');await capture(b,'r2-handoff-'+cfg.width);
await op(B,'decline',7,'请补充时间差说明');
await refresh(a);await a.waitForSelector(caseVersion(7));await text(a,'#timeline','请补充时间差说明');
await op(A,'offer',8,'已区分发生、采集与首次接收时点',B);
await refresh(b);await b.waitForSelector(caseVersion(8));await op(B,'accept',9,'已核对时间差与范围');
await op(B,'submit',10,'证据核对完成，请独立复核');
assert.equal(await b.locator(act('archive')).count(),0);
const c=await login('checker');await select(c,cfg.east,10);
await op('checker','archive',11,'已独立核对，无外部处置');
await text(c,'#facts','独立复核');await checkWidth(c,'archived');
await c.click('#back');await c.click(tab('archived'));await text(c,'#heading','已归档');
await select(c,cfg.east,11);await capture(c,'r2-archive-'+cfg.width);
const changed=(await rpc({step:'late'})).data;
assert.deepEqual(changed,[1,0,1,0]);events.push(['updated',12]);
await refresh(b);await b.waitForSelector(caseVersion(12));await text(b,'#delta','4 → 5');
assert.equal(await b.getAttribute('#record','data-status'),'recheck');
await b.click('#back');await b.click(tab('recheck'));await text(b,'#heading','待重审');
await checkWidth(b,'queue');await capture(b,'r2-queue-'+cfg.width);
await b.click('#export');await b.fill('#proof',cfg.keys[B]);
const saved=b.waitForEvent('download');await b.click('#confirmAction');const doc=await saved;
const raw=fs.readFileSync(await doc.path(),'utf8'),list=JSON.parse(raw);
assert.equal(list.items.length,1);assert.ok(!raw.includes(cfg.east)&&!raw.includes(B));
await doc.delete();
await select(b,cfg.east,12);await checkWidth(b,'recheck');await capture(b,'r2-recheck-'+cfg.width);
const url=b.url();await b.goto(url);await b.reload();await b.waitForSelector(caseVersion(12));
await b.click('#back');assert.ok(await b.locator(row(cfg.east)).evaluate(e=>document.activeElement===e));
assert.equal(await b.inputValue('#source'),'ssh/east');assert.equal(await b.getAttribute(tab('recheck'),'aria-pressed'),'true');
assert.equal((await rpc({step:'limit-'+B})).data,true);
await b.goto(url);await b.reload();await text(b,'#notice','重新登录');
assert.equal(await b.locator('#list article').count(),0);
await b.goto(origin+'/');await b.fill('#user',B);await b.fill('#pass',cfg.keys[B]);await b.press('#pass','Enter');
await b.waitForSelector('#shifts:visible');await b.goto(url);await text(b,'#notice','无权查看');
assert.ok(!(await b.innerText('body')).includes(cfg.east));
await checkWidth(b,'scope');await capture(b,'r2-restricted-'+cfg.width);
outcome={races:[200,409],events,analysts:2,independent:1,receiptReplay:true,
 exported:list.items.length,reopened:changed[2],repeatChanges:changed[3],lostScope:true};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_two_analysts_late_evidence_and_scope(tmp_path, width):
    t = shift_team(tmp_path)
    late = late_config(t.config, tmp_path / "b")
    original = migration._inputs(t.config, t.sample.source.jobs)
    updated = migration._inputs(late, None)
    keys = {name: t.people[name].passphrase for name in ("alice", "bob", "checker")}

    def step(op):
        if op == "late":
            t.tick.value += 60
            p = generations.preview(t.site, late, synthetic=True)
            result = generations.switch(t.site, late, p["ticket"], synthetic=True)
            again = generations.switch(t.site, late, p["ticket"], synthetic=True)
            return [
                result["changed"],
                result["added"],
                result["reopened"],
                again["changed"],
            ]
        assert op in ("limit-alice", "limit-bob")
        account(session(t, "manager"), op[6:], sources=["ssh/east"])
        return True

    allowed = {"/", "/shifts"}
    allowed.update(
        "/api/team/" + resource
        for resource in (
            "me",
            "login",
            "plans/list",
            "shifts/list",
            "shifts/read",
            "shifts/references",
            "shifts/export",
            "shifts/action",
        )
    )
    report = run_browser(
        TestClient(t.app, base_url=t.site.origin),
        dict(
            width=width,
            at=(START + timedelta(minutes=6)).isoformat(),
            keys=keys,
            east=t.east,
            joint=t.sample.order[6],
        ),
        SCRIPT,
        allowed,
        prefix="r2-shifts",
        timeout=260,
        step=step,
    )
    assert all(value not in json.dumps(report) for value in [*keys.values(), t.east])
    assert report["browser"] == "141.0.7390.37"
    assert report["analysts"] == 2 and report["receiptReplay"] and report["lostScope"]
    assert {code for _, _, code in report["requests"]} == {200, 401, 404, 409}
    assert migration._inputs(t.config, t.sample.source.jobs) == original
    assert migration._inputs(late, None) == updated
    with transaction(t.site) as db:
        assert shift_state.load(db, t.site, t.east)["recheck"]
        assert shift_state.load(db, t.site, t.west)["version"] == 1
        events = audit.export(db, t.site)
        assert [e["event_type"] for e in events].count("shift.attach") == 3
        assert [e["event_type"] for e in events].count("shift.claim") == 1
        assert [e["event_type"] for e in events].count("evidence.switched") == 1
        assert db.execute("SELECT count(*) FROM team_simulation").fetchone()[0] == 0
        assert migration.accounting(db)["reserved_micro"] == 20
