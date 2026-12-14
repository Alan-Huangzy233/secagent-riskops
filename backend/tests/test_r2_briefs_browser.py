"""Local files, private links and current authority on three fixed viewports."""

from datetime import timedelta
import json
import secrets

from fastapi.testclient import TestClient
import pytest

from app.team import audit, generations, migration
from app.team.api import create_team_app
from app.team.base import transaction
from scripts.r2_fixture import START, late_config, shift_team
from soc_browser import run_browser
from team_support import account, send, session

SCRIPT = r"""
const events=[];
const text=(page,id,word)=>page.locator(id).filter({hasText:word}).first().waitFor();
async function login(page,name){
 await page.goto(origin+'/');await page.fill('#user',name);await page.fill('#pass',cfg.keys[name]);
 await page.press('#pass','Enter');await page.waitForSelector('#brief:visible');
}
async function start(page,name){
 await login(page,name);await page.click('#brief');await page.waitForSelector('#briefForm:visible');
 await checkWidth(page,'before');
}
async function download(page,name){
 const file=page.waitForEvent('download');
 await page.fill('#proof',cfg.keys[name]);await page.click('#make');
 const save=await file;
 assert.match(save.suggestedFilename(),/^riskops-brief-\d+-\d+\.json$/);
 const raw=fs.readFileSync(await save.path(),'utf8');
 assert.equal(await page.inputValue('#proof'),'');
 for(const word of [...Object.values(cfg.keys),cfg.east,cfg.west,'192.0.2.','sensitive internal note',
               'ssh/','web-first','recorded-b','alice','bob','csrf','?'])assert.ok(!raw.includes(word));
 return {data:JSON.parse(raw),raw};
}
async function checkFile(page,raw,name){
 if(!await page.locator('#local').isVisible())await page.click('summary');
 await page.setInputFiles('#local',{name:'old.json',mimeType:'application/json',buffer:Buffer.from(raw)});
 await page.fill('#proof',cfg.keys[name]);
 const request=page.waitForRequest(r=>r.url().includes('/api/team/brief/')&&r.method()==='POST');
 await page.click('#check');
 const body=(await request).postDataJSON();
 assert.deepEqual(Object.keys(body).sort(),['end','passphrase','previous','start']);
 assert.equal(await page.inputValue('#proof'),'');
}
const p=await openBrowser();
await start(p,'alice');
const first=await download(p,'alice'),again=await download(p,'alice');
assert.equal(first.raw,again.raw);
assert.equal(first.data.kind,'cases');
assert.equal(first.data.items.length,2);
assert.equal(first.data.counts.handoff,1);assert.equal(first.data.counts.overdue,1);
assert.equal(first.data.counts.evidence,1);
assert.ok(!first.raw.includes('micro')&&!first.raw.includes('fee-'));
const item=first.data.items.find(x=>x.status==='pending');
assert.equal(item.owner,'self');assert.equal(item.next,item.receiver);
assert.ok(item.changes.includes('updated'));
await text(p,'#cards','确认或退回交接');
await checkWidth(p,'cases');await capture(p,'r2-brief-cases-'+cfg.width);events.push('export_cases');
await checkFile(p,first.raw,'alice');await text(p,'#verified','本地文件核对一致');events.push('file_rechecked');
const bad=JSON.parse(first.raw);bad.items[0].alias='sensitive internal note';
await checkFile(p,JSON.stringify(bad,null,2)+'\n','alice');
await text(p,'#notice','文件内容与核对记录不符');
assert.equal(await p.locator('#cards article').count(),0);
assert.ok(!(await p.innerText('body')).includes('sensitive internal note'));events.push('changed_file_refused');
await checkFile(p,first.raw,'alice');await text(p,'#verified','本地文件核对一致');
await p.click('[data-check="'+item.alias+'"]');await p.waitForSelector('#goCase');
assert.equal(new URL(p.url()).hash,'');await checkWidth(p,'resolved');events.push('bookmark');
await p.click('#goCase');await p.waitForSelector('#record[data-version="'+cfg.revision+'"]:visible');
events.push('opened_version');
await p.goto(origin+item.link);await p.waitForSelector('#goCase');
assert.equal(await p.getAttribute('#goCase','href').then(s=>new URL(s,origin).pathname),'/shifts');
assert.ok((await rpc({step:'reduce'})).data);
await p.goto(origin+item.link);await text(p,'#notice','重新登录');
assert.equal(await p.locator('#goCase').count(),0);events.push('session_revoked');
await login(p,'alice');await p.goto(origin+item.link);await text(p,'#notice','无法访问');
assert.ok(!((await p.innerText('body')).includes(item.alias)));events.push('scope_rechecked');
await checkFile(p,first.raw,'alice');await text(p,'#notice','版本或授权已经变化');
assert.equal(await p.locator('#cards article').count(),0);events.push('previous_file_refused');
const limited=await download(p,'alice');
assert.equal(limited.data.items.length,1);
assert.equal(limited.data.counts.handoff,0);assert.equal(limited.data.counts.evidence,0);
assert.ok(!limited.raw.includes(item.alias));await checkWidth(p,'limited');
await capture(p,'r2-brief-limited-'+cfg.width);events.push('limited');
const manager=await openBrowser();await start(manager,'manager');
const paid=await download(manager,'manager');
assert.equal(paid.data.kind,'fees');assert.equal(paid.data.items.length,1);
assert.ok(!paid.raw.includes('case-')&&!paid.raw.includes('handoff'));
assert.equal(paid.data.items[0].outstanding_micro,"20");assert.equal(paid.data.items[0].charged_micro,null);
await manager.click('[data-check]');await text(manager,'#detail','无法付款');await checkWidth(manager,'archive');
await capture(manager,'r2-brief-fees-'+cfg.width);events.push('fees');
assert.equal(await manager.locator('#goCase').count(),0);
await manager.goto(origin+item.link);await text(manager,'#notice','无法访问');
assert.equal(await manager.locator('#cards article').count(),0);events.push('separated');
outcome={events,sameBytes:first.raw===again.raw,hiddenCountLeak:limited.data.counts.handoff!==0||limited.data.counts.evidence!==0,
 visibleBefore:first.data.items.length,visibleAfter:limited.data.items.length,archiveOutstanding:paid.data.items[0].outstanding_micro};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_local_brief_links_files_and_downgrade(tmp_path, width):
    t = shift_team(tmp_path)
    t.app = create_team_app(
        t.site, enabled=True, http_timeline=True, shifts=True, briefs=True
    )
    original = migration._inputs(t.config, t.sample.source.jobs)
    a = session(t, "alice")
    manager = session(t, "manager")

    def act(verb, **params):
        current = send(a, "shifts/read", dict(incident_id=t.east))
        return send(
            a,
            "shifts/action",
            dict(
                incident_id=t.east,
                version=current["version"],
                action=verb,
                reason="sensitive internal note",
                request_id=secrets.token_hex(16),
                **params,
            ),
            confirm=True,
        )

    act("claim")
    ref = send(a, "shifts/references", dict(incident_id=t.east))["items"][0]
    act("attach", reference=ref["reference"])
    late = late_config(t.config, tmp_path / "late")
    second = migration._inputs(late, None)
    t.tick.value += 310
    p = generations.preview(t.site, late, synthetic=True)
    assert generations.switch(t.site, late, p["ticket"], synthetic=True)["changed"] == 1
    revision = act("offer", target="bob")["version"]
    keys = {name: t.people[name].passphrase for name in ("alice", "manager")}

    def step(op):
        assert op == "reduce"
        account(manager, "alice", sources=["ssh/west"])
        return True

    allowed = {"/", "/brief", "/shifts"}
    allowed.update(
        "/api/team/" + p
        for p in (
            "me",
            "login",
            "accounts",
            "settings",
            "budget",
            "plans/list",
            "shifts/list",
            "shifts/read",
            "brief/cases",
            "brief/case",
            "brief/fees",
            "brief/fee",
        )
    )
    result = run_browser(
        TestClient(t.app, base_url=t.site.origin),
        dict(
            width=width,
            at=(START + timedelta(seconds=610)).isoformat(),
            keys=keys,
            east=t.east,
            west=t.west,
            revision=revision,
        ),
        SCRIPT,
        allowed,
        prefix="r2-brief",
        timeout=240,
        step=step,
    )
    assert result["browser"] == "141.0.7390.37"
    assert result["sameBytes"] and not result["hiddenCountLeak"]
    assert result["events"] == [
        "export_cases",
        "file_rechecked",
        "changed_file_refused",
        "bookmark",
        "opened_version",
        "session_revoked",
        "scope_rechecked",
        "previous_file_refused",
        "limited",
        "fees",
        "separated",
    ]
    assert (
        result["visibleBefore"],
        result["visibleAfter"],
        result["archiveOutstanding"],
    ) == (2, 1, "20")
    assert {s for _, _, s in result["requests"]} == {200, 401, 404, 409}
    assert all(
        marker not in json.dumps(result)
        for marker in [*keys.values(), t.east, t.west, "sensitive internal note"]
    )
    assert migration._inputs(t.config, t.sample.source.jobs) == original
    assert migration._inputs(late, None) == second
    with transaction(t.site) as db:
        assert migration.accounting(db)["reserved_micro"] == 20
        assert not db.execute("SELECT 1 FROM team_simulation").fetchone()
        records = [e["event_type"] for e in audit.export(db, t.site)]
        assert (
            records.count("brief.exported") == 4 and records.count("brief.checked") == 3
        )
