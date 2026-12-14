"""Two authenticated contexts, signed downloads and clean-up on revocation."""

from collections import Counter

from fastapi.testclient import TestClient
import pytest

from app.evaluation import blind
from app.team import audit, migration
from app.team.base import transaction
from scripts.r2_fixture import START, shift_team
from soc_browser import run_browser
from team_support import account, session
from test_r2_blind_http import enable

SCRIPT = r"""
const selected='#samples button[data-sample="'+cfg.key+'"]';
const phase=(p,k)=>p.waitForSelector('#stage[data-phase="'+k+'"]:visible');
const fill=async(p,n,v)=>{
 await p.locator('#evidence input').nth(n).check(); await p.selectOption('#verdict',v);
};
const steps=[];
async function confirm(p,name,action,status=200){
 const result=p.waitForResponse(r=>r.url().endsWith('/blind/'+action));
 await p.click('#'+action);await p.fill('#proof',cfg.keys[name]);await p.click('#accept');
 const resp=await result; assert.equal(resp.status(),status);
 steps.push([action,status]); return await resp.json();
}
async function login(name){
 const p=await openBrowser();
 await p.goto(origin+'/');await p.fill('#user',name);await p.fill('#pass',cfg.keys[name]);
 await p.press('#pass','Enter');await p.click('#blind');
 await p.waitForSelector(selected);
 const response=p.waitForResponse(r=>r.url().endsWith('/blind/read'));
 await p.click(selected);
 const doc=await (await response).json();
 assert.deepEqual(Object.keys(doc).sort(),['evidence','phase','sample_id','simulated','ticket','version']);
 await phase(p,'blind');
 assert.equal(await p.locator('#evidence input').count(),3);
 assert.equal(await p.isVisible('#advice'),false);assert.equal(await p.isVisible('#comparison'),false);
 assert.equal(await p.getAttribute('#submit','disabled')!==null,true);
 return p;
}
const a=await login('alice'), b=await login('bob');
await checkWidth(a,'blind'); await capture(a,'r2-blind-'+cfg.width);
const down=a.waitForEvent('download');
const exported=await confirm(a,'alice','export');
const doc=await down, packet=fs.readFileSync(await doc.path(),'utf8');
assert.deepEqual(JSON.parse(packet),exported);
for(const s of ['alice','bob','shop','192.0.2.','escalate','truth','positive','event-','advice','rule'])assert.ok(!packet.includes(s));
await doc.delete();
await fill(a,0,'review');await rpc({step:'time'});
const saved=a.waitForEvent('download');
const receipt=await confirm(a,'alice','seal');
const file=await saved, pathName=await file.path();
assert.deepEqual(JSON.parse(fs.readFileSync(pathName,'utf8')),receipt);
await a.click('#clearFile');
await a.setInputFiles('#file',pathName);
await a.waitForSelector('#import:enabled');
const waiting=await confirm(a,'alice','import');
assert.equal(waiting.phase,'waiting');assert.ok(!('advice' in waiting));
await phase(a,'waiting');
await a.setInputFiles('#file',pathName);
await a.waitForSelector('#import:enabled');
assert.equal((await confirm(a,'alice','import',409)).code,'duplicate');await file.delete();
await a.waitForSelector('#desk[hidden]',{state:'attached'});
assert.equal(await a.innerText('#evidence'),'');
await a.click('#refresh');await phase(a,'waiting');
await fill(b,1,'dismiss');await rpc({step:'time'});
const ready=await confirm(b,'bob','submit');assert.ok(!('comparison' in ready));
await phase(b,'reveal');await a.click('#refresh');await phase(a,'reveal');
assert.equal(await a.isVisible('#comparison'),false);
assert.ok((await a.innerText('#advice')).includes('升级复核'));
await checkWidth(a,'reveal');await capture(a,'r2-reveal-'+cfg.width);
await rpc({step:'time'});await fill(a,2,'escalate');await confirm(a,'alice','submit');
await phase(a,'waiting_final');assert.equal(await a.isVisible('#comparison'),false);
await rpc({step:'time'});await fill(b,1,'escalate');const data=await confirm(b,'bob','submit');
await phase(b,'complete');await a.click('#refresh');await phase(a,'complete');
assert.ok(data.comparison.initial_disagreement && !data.comparison.final_disagreement);
assert.ok(data.comparison.changed && data.comparison.peer_changed);
assert.ok(data.final.elapsed_s>0 && data.initial.elapsed_s>0);
for(const p of [a,b]){
 assert.ok(await p.isVisible('#comparison'));assert.equal(await p.isVisible('#decision'),false);
 await checkWidth(p,'complete');
}
await capture(b,'r2-comparison-'+cfg.width);
await rpc({step:'restrict'});await b.click('#refresh');
await b.locator('#notice').filter({hasText:'会话'}).waitFor();
assert.equal(await b.locator('#evidence .point').count(),0);
assert.equal(await b.innerText('#comparison'),'');
outcome={steps,initialDisagreement:true,finalDisagreement:false,revoked:true,downloads:2};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_blind_signed_transfer_and_reveal(tmp_path, width):
    t = enable(shift_team(tmp_path))
    original = migration._inputs(t.config, t.sample.source.jobs)

    def step(op):
        assert op in ("time", "restrict")
        t.tick.value += 30
        if op == "restrict":
            account(session(t, "manager"), "bob", sources=["ssh/east"])
        return True

    allowed = {"/", "/blind", "/api/team/login", "/api/team/me", "/api/team/plans/list"}
    allowed.update("/api/team/" + r for r in blind.POST)
    result = run_browser(
        TestClient(t.app, base_url=t.site.origin),
        dict(
            width=width,
            at=START.isoformat(),
            key=t.batch["items"][0]["sample_id"],
            keys={n: t.people[n].passphrase for n in ("alice", "bob")},
        ),
        SCRIPT,
        allowed,
        prefix="r2-blind",
        step=step,
    )
    assert (
        result["steps"]
        == [["export", 200], ["seal", 200], ["import", 200], ["import", 409]]
        + [["submit", 200]] * 3
    )
    assert blind.verify(t.site)["completed"] == 1
    assert migration._inputs(t.config, t.sample.source.jobs) == original
    with transaction(t.site) as db:
        counts = Counter(e["event_type"] for e in audit.export(db, t.site))
        assert counts["blind.rejected"] == counts["blind.imported"] == 1
        assert counts["blind.submitted"] == 3
