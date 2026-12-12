"""Real Chromium, independent browser contexts, original API and no external network."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from app.team import audit
from app.team.base import transaction
from soc_browser import run_browser
from team_support import team as team

SCRIPT = r"""
 const open=async name=>{
  const page=await openBrowser();
  await page.goto(origin+'/');
  await page.fill('#user',name);await page.fill('#pass',cfg.accounts[name]);
  await page.press('#pass','Enter');await page.waitForSelector('#identity:visible');
  assert.match(await page.innerText('#identity'),new RegExp(name));
  await checkWidth(page,'signed-in '+name);
  return page;
 };
 const confirm=async(page,name)=>{
  await page.waitForSelector('dialog[open]');
  await checkWidth(page,'confirmation');
  await page.fill('#proof',cfg.accounts[name]);await page.click('#accept');
  await page.waitForSelector('dialog[open]',{state:'hidden'});
 };
 const a=await open('analyst');
 await a.click('#go');await a.waitForSelector('#recent button');
 await a.locator('#recent button').first().click();
 await a.waitForSelector('#caseTitle');
 assert.match(await a.innerText('#job'),/人工|研判|演练/);
 await a.selectOption('#decision','acknowledged');await a.fill('#note','已核对留存证据，需复查覆盖情况。');
 await a.fill('#reviewProof',cfg.accounts.analyst);
 await a.click('#save');
 await a.locator('#decisions').getByText('已核对留存证据，需复查覆盖情况。').waitFor();
 assert.equal(await a.inputValue('#reviewProof'),'');
 await a.click('#teamCase');await a.waitForSelector('#preview');
 await a.selectOption('#why','verify_coverage');
 await a.click('#preview');
 await a.waitForSelector('dialog[open] #confirmInfo');
 assert.match(await a.innerText('#confirmInfo'),/核查覆盖/);
 await a.click('#cancel');await a.click('#preview');
 await confirm(a,'analyst');
 await a.waitForSelector('[data-state="pending"]');
 assert.equal(await a.locator('[id^="approve-"]').count(),0);
 assert.equal(await a.getByRole('button',{name:'手动模拟'}).count(),0);
 const b=await open('checker');
 await b.waitForSelector('[data-state="pending"]');
 await b.locator('.approval summary').first().click();
 await checkWidth(b,'expanded plan');
 await capture(b,'team-decision-'+cfg.width);
 await b.locator('[id^="approve-"]').first().click();
 await b.waitForSelector('dialog[open] #confirmInfo');
 assert.match(await b.innerText('#confirmInfo'),/不会执行/);
 await confirm(b,'checker');
 await b.waitForSelector('[data-state="approved"]');
 assert.equal(await b.getByRole('button',{name:'手动模拟'}).count(),0);
 await a.click('#refresh');await a.waitForSelector('[data-state="approved"]');
 await a.getByRole('button',{name:'手动模拟'}).click();
 await confirm(a,'analyst');await a.waitForSelector('[data-state="verified"]');
 assert.equal(await a.getByRole('button',{name:'手动模拟'}).count(),0);
 const c=await open('auditor');await c.waitForSelector('[data-state="verified"]');
 await c.getByRole('button',{name:'查看审计'}).click();
 await c.waitForSelector('.timeline');
 const timeline=await c.innerText('.timeline');
 for(const key of ['人工复核','提交申请','批准计划','开始本地模拟','读取并验证结果','模拟完成'])assert.ok(timeline.includes(key),key);
 await checkWidth(c,'trace');await capture(c,'team-trace-'+cfg.width);
 const count=await c.locator('.timeline li').count();
 await c.click('#auditExport');
 const download=c.waitForEvent('download');
 await confirm(c,'auditor');
 const file=await download;
 assert.equal(file.suggestedFilename(),'audit.json');
 const chain=JSON.parse(fs.readFileSync(await file.path(),'utf8'));
 await c.waitForSelector('#pin code');
 assert.equal(chain.events.at(-1).entry_hash,await c.innerText('#pin code'));
 assert.ok(!JSON.stringify(chain).includes('已核对留存证据'));
 const m=await open('manager');
 await m.waitForSelector('#members .entry');await m.locator('#members summary').first().click();
 await checkWidth(m,'admin');
 assert.equal(await m.locator('#go:visible').count(),0);
 assert.match(await m.innerText('#tools'),/20 微美元/);
 await b.click('#exit');await b.waitForSelector('#auth:visible');
 outcome={users:4,review:true,approval:true,manualSimulation:true,verified:true,
          auditEvents:chain.events.length,traceEvents:count,exportVerified:true,logout:true,realModelCalls:0};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_team_browser_collaboration(team, width):
    config = dict(
        width=width,
        at=datetime.fromtimestamp(team.tick.value, timezone.utc).isoformat(),
        accounts={
            name: team.people[name].passphrase
            for name in ("analyst", "checker", "auditor", "manager")
        },
    )
    allowed = {
        "/",
        "/investigate",
        "/api/soc",
        "/api/soc/search",
        "/api/soc/case",
        "/api/soc/review",
    }
    allowed.update(
        "/api/team/" + k
        for k in (
            "me",
            "login",
            "logout",
            "accounts",
            "settings",
            "budget",
            "plans/list",
            "plans/preview",
            "plans/submit",
            "plans/decide",
            "audit/trace",
            "audit/anchor",
            "audit/export",
        )
    )
    report = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        config,
        SCRIPT,
        allowed,
        prefix="team",
    )
    assert report["users"] == 4 and report["verified"]
    assert all(
        status == 200 or (route == "/api/team/me" and status == 401)
        for _, route, status in report["requests"]
    )
    assert not any(
        passphrase in str(report) for passphrase in config["accounts"].values()
    )
    with transaction(team.site) as db:
        events = audit.export(db, team.site)
        assert sum(e["event_type"] == "simulation.started" for e in events) == 1
        assert sum(e["event_type"] == "plan.approved" for e in events) == 1
        assert db.execute("SELECT count(*) FROM ai_jobs").fetchone()[0] == 1
