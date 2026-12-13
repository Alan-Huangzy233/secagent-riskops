"""The operator can continue a bounded search and inspect the three HTTP clocks."""

from datetime import timedelta

from fastapi.testclient import TestClient
import pytest

from app.team import audit
from app.team.api import create_team_app
from app.team.base import transaction
from scripts.r2_fixture import START, http_sample, joint_source, team_source
from soc_browser import run_browser

SCRIPT = r"""
 const page=await openBrowser(), $=s=>page.locator(s);
 await page.goto(origin+'/');
 await page.fill('#user','alice');await page.fill('#pass',cfg.proof);await page.press('#pass','Enter');
 await page.waitForSelector('#identity:visible');
 await page.click('#go');
 await $('[data-open="'+cfg.ssh+'"]').click();
 const more=page.getByRole('button',{name:'继续核对关联案件'});
 await more.waitFor();
 assert.equal(await $('#timeline [data-kind=network]').count(),0);
 await more.click();
 await $('#related code').waitFor();
 assert.equal(await $('#related code').innerText(),cfg.joint);
 assert.equal(await $('#timeline [data-kind=network]').count(),10);
 await checkWidth(page,'joint');
 await capture(page,'r2-joint-'+cfg.width);
 await page.click('#back');
 const advanced=async()=>{if(!(await $('#advanced').evaluate(node=>node.open)))await $('#advanced summary').click()};
 await advanced();
 await page.selectOption('#channel','http_events');await page.selectOption('#service','shop');
 await page.click('#run');
 const web=$('[data-group=http_events]');
 await web.waitFor();
 const ids=()=>web.locator('article').evaluateAll(list=>list.map(node=>node.dataset.id));
 const top=await ids();assert.equal(top.length,12);
 await web.getByRole('button',{name:'核验证据'}).first().click();
 await web.getByText('首次接收').waitFor();
 const details=await web.locator('.reference').first().innerText();
 assert.match(details,/发生时间/);assert.match(details,/采集时间/);assert.match(details,/web-first/);
 assert.match(details,/连接对端/);assert.doesNotMatch(details,/catalog|cookie|authorization/i);
 await checkWidth(page,'http-timeline');await capture(page,'r2-http-'+cfg.width);
 await web.getByRole('button',{name:'下一页'}).click();
 await web.getByText('第 2 页').waitFor();
 assert.equal(new Set([...top,...await ids()]).size,24);
 await advanced();await page.selectOption('#channel','http');await page.click('#run');
 await $('[data-open="'+cfg.http+'"]').click();
 await page.waitForSelector('#httpProof');
 assert.equal(await $('#timeline [data-kind=http]').count(),24);
 assert.match(await $('#timeline').innerText(),/首次接收/);
 assert.doesNotMatch(await $('#timeline').innerText(),/首次接收 未记录/);
 await checkWidth(page,'http-case');
 await page.fill('#httpProof',cfg.proof);
 const [file]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'导出脱敏摘要'}).click()]);
 const raw=fs.readFileSync(await file.path(),'utf8'),output=JSON.parse(raw);
 assert.equal(output.events.length,24);
 assert.doesNotMatch(raw,/web-first|web-0|192\.0\.2\.|catalog|example\.invalid|cookie|authorization/i);
 assert.ok(!raw.includes(cfg.proof));
 assert.equal(await $('#httpProof').inputValue(),'');
 outcome={continued:true,observations:24,exported:output.events.length};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_investigation_continuation_clocks_and_export(tmp_path, width):
    sample = http_sample(
        tmp_path, sample=joint_source(tmp_path, count=25, linked=(25,))
    )
    team = team_source(tmp_path, sample=sample)
    app = create_team_app(team.site, enabled=True, http_timeline=True)
    proof = team.people["alice"].passphrase
    report = run_browser(
        TestClient(app, base_url=team.site.origin),
        dict(
            at=(START + timedelta(minutes=10)).isoformat(),
            width=width,
            ssh=team.east,
            http=sample.http_id,
            joint=sample.order[-1],
            proof=proof,
        ),
        SCRIPT,
        {
            "/",
            "/investigate",
            "/api/soc",
            "/api/soc/search",
            "/api/soc/case",
            "/api/soc/http/timeline",
            "/api/soc/http/event",
            "/api/team/me",
            "/api/team/login",
            "/api/team/plans/list",
            "/api/team/http/export",
        },
        prefix="r2-investigation",
    )
    assert report["continued"] and report["observations"] == report["exported"] == 24
    assert proof not in str(report)
    with transaction(team.site) as db:
        events = audit.export(db, team.site)
        assert len([e for e in events if e["event_type"] == "case.exported"]) == 1
