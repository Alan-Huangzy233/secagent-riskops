"""Cross-store acceptance including incident navigation, notes and late responses."""

from datetime import timedelta

from fastapi.testclient import TestClient
import pytest

from app.live_api import create_app
from app.telemetry.ai_triage import Service, Settings
from app.telemetry.config import SourceConfig
from soc_browser import ORIGIN, run_browser
from test_joint_api import (
    setup as setup,
    sources as sources,
    password_hash as password_hash,
    PASSWORD,
)
from test_network_detection import REMOTE

SCRIPT = r"""
 const page=await openBrowser(),$=q=>page.locator(q);
 await page.goto(origin+'/investigate');
 const group='[data-group="ssh"]';
 const cards=()=>$(group+' article').evaluateAll(rows=>rows.map(row=>row.dataset.id));
 const first=group+' [data-open]';
 await $(first).first().waitFor();assert.equal((await cards()).length,12);
 const start=await cards();
 await $(group).getByRole('button',{name:'下一页'}).click();
 await $(group).getByText('第 2 页').waitFor();
 const second=await cards();assert.equal(second.length,2);
 assert.equal(new Set([...start,...second]).size,14);
 await $(first).first().focus();await page.keyboard.press('Enter');
 await $('#caseTitle').waitFor();await page.keyboard.press('Escape');
 assert.deepEqual(await cards(),second);assert.equal(await page.evaluate(()=>document.activeElement.dataset.open),second[0]);
 if(cfg.width<=600){assert.equal(await $('#advanced').evaluate(d=>d.open),false);await $('#advanced summary').click()}
 await $('#peer').fill(cfg.peer);await $('#channel').selectOption('ssh');
 await $('#source').selectOption('ssh/auth-a');failNext=true;await $('#run').click();
 await $('#results').getByText('重试查询').click();
 await $(first).waitFor();
 assert.deepEqual(await cards(),[cfg.iid]);
 assert.match(await $(group+' article').innerText(),/auth-a · auth-b/);
 await checkWidth(page,'results');await capture(page,'soc-list-'+cfg.width);
 await $(first).click();await $('#caseTitle').waitFor();
 assert.equal(await $('#timeline [data-kind=network]').count(),10);
 assert.doesNotMatch(await $('#timeline [data-kind=network]').first().innerText(),/接收 未记录/);
 assert.equal(await $('#timeline [data-kind=ssh]').count(),7);
 await $('#timeline summary').first().click();await $('#timeline details[open]').waitFor();
 assert.match(await $('#record').innerText(),/接收/);
 assert.match(await $('#related').innerText(),/支持证据/);
 assert.match(await $('#related').innerText(),/矛盾证据/);
 assert.match(await $('#rules').innerText(),/评分/);
 await $('#jobList').selectOption(cfg.a);
 assert.match(await $('#job').innerText(),/旧版任务/);
 assert.match(await $('#job').innerText(),/首次核实/);
 await $('#jobList').selectOption(cfg.b);
 assert.doesNotMatch(await $('#job').innerText(),/首次核实/);
 assert.match(await $('#job').innerText(),/补充核实/);
 await $('#jobList').selectOption(cfg.a);assert.equal(await $('#job').getAttribute('data-id'),cfg.a);
 await $('#decision').selectOption('resolved');
 await $('#note').fill('已核对 <b>测试</b> '+'证据'.repeat(90));
 await $('#save').dblclick().catch(e=>{if(!e.message.includes('detached'))throw e});
 await $('#decisions .review').first().waitFor();
 assert.equal(await $('#decisions .review b').count(),0);
 await $('#decision').selectOption('pending');await $('#note').fill('需要补充核实');
 await $('#save').click();
 await $('#decisions').getByText('需要补充核实').waitFor();
 assert.match(await $('#decisions').innerText(),/重开/);assert.equal(await $('#decisions .review').count(),2);
 await checkWidth(page,'detail');await capture(page,'soc-case-'+cfg.width);
 await $('#note').fill('只属于此案件的草稿');
 await $('#back').click();
 assert.equal(await $('#peer').inputValue(),cfg.peer);assert.equal(await $('#source').inputValue(),'ssh/auth-a');
 assert.equal(await page.evaluate(()=>document.activeElement.dataset.open),cfg.iid);
 await $('#recent button').first().click();await $('#jobList').waitFor();
 assert.equal(await $('#job').getAttribute('data-id'),cfg.b);
 assert.equal(await $('#note').inputValue(),'只属于此案件的草稿');
 await $('#back').click();await $('#resetFilters').click();await $('#run').click();
 await $(group).getByText('第 1 页').waitFor();
 // A late, already delivered response still must not replace the new form.
 await page.evaluate(()=>{
  const fetchReal=window.fetch;
  window.fetch=async(path,init)=>{
   if(!String(path).endsWith('/case'))return fetchReal(path,init);
   window.fetch=fetchReal;
   const result=await fetchReal(path,{...init,signal:undefined});
   await new Promise(resolve=>window.release=resolve);return result;
  };
 });
 await $(first).first().click();await page.waitForFunction(()=>!!window.release);
 await $('#back').click();const other=$(first).nth(1);const id=await other.getAttribute('data-open');
 await other.click();await $('#caseTitle').waitFor();await page.evaluate(()=>window.release());
 await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
 assert.match(await $('#record').textContent(),new RegExp(id));
 assert.equal(await $('#note').inputValue(),'');assert.equal(await $('#job').count(),0);
 await checkWidth(page,'race');
 outcome={same_page_return:true,no_duplicates:true,late_reply_ignored:true,timeout_retried:true,
    linked_network:10,observations:7,reviews:2,model_calls:0};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_soc_browser_investigation(setup, tmp_path, width):
    cfg, _, (_, store, _, _, at), _ = setup
    cfg = cfg.model_copy(
        update={
            "sources": cfg.sources
            + (
                SourceConfig(
                    id="auth-b", hostname="other.example.invalid", token_sha256="d" * 64
                ),
            )
        }
    )
    iid = store.list_incidents()[0]["incident_id"]
    now = (at + timedelta(seconds=100)).timestamp()
    service = Service(
        store, Settings(database_path=tmp_path / "analysis.sqlite"), clock=lambda: now
    )

    def add_job(note):
        preview = service.preview(iid)
        jid = service.enqueue(iid, preview["preview_key"], "operator")["id"]
        assert service.run_once()
        service.feedback(jid, "needs_more", note, "operator")
        return jid

    a = add_job("首次核实")
    now += 2
    store.ingest(
        "auth-a",
        "synthetic",
        "late",
        [
            dict(
                event_id="late-auth",
                identifier="sshd",
                timestamp=(at + timedelta(seconds=25)).isoformat(),
                message=f"Failed password for sample from {REMOTE} port 42000 ssh2",
            )
        ],
    )
    b = add_job("补充核实")
    for i in range(13):
        store.ingest(
            "auth-b",
            "synthetic",
            f"another-{i}",
            [
                dict(
                    event_id=f"b-{i}-{j}",
                    identifier="sshd",
                    timestamp=(at - timedelta(minutes=20 + i, seconds=j)).isoformat(),
                    message=f"Failed password for sample from 192.0.2.{i + 1} port 42000 ssh2",
                )
                for j in range(3)
            ],
        )
    assert len(store.list_incidents()) == 14
    before = service.jobs.budget()
    with TestClient(
        create_app(cfg, store=store, ai=service), base_url=ORIGIN
    ) as client:
        client.auth = ("operator", PASSWORD)
        result = run_browser(
            client,
            dict(width=width, at=int(now * 1000), a=a, b=b, peer=REMOTE, iid=iid),
            SCRIPT,
            {
                "/investigate",
                "/api/soc",
                "/api/soc/search",
                "/api/soc/case",
                "/api/soc/review",
            },
        )
    log = store.get_incident(iid)["triage_log"]
    assert [r["to_state"] for r in log] == ["pending", "resolved"]
    assert len([r for r in result["requests"] if r[1] == "/api/soc/review"]) == 2
    assert before == service.jobs.budget()
    with service.jobs.connection() as db:
        assert db.execute("SELECT count(*) FROM ai_calls").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM ai_jobs").fetchone()[0] == 2
