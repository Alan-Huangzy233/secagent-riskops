"""A case whose lines are too many for page numbers, in a real browser: both ends, both directions, and a review. Made-up lines only."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.investigation import large_cases
from app.live_api import create_app
from app.telemetry.config import LiveConfig, SourceConfig
from soc_browser import ORIGIN, run_browser
from test_evidence_base import ACCEPTED, Hub, NOW
from test_live_api import PASSWORD, password_hash as password_hash  # noqa: F401

SCRIPT = r"""
 const page=await openBrowser(),$=q=>page.locator(q),rows='#timeline li[data-kind=ssh]';
 const go=async name=>{const before=await $('#timeline').innerText();await $('#timeline').getByRole('button',{name,exact:true}).click();
  await page.waitForFunction(text=>document.querySelector('#timeline')&&document.querySelector('#timeline').innerText!==text,before)};
 await page.goto(origin+'/investigate#case='+cfg.iid);
 await $('#caseTitle').waitFor();
 assert.match(await $('#timeline').innerText(),/这个案件有 160 行，这里显示 40 行：最早的 10 行和最新的 30 行/);
 assert.match(await $('#timeline .gap').innerText(),/中间还有 120 行/);
 assert.equal(await $(rows).count(),40);
 await checkWidth(page,'large');await capture(page,'soc-large-'+cfg.width);
 await go('接着往后看');assert.equal(await $(rows).count(),40);
 for(const _ of [1,2,3])await go('更晚的行');
 assert.equal(await $(rows).count(),30);assert.equal(await $('#timeline').getByRole('button',{name:'更晚的行'}).count(),0);
 await go('最早的行');assert.equal(await $('#timeline').getByRole('button',{name:'更早的行'}).count(),0);
 await go('最新的行');await go('更早的行');await go('回到开头和最新');
 assert.match(await $('#timeline .gap').innerText(),/中间还有 120 行/);
 await $('.caseHero summary').first().click();assert.match(await $('.caseHero').innerText(),/行数太多，未计算/);
 // A login that worked stops whoever is reading, and a lost answer can be asked for again.
 await go('接着往后看');await rpc({step:'login'});
 await $('#timeline').getByRole('button',{name:'更晚的行',exact:true}).click();
 await $('#record').getByText('案件已变化，请刷新后重新核对').waitFor();
 assert.equal(await $('#record').getByRole('button',{name:'再试一次'}).count(),0);
 await $('#record').getByRole('button',{name:'刷新案件'}).click();await $('#caseTitle').waitFor();
 assert.match(await $('#rules').innerText(),/160 \/ 1/);
 await page.route('**/api/soc/case',route=>route.abort('connectionreset'),{times:1});
 await $('#timeline').getByRole('button',{name:'接着往后看'}).click();
 await $('#record').getByRole('button',{name:'再试一次'}).click();await $('#timeline').getByRole('button',{name:'更早的行'}).waitFor();
 await $('#decision').selectOption('acknowledged');await $('#note').fill('一直在尝试，已核对');await $('#save').click();
 await $('#decisions .review').first().waitFor();
 await checkWidth(page,'large-reviewed');
 outcome={lines:160,reviews:1};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_both_ends_both_directions_and_a_review(tmp_path, monkeypatch, password_hash, width):  # noqa: F811
    monkeypatch.setattr(large_cases, "MANY", 100)
    hub = Hub(tmp_path, monkeypatch)
    hub.attack(160)
    config = LiveConfig(database_path=str(hub.store.path), notifications_enabled=False, operator_username="operator", operator_password_pbkdf2=password_hash,
                        sources=[SourceConfig(id="a", hostname="a", token_sha256="d" * 64)])
    iid, at = hub.store.list_incidents()[0]["incident_id"], int((NOW + timedelta(hours=2)).timestamp() * 1000)
    with TestClient(create_app(config, store=hub.store), base_url=ORIGIN) as client:
        client.auth = ("operator", PASSWORD)
        result = run_browser(client, dict(width=width, at=at, iid=iid), SCRIPT, {"/investigate", "/api/soc", "/api/soc/case", "/api/soc/review"},
                             step=lambda name: hub.deliver((hub.at + 5, ACCEPTED, "user1")) and None)
    assert result["lines"] == 160 and [row["to_state"] for row in hub.store.get_incident(iid)["triage_log"]] == ["acknowledged"]
