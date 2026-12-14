"""Budget state is rendered from private snapshots. No browser can reserve a fee here."""

from fastapi.testclient import TestClient
import pytest

from app.live_api import create_app
from soc_browser import ORIGIN, run_browser
from test_manual_ai_triage import world as world
from test_r2_archive_budget import installed
from test_r2_weekly_services import worker
from test_soc_api import AUTH, config as config, password_hash as password_hash
from weekly_fixture import simulated_week, mock_transport


STATUS = r"""
const page=await openBrowser();await page.goto(origin+'/investigate');
const status=page.locator('#aiStatus');
await status.getByText('本周余量').waitFor();
const content=await status.innerText();
for(const key of ['周余额不足','本周已结','本周预留','周重置','仅离线模拟','全期未结','扣费不明','免费预览','付费分析不可用','UTC']){
 assert.ok(content.includes(key),key);
}
assert.doesNotMatch(content,/undefined|NaN|Invalid Date/);
await checkWidth(page,'weekly');await capture(page,'r2-weekly-'+cfg.width);
await page.reload();await status.getByText('本周余量').waitFor();
assert.equal(await status.innerText(),content);
outcome={weeklyBlocked:true,refreshStable:true};
"""


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_weekly_blocked_preview_investigation(world, config, width):
    service = worker(world, simulated_week(limit=1), transport=mock_transport())
    original = service.jobs.path.read_bytes()
    with TestClient(
        create_app(config, store=world.store, ai=service), base_url=ORIGIN
    ) as client:
        client.auth = AUTH
        result = run_browser(
            client,
            dict(width=width, at=int(world.tick.value * 1000)),
            STATUS,
            {"/investigate", "/api/soc", "/api/soc/search"},
            prefix="r2-weekly",
        )
    assert result["weeklyBlocked"] and result["refreshStable"]
    assert result["browser"] == "141.0.7390.37"
    assert service.jobs.path.read_bytes() == original


ARCHIVE = r"""
const p=await openBrowser();
await p.goto(origin+'/');await p.fill('#user','manager');await p.fill('#pass',cfg.proof);
await p.press('#pass','Enter');
const view=p.locator('#tools');
await view.getByText('归档周余额').waitFor();const values=await view.innerText();
for(const key of ['只读归档','迁移于','归档周余额','48 微美元','归档周已结','12 微美元','归档周预留','20 微美元','全期扣费不明','1 笔']){
 assert.ok(values.includes(key),key);
}
assert.equal(await p.locator('#shifts:visible').count(),0);
await checkWidth(p,'archive');
await capture(p,'r2-weekly-archive-'+cfg.width);
outcome={archiveOnly:true};
"""


def test_weekly_signed_archive_in_team(tmp_path):
    t, owner = installed(tmp_path)
    orig = owner.path.read_bytes()
    proof = t.people["manager"].passphrase
    result = run_browser(
        TestClient(t.app, base_url=t.site.origin),
        dict(width=390, at=t.tick.value * 1000, proof=proof),
        ARCHIVE,
        {
            "/",
            "/api/team/login",
            "/api/team/me",
            "/api/team/accounts",
            "/api/team/settings",
            "/api/team/budget",
        },
        prefix="r2-weekly-archive",
    )
    assert proof not in str(result) and result["archiveOnly"]
    assert owner.path.read_bytes() == orig
