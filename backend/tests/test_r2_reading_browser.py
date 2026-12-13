"""Thirty paired, individually confirmed, versioned decisions over shared input."""

from collections import Counter
import json
import os
from pathlib import Path
from statistics import median
from time import monotonic_ns

from fastapi.testclient import TestClient
import pytest

from app.team import audit, migration, shift_state
from app.team.base import transaction
from app.evaluation.mixed_corpus import protocol
from r2_reading_support import prepare, stream
from soc_browser import run_browser
from team_support import session, send

SCRIPT = r"""
const p=await openBrowser();
let row=null,last='start';
const reports=[],seen=new Set(),opened=new Map();
await p.exposeFunction('clickedControl',element=>{if(row)row.events.push(['click',element])});
await p.addInitScript(()=>{
 document.addEventListener('click',e=>{
  const control=e.target.closest('button,a,summary');
  if(e.isTrusted&&control)window.clickedControl(control.id||control.dataset.act||(control.dataset.open?'open':control.tagName));
 },true);
});
function label(value){
 const url=new URL(value);
 if(url.pathname==='/investigate')return 'evidence';
 if(url.pathname!=='/shifts')return 'outside';
 const params=new URLSearchParams(url.hash.slice(1));
 const id=params.get('case');
 return id?'decision-'+cfg.ids.indexOf(id):'queue';
}
p.on('framenavigated',f=>{
 if(f!==p.mainFrame())return;
 const now=label(f.url());
 if(row&&now!==last)row.events.push(['transition',last,now]);
 last=now;
});
p.on('request',r=>{
 if(r.url().endsWith('/api/soc/case')){
  const {incident_id}=r.postDataJSON();
  opened.set(incident_id,(opened.get(incident_id)||0)+1);
 }
});
const show=async selector=>p.waitForSelector(selector+':visible');
const target=id=>'[data-open="'+id+'"]';
const act=name=>'#operations [data-act="'+name+'"]';
const wire=()=>p.waitForResponse(r=>r.url().endsWith('/api/soc/case'));
await p.goto(origin+'/');await p.fill('#user','bob');await p.fill('#pass',cfg.proof);await p.press('#pass','Enter');
await p.click('#shifts');await show(target(cfg.ids[0]));
assert.equal(last,'queue');
const visible=await p.locator('#list article').evaluateAll(rows=>rows.map(r=>r.dataset.case));
assert.deepEqual([...visible].sort(),[...cfg.ids].sort());
let blocks=[];
if(cfg.guided){
 blocks=await p.locator('.readSet').evaluateAll(rows=>rows.map(g=>Array.from(g.querySelectorAll('article'),r=>r.dataset.case)));
 assert.equal(blocks.length,5);assert.deepEqual(blocks.flat(),cfg.ids);
 await checkWidth(p,'groups');await capture(p,'r2-groups-'+cfg.width);
}
for(const [i,id] of cfg.ids.entries()){
 row={id,events:[],ordinal:i,opened:0};
 const start=process.hrtime.bigint();
 const observed=wire();
 if(i&&cfg.guided){
  assert.equal(await p.getAttribute('#nextTask','data-next'),id);
  await p.click('#nextTask');
 }else await p.click(target(id));
 await show(act('archive'));
 const header=await p.innerText('#facts');
 assert.ok(header.includes(id));
 row.version=Number(await p.getAttribute('#record','data-version'));
 row.recheck=await p.locator('#delta').getByText('归档后有变化',{exact:false}).count()===1;
 if(!cfg.guided)await p.click('#investigate');
 const reply=await observed;
 assert.equal(reply.status(),200);const view=await reply.json();
 const c=view.case;
 assert.equal(c.incident_id,id);assert.equal(view.events.length,c.evidence_count);
 assert.ok(!seen.has(id));seen.add(id);
 const cards=p.locator((cfg.guided?'#observations':'#timeline')+' li[data-kind=ssh]');
 await cards.first().waitFor();
 assert.equal(await cards.count(),c.evidence_count);
 row.hash=c.evidence_sha256;row.refs=[];
 for(const [index,event] of view.events.entries()){
  const card=cards.nth(index);
  await card.locator('summary').click();
  const text=await card.innerText();
  assert.ok(text.includes(event.event_id)&&text.includes(event.record_hash));
  row.refs.push(event.event_id);
 }
 // Identical scripted judgment from observed evidence. No truth or advice in cfg.
 row.decision=view.events.some(e=>e.event_type==='auth_success')?'return':'archive';
 if(i===0){
  await checkWidth(p,'evidence');await capture(p,'r2-'+(cfg.guided?'guided':'individual')+'-'+cfg.width);
 }
 if(!cfg.guided){
  row.events.push(['history','back']);
  await p.goBack();await show(act(row.decision));assert.ok((await p.innerText('#facts')).includes(id));
  assert.equal(Number(await p.getAttribute('#record','data-version')),row.version);
 }
 await p.click(act(row.decision));await p.fill('#reason',row.decision==='return'?'请核实成功记录及人员身份':'已独立核对本次记录');
 await p.fill('#proof',cfg.proof);
 const saved=p.waitForResponse(r=>r.url().endsWith('/shifts/action'));
 await p.click('#confirmAction');const ack=await saved;
 assert.equal(ack.status(),200);const data=await ack.json();
 assert.equal(data.incident_id,id);assert.equal(data.version,row.version+1);assert.equal(data.action,row.decision);
 await show('#record[data-version="'+data.version+'"]');
 if(!cfg.guided||i===cfg.ids.length-1){
  await p.click('#back');await show('#heading');
 }else await show('#nextTask');
 await p.evaluate(()=>window.clickedControl('measure-end'));
 assert.equal(row.events.pop()[1],'measure-end');
 row.clicks=row.events.filter(v=>v[0]==='click').length;
 row.back=row.events.filter(v=>v[0]==='history').length;
 row.transitions=row.events.filter(v=>v[0]==='transition').length;
 row.opened=opened.get(id)||0;
 row.elapsedMs=Number((process.hrtime.bigint()-start)/1000000n);
 reports.push(row);row=null;
}
assert.equal(seen.size,10);
assert.equal(last,'queue');
outcome={mode:cfg.guided?'guided':'individual',visible,blocks,reports};
"""

ALLOWED = {"/", "/shifts", "/investigate", "/api/soc", "/api/soc/case"}
ALLOWED.update(
    "/api/team/" + r
    for r in (
        "me",
        "login",
        "plans/list",
        "shifts/list",
        "shifts/read",
        "shifts/action",
        "shifts/groups",
    )
)


def _observe(team, data, width, ids, *, guided):
    before = monotonic_ns()
    with transaction(team.site) as db:
        anchor = audit.head(db, team.site)
        initial = len(audit.export(db, team.site))
    result = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        dict(
            width=width,
            at="2026-10-15T12:06:00Z",
            proof=team.people["bob"].passphrase,
            guided=guided,
            ids=ids,
        ),
        SCRIPT,
        ALLOWED,
        timeout=240,
        prefix="r2-guided" if guided else "r2-individual",
    )
    assert result["browser"] == "141.0.7390.37"
    requests = result["requests"]
    assert requests[:3] == [
        ["GET", "/", 200],
        ["GET", "/api/team/me", 401],
        ["POST", "/api/team/login", 200],
    ]
    assert all(status == 200 for _, _, status in requests[3:])
    assert set(result["visible"]) == data.expected.keys()
    assert [d["id"] for d in result["reports"]] == ids and len(ids) == 10
    with transaction(team.site) as db:
        assert audit.head(db, team.site) != anchor
        log = audit.export(db, team.site)[initial:]
        records = [e for e in log if e["event_type"].startswith("shift.")]
        assert len(records) == len(ids)
        for decision, event in zip(result["reports"], records, strict=True):
            iid = decision["id"]
            expected = data.expected[iid]
            assert sorted(decision["refs"]) == expected["refs"]
            assert decision["recheck"] is expected["recheck"]
            assert decision["version"] == (6 if expected["recheck"] else 3)
            assert decision["decision"] == (
                "return" if expected["positive"] else "archive"
            )
            assert (
                decision["opened"] >= 1
                and decision["clicks"] >= len(expected["refs"]) + 2
            )
            assert (
                event["actor"] == "bob"
                and event["event_type"] == "shift." + decision["decision"]
            )
            assert event["payload"]["case"] == team.site.mac("shift-id", iid)
            doc = shift_state.load(db, team.site, iid)
            assert (
                doc["version"] == event["payload"]["version"] == decision["version"] + 1
            )
            assert doc["facts"]["evidence"] == decision["hash"]
            assert bool(doc["archive"]) is not expected["positive"]
            assert doc["last"] == decision["decision"]
        assert all("plan." not in e["event_type"] for e in log)
    assert data.baseline == migration._inputs(data.config, None)
    assert data.updated == migration._inputs(data.late, None)
    assert sum(r["opened"] for r in result["reports"]) == sum(
        path == "/api/soc/case" for _, path, _ in result["requests"]
    )
    for block in result["blocks"]:
        assert (
            len(block) == 2 and len({data.expected[k]["subject"] for k in block}) == 1
        )
    return result, (monotonic_ns() - before) // 1000000


def _summary(run):
    rows = run["reports"]
    return dict(
        completed=len(rows),
        opens=sum(r["opened"] for r in rows),
        repeats=sum(r["opened"] - 1 for r in rows),
        clicks=sum(r["clicks"] for r in rows),
        history_back=sum(r["back"] for r in rows),
        transitions=sum(r["transitions"] for r in rows),
        median_transitions=median(r["transitions"] for r in rows),
        rechecks=sum(r["recheck"] for r in rows),
        decisions=dict(Counter(r["decision"] for r in rows)),
        median_script_ms=median(r["elapsedMs"] for r in rows),
    )


@pytest.mark.parametrize("width", [1440, 390, 320])
def test_paired_navigation_and_decisions(tmp_path, width):
    plan = protocol()["workbench"]
    series = plan["browser_widths"].index(width)
    data = stream(tmp_path, series)
    teams = {
        mode: prepare(tmp_path / mode, data, guided=mode == "guided")
        for mode in ("individual", "guided")
    }
    view = send(session(teams["guided"], "bob"), "shifts/groups")
    ids = [iid for block in view["groups"] for iid in block["ids"]]
    assert (
        len(ids) == len(set(ids)) == plan["pair_count"] // len(plan["browser_widths"])
    )
    # Alternate execution order. Both arms receive only this common case order.
    order = list(teams)[:: 1 if series % 2 == 0 else -1]
    results = {}
    elapsed = {}
    for mode in order:
        results[mode], elapsed[mode] = _observe(
            teams[mode], data, width, ids, guided=mode == "guided"
        )
    for a, b in zip(
        results["individual"]["reports"], results["guided"]["reports"], strict=True
    ):
        for field in ("id", "refs", "hash", "decision", "version", "recheck"):
            assert a[field] == b[field]
    baseline, enhanced = (_summary(results[k]) for k in ("individual", "guided"))
    base = baseline["median_transitions"]
    reduction = 1 - enhanced["median_transitions"] / base if base else None
    result = dict(
        width=width,
        order=order,
        individual=baseline,
        guided=enhanced,
        reduction=reduction,
        missing=0,
        wrong_group=0,
        observed_wall_ms=elapsed,
        tasks=data.expected,
    )
    dest = os.environ.get("RISKOPS_BROWSER_ARTIFACTS")
    if dest:
        (Path(dest) / f"r2-paired-{width}.json").write_text(
            json.dumps(result, sort_keys=True, indent=2) + "\n"
        )
    assert baseline["decisions"] == enhanced["decisions"] == {"return": 5, "archive": 5}
    assert baseline["rechecks"] == enhanced["rechecks"] == 2
    if reduction is not None:
        assert reduction >= plan["min_median_switch_reduction"]


READ_MORE = r"""
const p=await openBrowser();
await p.goto(origin+'/');await p.fill('#user','bob');await p.fill('#pass',cfg.proof);await p.press('#pass','Enter');
await p.click('#shifts');await p.waitForSelector('.readSet');
const ids=async()=>p.locator('#list article').evaluateAll(nodes=>nodes.map(n=>n.dataset.case).sort());
const before=await ids();assert.equal(before.length,10);
assert.equal(await p.locator('.readSet').count(),4);
assert.equal(await p.locator('.readSet [data-open="'+cfg.single+'"]').count(),0);
async function toggle(label){
 const wait=p.waitForResponse(r=>r.url().endsWith('/shifts/groups'));
 await p.click('#splitGroups');assert.equal((await wait).status(),200);
 await p.getByRole('button',{name:label}).waitFor();
 assert.deepEqual(await ids(),before);
}
await toggle('恢复阅读组');assert.equal(await p.locator('.readSet').count(),0);
await toggle('拆开阅读');assert.equal(await p.locator('.readSet').count(),4);
await p.click('[data-open="'+cfg.single+'"]');
await p.waitForSelector('#reading:visible');
const refs=async()=>p.locator('#observations details code:first-of-type').allTextContents();
const original=await refs();
assert.equal(original.length,40);
const next=p.getByRole('button',{name:'下一页证据'});
await next.click();await p.locator('#readCount').filter({hasText:'2 / 2'}).waitFor();
const all=original.concat(await refs());
assert.equal(all.length,47);assert.equal(new Set(all).size,47);
await checkWidth(p,'more');await capture(p,'r2-evidence-page-two');
await rpc({step:'restrict'});
const denied=p.waitForResponse(r=>r.url().endsWith('/api/soc/case'));
await p.getByRole('button',{name:'上一页证据'}).click();
assert.equal((await denied).status(),401);
await p.locator('#notice').filter({hasText:'会话'}).waitFor();
assert.equal(await p.innerText('#observations'),'');
assert.equal(await p.innerText('#facts'),'');
for(const id of ['heading','summary','question','identity','caseName','left','readCount']){
 assert.equal(await p.textContent('#'+id),'');
}
assert.equal(await p.getAttribute('#record','data-status'),null);
assert.equal(await p.getAttribute('#record','data-version'),null);
assert.equal(new URL(p.url()).hash,'');assert.equal(await p.inputValue('#owner'),'');
assert.equal(await p.locator('#list article').count(),0);
assert.equal(await p.isVisible('#operations'),false);
outcome={count:all.length,split:true,rereadRejected:true};
"""


def test_split_and_reauthorize_across_evidence_pages(tmp_path):
    from datetime import timedelta
    from unittest.mock import patch
    from app.telemetry.store import TelemetryStore
    from scripts.team_fixture import START
    from team_support import account

    data = stream(tmp_path, 3)
    single = next(i for i, d in data.expected.items() if "s3-0-0-0" in d["refs"])
    at = START - timedelta(hours=3, minutes=45)
    records = [
        dict(
            event_id=f"more-{i}",
            timestamp=(at + timedelta(seconds=i + 10)).isoformat(),
            identifier="sshd",
            message=f"Failed password for reader30 from 192.0.2.49 port {5000 + i} ssh2",
        )
        for i in range(42)
    ]
    with patch("app.telemetry.store._now", return_value=START):
        report = TelemetryStore(data.config.database_path).ingest(
            "east", "east.example.invalid", "pages", records
        )
    assert report["accepted"] == 42
    data.baseline = migration._inputs(data.config, None)
    team = prepare(tmp_path / "split", data, guided=True, workflow=False)

    def step(action):
        assert action == "restrict"
        account(session(team, "manager"), "bob", sources=["ssh/west"])
        return True

    result = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        dict(
            width=320,
            at=START.isoformat(),
            proof=team.people["bob"].passphrase,
            single=single,
        ),
        READ_MORE,
        ALLOWED,
        prefix="r2-reauthorize",
        step=step,
    )
    assert result["count"] == 47 and result["split"] and result["rereadRejected"]
    assert not any(url.endswith("/shifts/action") for _, url, _ in result["requests"])
    assert data.baseline == migration._inputs(data.config, None)


LATER_PAGE = r"""
const p=await openBrowser();
await p.goto(origin+'/');await p.fill('#user','bob');await p.fill('#pass',cfg.proof);
await p.press('#pass','Enter');await p.click('#shifts');
const rows=()=>p.locator('#list article').evaluateAll(nodes=>nodes.map(n=>n.dataset.case));
await p.locator('#pageNav').getByText('下一页').click();
const previous=()=>p.locator('#pageNav').getByText('上一页');
await previous().waitFor();
const ids=await rows();assert.equal(ids.length,2);
await p.click('[data-open="'+ids[0]+'"]');
await p.click('#operations [data-act=claim]');await p.fill('#reason','核对当前页并继续');
await p.fill('#proof',cfg.proof);await p.click('#confirmAction');
await p.waitForSelector('#record[data-version="2"]');
assert.equal(await p.getAttribute('#nextTask','data-next'),ids[1],'missing authorized next on page two');
await p.click('#nextTask');
await p.waitForSelector('#record[data-version="1"]');
assert.ok((await p.innerText('#facts')).includes(ids[1]));
await p.click('#back');assert.deepEqual(await rows(),ids);
assert.equal(await p.evaluate(()=>document.activeElement.dataset.open),ids[1]);
await previous().click();await p.locator('#pageNav').getByText('下一页').waitFor();
assert.equal((await rows()).length,20);await checkWidth(p,'earlier');
outcome={onSecond:ids.length,firstPage:20,keptFocus:true};
"""


def test_relocate_after_individual_decision_on_later_page(tmp_path):
    from datetime import timedelta
    from unittest.mock import patch
    from app.telemetry.store import TelemetryStore
    from scripts.team_fixture import START

    data = stream(tmp_path, 4)
    extra = [
        dict(
            event_id=f"page-{i}-{j}",
            identifier="sshd",
            timestamp=(START - timedelta(seconds=125 - j)).isoformat(),
            message=f"Failed password for member{i} from 192.0.2.{100 + i} port {5000 + j} ssh2",
        )
        for i in range(12)
        for j in range(4)
    ]
    with patch("app.telemetry.store._now", return_value=START):
        ack = TelemetryStore(data.config.database_path).ingest(
            "east", "east.example.invalid", "extend", extra
        )
    assert ack["accepted"] == len(extra)
    frozen = migration._inputs(data.config, None)
    team = prepare(tmp_path / "many", data, guided=True, workflow=False)
    result = run_browser(
        TestClient(team.app, base_url=team.site.origin),
        dict(width=320, at=START.isoformat(), proof=team.people["bob"].passphrase),
        LATER_PAGE,
        ALLOWED,
        prefix="r2-page-return",
    )
    assert result["keptFocus"] and result["onSecond"] == 2
    assert frozen == migration._inputs(data.config, None)
