"""Exercise the actual workspace and SVG code using offline traffic fixtures."""
import json
import os
import shutil
import subprocess

import pytest

from app.telemetry.dashboard import CONTENT_SECURITY_POLICY, DASHBOARD_HTML
from test_dashboard_control import run_dashboard

ALL = {
    "minutes": 60, "source_id": "all", "protocol": "all",
    "from_us": 1774440000000000, "to_us": 1774443600000000,
    "total": 333, "located": 320, "unknown": 13, "omitted": 0,
    "scanned": 340, "excluded": 7, "direction_unknown": 4, "partial": True, "truncated": False,
    "unknown_reasons": {"not_public": 10, "not_found": 3, "limited": 0, "unavailable": 0},
    "warnings": ["collection_degraded"], "geoip_release": "2026-03",
    "sources": [
        {"id": name, "destination": {"country": "US", "city": "洛杉矶", "lat": 34.05, "lon": -118.25},
         "ssh": {"id": name, "status": "current", "last_us": 1774443540000000, "reason": None},
         "network": {"id": "net-" + name, "status": "degraded" if name == "node-c" else "current",
                     "last_us": 1774443532000000, "reason": "profile_drift" if name == "node-c" else None}}
        for name in ("node-a", "node-b", "node-c")
    ],
    "protocols": [{"id": "SSH", "count": 215}, {"id": "TCP", "count": 118}, {"id": "UDP", "count": 0}],
    "flows": [
        {"source_id": node, "city": city, "country": iso, "country_name": country,
         "channel": "ssh" if proto == "SSH" else "network", "protocol": proto,
         "lat": lat, "lon": lon, "count": count, "last_us": 1774443360000000}
        for node, city, iso, country, proto, lat, lon, count in (
            ("node-a", "东京", "JP", "日本", "SSH", 35.68, 139.69, 103),
            ("node-b", "巴黎", "FR", "法国", "TCP", 48.86, 2.35, 88),
            ("node-c", "旧金山", "US", "美国", "SSH", 37.77, -122.4, 45),
            ("node-b", "东京", "JP", "日本", "SSH", 35.68, 139.69, 42),
            ("node-b", "墨尔本", "AU", "澳大利亚", "TCP", -37.8, 145, 20),
            ("node-a", None, None, None, "SSH", None, None, 13),
            ("node-a", "圣保罗", "BR", "巴西", "SSH", -23.6, -46.6, 12),
            ("node-a", "开普敦", "ZA", "南非", "TCP", -33.92, 18.42, 10),
        )
    ]
}


def test_map_is_lazy_counts_logs_and_handles_unknowns_safely():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
assert.equal(calls.length,0);
data.flows.at(-1).city='<svg onload=alert(1)>';
data.sources[0].ssh.recent_gap=true;data.warnings.push('coverage_gap');
route=path=>response(data);
await selectWorkspace('traffic');
assert.equal(calls.length,1);assert.equal(calls[0].path,'/api/traffic-map?minutes=15&source_id=all&protocol=all');
assert.equal($('traffic-results').hidden,false);assert.equal($('traffic-places').textContent,'6');
assert.equal($('traffic-total').textContent,'333');assert.equal($('traffic-located').textContent,'320');
assert.equal($('traffic-unknown').textContent,'13');assert.match($('traffic-missing').textContent,/非公网地址 10 条/);
assert.match($('traffic-coverage').textContent,/规则与登记配置不一致/);
assert.match($('traffic-coverage').textContent,/正常 · 近期存在覆盖缺口/);
assert.match($('traffic-warnings').textContent,/观测起点/);
assert.equal($('traffic-targets').children.length,1,'all three nodes are in the same city');
assert.match($('traffic-targets').textContent,/洛杉矶.*node-a.*node-b.*node-c/);
assert.match($('traffic-direction').textContent,/4 条防火墙日志/);
assert.equal($('traffic-nodes').children.length,3);
assert.match($('traffic-nodes').textContent,/node-b.*洛杉矶/);
assert.match($('traffic-legend').textContent,/13 条缺少来源或目的地坐标/);
assert.equal($('traffic-origins').children.length,6);assert.equal($('traffic-rows').children.length,8);
assert.match($('traffic-rows').textContent,/<svg onload=alert/);
$('traffic-ranking').children[0].listeners.click();
assert.equal($('traffic-lines').children.length,2,'both Tokyo sources share one route and arrowhead');
assert.match($('traffic-selected').textContent,/东京.*洛杉矶/);
assert.equal($('traffic-rows').children.length,2);assert.match($('traffic-filtered').textContent,/145 条/);
$('traffic-unlocated').listeners.click();assert.equal($('traffic-rows').children.length,1);
assert.match($('traffic-filtered').textContent,/无法定位/);
assert.equal($('traffic-lines').children.length,0,'no synthetic route for an unknown origin');
$('traffic-clear').listeners.click();assert.equal($('traffic-rows').children.length,8);
assert.equal(calls.length,1,'interacting with rendered groups stays local');
await selectWorkspace('ip');assert.equal($('workspace-header').hidden,false);
""")


def test_a_server_without_new_lines_is_not_called_normal():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
for(const i of [0,2])data.sources[i].network.quiet_since_us=1774411200000000;
data.sources[1].ssh.quiet_since_us=1774411200000000;
data.warnings=['source_quiet'];route=path=>response(data);
await selectWorkspace('traffic');
const [silent,normal,both]=$('traffic-coverage').children.map(row=>row.children[2]);
assert.ok(silent.textContent.startsWith('超过 6 小时没有新日志（'+when(1774411200000)+' 起）net-node-a · 最近应答 '+when(1774443532000)),silent.textContent);assert.equal(silent.className,'error');
assert.match(normal.textContent,/^正常net-node-b · /);assert.notEqual(normal.className,'error');
assert.match(both.textContent,/^超过 6 小时没有新日志（[^）]* 起） · 异常 · 规则与登记配置不一致net-node-c · /);
assert.match($('traffic-coverage').children[0].children[1].textContent,/^正常node-a · /);
assert.match($('traffic-coverage').children[1].children[1].textContent,/^超过 6 小时没有新日志（[^）]* 起）node-b · /);
assert.match($('traffic-warnings').textContent,/^覆盖不完整。部分日志超过 6 小时没有新内容（见下方采集覆盖），请核对[^。]*$/);
""")


def test_dense_map_ranks_destinations_within_the_selected_location():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
data.flows=Array.from({length:240},(_,i)=>({...data.flows[0],city:'City'+i,lat:20,lon:i-120,
 source_id:'node-'+i%8,count:i<8?2:1}));
data.total=data.located=data.scanned=248;data.excluded=data.unknown=0;data.unknown_reasons={};
data.sources=Array.from({length:8},(_,i)=>({id:'node-'+i,
 destination:{city:'City'+i,country:'test',lat:-30,lon:i*25-70}}));
route=path=>response(data);
await selectWorkspace('traffic');
assert.equal($('traffic-origins').children.length,240);
assert.equal($('traffic-rows').children.length,240);
assert.equal($('traffic-targets').children.length,8);
assert.match($('traffic-legend').textContent,/24 \/ 240/);
assert.doesNotMatch($('traffic-nodes').textContent,/node-6/);
$('traffic-origins').children[6].listeners.click();
assert.equal($('traffic-targets').children.length,1);
assert.match($('traffic-nodes').textContent,/node-6/);
assert.match($('traffic-rows').textContent,/node-6/);
assert.equal($('traffic-lines').children.length,2,'one path and its arrowhead');
$('traffic-clear').listeners.click();
assert.equal($('traffic-targets').children.length,8);
assert.equal($('traffic-rows').children.length,240);
assert.equal(calls.length,1);
""")


def test_routes_use_the_land_projection_and_the_shorter_longitude_span():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
route=path=>response(data);
await selectWorkspace('traffic');
const project=(lat,lon)=>[(lon+180)*1000/360,(90-lat)*500/180];
const [tx,ty]=project(34.05,-118.25);
assert.equal($('traffic-targets').children[0].attrs.transform,'translate('+tx+' '+ty+')');
const tokyo=$('traffic-origins').children[0];
const [sx,sy]=project(35.68,139.69);
assert.equal(tokyo.attrs.transform,'translate('+sx+' '+sy+')');
tokyo.listeners.click();
let [line,arrow]=$('traffic-lines').children;
assert.ok(line.attrs.d.startsWith('M'+sx+' '+sy+' Q'));
assert.ok(line.attrs.d.includes(' '+(tx+1000)+' '+ty+' M'),'route wraps across the Pacific');
assert.ok(line.attrs.d.endsWith(' '+tx+' '+ty));
assert.ok(Math.abs(parseFloat(arrow.attrs.transform.split('rotate(')[1]))<90,'Tokyo to LA travels east');
$('traffic-ranking').children[1].listeners.click();
[line,arrow]=$('traffic-lines').children;
assert.equal(line.attrs.d.split('M').length,2,'Paris to LA stays on the map');
assert.ok(line.attrs.d.endsWith(' '+tx+' '+ty));
assert.ok(Math.abs(parseFloat(arrow.attrs.transform.split('rotate(')[1]))>90,'Paris to LA travels west');
""")


def test_missing_and_invalid_destinations_never_create_invented_routes():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
delete data.sources[0].destination;
data.sources[1].destination.lat=91;
data.sources[2].destination.lon=null;
delete data.direction_unknown;
route=path=>response(data);await selectWorkspace('traffic');
assert.equal($('traffic-targets').children.length,0);
assert.equal($('traffic-lines').children.length,0);
assert.equal($('traffic-origins').children.length,6);
assert.equal($('traffic-direction').hidden,true);
assert.match($('traffic-legend').textContent,/333 条缺少/);
assert.match($('traffic-rows').textContent,/目的地未定位/);
data.sources[0].destination={city:'<svg onload=alert(1)>',country:'JP',lat:35.68,lon:139.69};
await selectWorkspace('traffic');
$('traffic-ranking').children[0].listeners.click();
assert.equal($('traffic-lines').children.length,0);
assert.match($('traffic-legend').textContent,/103 条起止坐标相同/);
assert.match($('traffic-targets').textContent,/<svg onload=alert/);
""")


def test_unread_window_is_distinct_from_no_matches_or_a_partial_read():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
route=path=>response(data);await selectWorkspace('traffic');
for(const code of ['query_timeout','database_unavailable']){
 route=path=>response({...data,flows:[],scanned:0,excluded:0,total:0,located:0,unknown:0,unknown_reasons:{},
  warnings:[code],protocols:[{id:'SSH',count:0}]});
 await selectWorkspace('traffic');
 for(const id of ['total','located','unknown','places'])assert.equal($('traffic-'+id).textContent,'—');
 assert.match($('traffic-selected').textContent,/无法判断匹配数量/);
 assert.match($('traffic-rows').textContent,/未能读取/);
 assert.equal($('traffic-legend').textContent,'');
 assert.equal($('traffic-targets').children.length,0);
 assert.equal($('traffic-coverage').children.length,3);
}
route=path=>response({...data,warnings:['query_timeout']});await selectWorkspace('traffic');
assert.equal($('traffic-total').textContent,'333');assert.equal($('traffic-rows').children.length,8);
assert.match($('traffic-warnings').textContent,/查询超时/);
""")


def test_client_deadline_releases_controls_and_ignores_late_responses():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
let late;
route=path=>new Promise(resolve=>{late=resolve;});
const pending=selectWorkspace('traffic');
const timer=timers.at(-1);assert.equal(timer.ms,15000);
assert.equal($('traffic-submit').disabled,true);timer.fn();
assert.equal(calls[0].options.signal.aborted,true);
assert.equal($('traffic-submit').disabled,false);
assert.equal($('traffic-results').hidden,true);
assert.match($('traffic-status').textContent,/响应超时/);
route=path=>response(data);await selectWorkspace('traffic');
late(response({...data,total:99}));await pending;timer.fn();
assert.equal($('traffic-total').textContent,'333');
assert.equal($('traffic-results').hidden,false);
assert.doesNotMatch($('traffic-status').textContent,/超时/);
route=path=>({ok:false,status:401});await selectWorkspace('traffic');
assert.match($('traffic-status').textContent,/登录已失效/);
assert.equal($('traffic-results').hidden,true);
""")


def test_map_suppresses_cancelled_data_and_fails_closed():
    run_dashboard("const data=" + json.dumps(ALL) + ";" + r"""
document.createElementNS=(_,tag)=>document.createElement(tag);
let resolveOld;
route=path=>new Promise(resolve=>{resolveOld=resolve;});
const old=selectWorkspace('traffic');
$('traffic-minutes').value='15';$('traffic-minutes').listeners.change();
assert.equal(calls[0].options.signal.aborted,true);
const submit=()=>$('traffic-filter').listeners.submit({preventDefault(){}});
route=path=>response({...data,flows:[],total:0,located:0,unknown:0,unknown_reasons:{},truncated:true,warnings:['sample_limit']});
await submit();assert.match(calls[1].path,/minutes=15/);
resolveOld(response(data));await old;
assert.equal($('traffic-total').textContent,'0');
assert.match($('traffic-selected').textContent,/未找到匹配/);assert.match($('traffic-warnings').textContent,/上限/);
assert.equal($('traffic-origins').children.length,0);
route=path=>({ok:false,status:503,json:async()=>({detail:'private error'})});await submit();
assert.equal($('traffic-results').hidden,true);assert.match($('traffic-status').textContent,/稍后重试/);
assert.doesNotMatch($('traffic-status').textContent,/private/);
route=path=>new Promise(resolve=>{resolveOld=resolve;});
const reading=submit();await selectWorkspace('ip');resolveOld(response(data));await reading;
assert.equal(calls.at(-1).options.signal.aborted,true);assert.equal($('traffic-results').hidden,true);
""")


BROWSER = r"""
const assert=require('node:assert/strict');
const {chromium}=require(process.env.RISKOPS_PLAYWRIGHT_MODULE);
(async()=>{
 const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);
 const {html,csp,data}=JSON.parse(Buffer.concat(chunks));
 const browser=await chromium.launch({executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE,
   headless:true,args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage']});
 try{
  for(const viewport of [{width:1440,height:985},{width:390,height:844},{width:320,height:650}]){
   const ctx=await browser.newContext({viewport,serviceWorkers:'block',timezoneId:'UTC'});
   const calls=[],errors=[],blocked=[];
   await ctx.addInitScript(()=>sessionStorage.setItem('riskops-workspace','traffic'));
   await ctx.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!=='http://test.invalid'||req.method()!=='GET'){blocked.push(req.url());return route.abort();}
    if(url.pathname==='/')return route.fulfill({contentType:'text/html',headers:{'Content-Security-Policy':csp},body:html});
    if(url.pathname==='/api/console/bootstrap')return route.fulfill({json:{state:'warming'}});
    if(url.pathname==='/api/notifications/unread')return route.fulfill({json:{others:0,scans:0}});
    if(url.pathname!=='/api/traffic-map'){blocked.push(url.pathname);return route.abort();}
    calls.push(url.searchParams);
    if(calls.length===1)return route.fulfill({json:data});
    if(calls.length===2)return route.fulfill({json:{...data,flows:[data.flows[5]],total:13,located:0,unknown:13}});
    return route.fulfill({status:503,json:{detail:'private error'}});
   });
   const page=await ctx.newPage();page.on('pageerror',e=>errors.push(e.message));
   page.on('console',msg=>{if(/Content Security Policy|Refused to/.test(msg.text()))errors.push(msg.text());});
   await page.goto('http://test.invalid/');await page.locator('#traffic-results').waitFor({timeout:5000});
   assert.equal(await page.locator('#traffic-origins g').count(),6);
   assert.equal(await page.locator('#traffic-targets > g').count(),1);
   assert.equal(await page.locator('#traffic-lines .tm-arrow').count(),5);
   assert.equal(await page.locator('#traffic-targets text').textContent(),'洛杉矶');
   assert.equal(calls[0].get('minutes'),'15');
   const city=await page.locator('#traffic-targets > g').evaluate(node=>{
    const marker=node.getCTM(),map=document.querySelector('#traffic-world').getCTM();
    const point=new DOMPoint(marker.e,marker.f).matrixTransform(map.inverse());
    return [point.x,point.y];
   });
   assert.ok(Math.abs(city[0]-171.528)<.01&&Math.abs(city[1]-155.417)<.01);
   assert.equal(await page.locator('#traffic-lines path[stroke-dasharray]').count(),0);
   const overflow=()=>page.evaluate(()=>{
    const el=document.querySelector('#workspace-traffic');return document.documentElement.scrollWidth>innerWidth||el.scrollWidth>el.clientWidth;
   });
   assert.equal(await overflow(),false);
   if(process.env.RISKOPS_MAP_ARTIFACTS)await page.screenshot({path:process.env.RISKOPS_MAP_ARTIFACTS+'/map-'+viewport.width+'.png'});
   await page.locator('#traffic-origins g').filter({hasText:'东京'}).press('Enter');
   assert.match(await page.locator('#traffic-selected').textContent(),/东京.*145/);
   assert.equal(await page.locator('#traffic-rows tr').count(),2);
   await page.locator('#traffic-clear').click();await page.locator('#traffic-unlocated').click();
   assert.equal(await page.locator('#traffic-rows tr').count(),1);
   assert.equal(calls.length,1);await page.locator('#traffic-source').selectOption('node-a');
   await page.locator('#traffic-minutes').selectOption('15');await page.locator('#traffic-protocol').selectOption('SSH');
   assert.equal(await page.locator('#traffic-results').isHidden(),true);
   await page.locator('#traffic-submit').click();await page.locator('#traffic-results').waitFor({timeout:5000});
   assert.equal(calls.length,2);assert.equal(calls[1].get('minutes'),'15');assert.equal(calls[1].get('protocol'),'SSH');
   assert.equal(calls[1].get('source_id'),'node-a');
   assert.equal(await page.locator('#traffic-origins g').count(),0);
   assert.equal(await page.locator('#traffic-lines path').count(),0);
   assert.equal(await page.locator('#traffic-lines path[stroke-dasharray]').count(),0);
   assert.match(await page.locator('#traffic-missing').textContent(),/非公网/);
   assert.equal(await overflow(),false);
   await page.locator('#traffic-submit').click();await page.locator('#traffic-status.error').waitFor({timeout:5000});
   assert.equal(await page.locator('#traffic-results').isHidden(),true);
   await page.locator('#workspace-tab-ip').click();assert.equal(await page.locator('#workspace-header').isVisible(),true);
   assert.deepEqual(blocked,[]);assert.deepEqual(errors,[]);await ctx.close();
  }
 }finally{await browser.close();}
})().catch(e=>{console.error(e.stack);process.exitCode=1;});
"""


def test_optional_real_browser_traffic_map():
    node = shutil.which("node")
    if not node or not os.environ.get("RISKOPS_PLAYWRIGHT_MODULE"):
        pytest.skip("Set RISKOPS_PLAYWRIGHT_MODULE for offline map acceptance")
    result = subprocess.run(
        [node, "-e", BROWSER],
        input=json.dumps({"html": DASHBOARD_HTML, "csp": CONTENT_SECURITY_POLICY,
                          "data": dict(ALL, minutes=15, from_us=ALL["to_us"] - 900_000_000)}),
        text=True, capture_output=True, timeout=70,
    )
    assert result.returncode == 0, result.stderr
