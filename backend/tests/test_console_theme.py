"""Synthetic browser acceptance for the shared, local SOC console layout."""
import json
import os
import shutil
import subprocess

import pytest

from app.telemetry.dashboard import CONTENT_SECURITY_POLICY, DASHBOARD_HTML
from test_dashboard_control import ControlsHTML
from test_console_workspace import FIXTURE


def test_metric_toggle_and_navigation_targets_are_named():
    html = ControlsHTML()
    html.feed(DASHBOARD_HTML)
    toggle = html.elements["workspace-metrics-toggle"][1]
    assert toggle["aria-expanded"] == "false"
    assert toggle["aria-controls"] in html.elements
    assert html.elements["workspace-nav"][1]["aria-orientation"] == "vertical"
    assert len({name for name in html.elements if name.startswith("workspace-tab-")}) >= 11


BROWSER = r"""
const assert=require('node:assert/strict');
const {chromium}=require(process.env.RISKOPS_PLAYWRIGHT_MODULE);
const response=x=>x;let route;
""" + FIXTURE + r"""
(async()=>{
 const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);
 const {html,csp}=JSON.parse(Buffer.concat(chunks));
 const browser=await chromium.launch({executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE,
  headless:true,args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage']});
 try {
  const ctx=await browser.newContext({serviceWorkers:'block',viewport:{width:1440,height:900}});
  const errors=[];
  await ctx.route('**/*',async req=>{
   const url=new URL(req.request().url());
   if(url.origin!=='http://console.invalid'||req.request().method()!=='GET'){
    errors.push('unexpected request');return req.abort();
   }
   if(url.pathname==='/')return req.fulfill({contentType:'text/html',body:html,headers:{'Content-Security-Policy':csp}});
   if(url.pathname==='/api/incidents/cached-incident')return req.fulfill({json:fixture.data.incidents.items[0]});
   if(url.pathname==='/api/incidents/cached-incident/evidence')return req.fulfill({json:page()});
   if(url.pathname.startsWith('/api/ai/'))return req.fulfill({json:{enabled:false,items:[]}});
   if(url.pathname==='/api/notifications/unread')return req.fulfill({json:{others:0,scans:0}});
   return req.fulfill({json:route(url.pathname)});
  });
  const tab=await ctx.newPage();
  tab.setDefaultTimeout(5000);
  tab.on('pageerror',e=>errors.push(e.message));
  await tab.goto('http://console.invalid/');
  await tab.locator('#incidents .selectable').first().waitFor();
  const nav=tab.locator('#workspace-nav');
  const metrics=tab.locator('#workspace-metrics');
  assert.equal(await nav.getAttribute('aria-orientation'),'vertical');
  assert.equal(await metrics.isVisible(),true);
  assert.ok((await tab.locator('#incidents').boundingBox()).y<550);
  const contrasts=await tab.evaluate(()=>{
   function luminance(rgb) {
    const [r,g,b]=rgb.match(/\d+/g).map(x=>x/255).map(c=>c<=.04045?c/12.92:((c+.055)/1.055)**2.4);
    return .2126*r+.7152*g+.0722*b;
   }
   return ['#refresh','#workspace-tab-incidents','#workspace-tab-events','#incident-search-coverage'].map(selector=>{
    const el=document.querySelector(selector);
    let bg=el;
    while(getComputedStyle(bg).backgroundColor==='rgba(0, 0, 0, 0)')bg=bg.parentElement;
    const fg=luminance(getComputedStyle(el).color),base=luminance(getComputedStyle(bg).backgroundColor);
    return (Math.max(fg,base)+.05)/(Math.min(fg,base)+.05);
   });
  });
  assert.ok(contrasts.every(value=>value>=4.5),contrasts.join(', '));
  await tab.locator('#workspace-tab-incidents').press('ArrowDown');
  assert.equal(await tab.locator('#workspace-tab-events').getAttribute('aria-selected'),'true');
  await tab.locator('#workspace-tab-events').press('Home');
  assert.equal(await tab.evaluate(()=>document.activeElement.id),'workspace-tab-incidents');
  const row=tab.locator('#incidents tr.selectable').first();
  await row.press('Enter');
  await tab.locator('#detail-dialog').waitFor();
  await tab.keyboard.press('Escape');
  await tab.waitForFunction(()=>document.activeElement.matches('#incidents tr.selectable'));
  for(const viewport of [{width:1280,height:620},{width:851,height:715},{width:768,height:980},
                         {width:390,height:844},{width:320,height:600}]){
   await tab.setViewportSize(viewport);
   const orientation=viewport.width>850?'vertical':'horizontal';
   await tab.waitForFunction(value=>document.getElementById('workspace-nav').getAttribute('aria-orientation')===value,orientation);
   if(viewport.width<=640){
    const toggle=tab.locator('#workspace-metrics-toggle');
    assert.equal(await metrics.isHidden(),true);
    await toggle.click();assert.equal(await metrics.isVisible(),true);
    assert.equal(await toggle.getAttribute('aria-expanded'),'true');
    await toggle.click();assert.equal(await metrics.isHidden(),true);
    assert.equal(await row.evaluate(el=>getComputedStyle(el).display),'grid');
    assert.ok((await tab.locator('#refresh').boundingBox()).height>=40);
    assert.ok((await tab.locator('#incident-search-window').boundingBox()).width>=120);
   }
   const overflow=await tab.evaluate(()=>{
    const tooWide=[];showUnread('99+','made-up number');
    for(const key of workspaceViews) {
     setWorkspace(key);
     const panel=document.getElementById('workspace-'+key);
     const main=document.getElementById('workspace-main');
     if(document.documentElement.scrollWidth>innerWidth || panel.scrollWidth>panel.clientWidth+1 ||
        main.scrollWidth>main.clientWidth+1)tooWide.push(key);
     const button=document.getElementById('workspace-tab-'+key),box=button.getBoundingClientRect();
     if(!button.contains(document.elementFromPoint(box.left+box.width/2,box.top+box.height/2)))tooWide.push(key+' covered');
    }
    setWorkspace('incidents');
    return tooWide;
   });
   assert.deepEqual(overflow,[],viewport.width+'px '+overflow.join(','));
  }
  await tab.locator('#workspace-tab-incidents').press('End');
  const last=tab.locator('#workspace-tab-controls');
  const box=await last.boundingBox();
  assert.ok(box.x>=0 && box.x+box.width<=320);
  assert.equal(await last.evaluate(el=>el.matches(':focus-visible')&&getComputedStyle(el).outlineStyle!=='none'),true);
  assert.deepEqual(errors,[]);
 }finally{await browser.close();}
})().catch(e=>{console.error(e.stack);process.exitCode=1});
"""


def test_optional_real_browser_workspace_navigation_and_reflow():
    node = shutil.which("node")
    if not node or not os.environ.get("RISKOPS_PLAYWRIGHT_MODULE"):
        pytest.skip("Set RISKOPS_PLAYWRIGHT_MODULE for offline workspace acceptance")
    result = subprocess.run(
        [node, "-e", BROWSER],
        input=json.dumps({"html": DASHBOARD_HTML, "csp": CONTENT_SECURITY_POLICY}),
        text=True, capture_output=True, timeout=70,
    )
    assert result.returncode == 0, result.stderr
