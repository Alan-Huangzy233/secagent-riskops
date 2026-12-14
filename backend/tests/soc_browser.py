"""Drive a real offline Chromium against TestClient. No network listener."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading

import pytest

ORIGIN = "https://console.example.invalid"
PREAMBLE = r"""
const {chromium}=require(process.env.RISKOPS_PLAYWRIGHT_MODULE);
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const reader=require('node:readline').createInterface({input:process.stdin});
const response=new Map(),errors=[],external=[],origin='https://console.example.invalid';
let count=0;
function send(o){process.stdout.write(JSON.stringify(o)+'\n')}
function rpc(obj){return new Promise(resolve=>{obj.rid=++count;response.set(count,resolve);send(obj)})}
reader.on('line',line=>{const msg=JSON.parse(line);response.get(msg.rid)(msg);response.delete(msg.rid)});
async function capture(page,label){
 const destination=process.env.RISKOPS_BROWSER_ARTIFACTS;
 if(destination)await page.screenshot({path:path.join(destination,label+'.png'),fullPage:true,animations:'disabled'});
}
async function checkWidth(page,label){
 const layout=await page.evaluate(()=>({doc:document.documentElement.scrollWidth,screen:innerWidth,
  outside:[...document.querySelectorAll('button,a,input,select,textarea,article,section,summary')].filter(e=>{
    const b=e.getBoundingClientRect();return !e.classList.contains('skip')&&b.width&&(b.left< -1||b.right>innerWidth+1)
  }).map(e=>e.id||e.tagName)}));
 assert.equal(layout.doc,layout.screen,label+JSON.stringify(layout));assert.deepEqual(layout.outside,[],label);
}
(async()=>{
 const cfg=(await rpc({init:true})).data;
 const browser=await chromium.launch({headless:true, executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE,
  args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage','--disable-background-networking']});
 const version=browser.version();
 let failNext=false,dropActionReceipt=false;
 async function openBrowser(){
  const ctx=await browser.newContext({viewport:{width:cfg.width,height:cfg.width===1440?970:840},
      locale:'zh-CN',timezoneId:'UTC',serviceWorkers:'block'});
  ctx.on('page',tab=>tab.on('pageerror',error=>errors.push(error.message)));
  await ctx.route('**/*',async route=>{
   const request=route.request(),u=new URL(request.url());
   if(u.origin!==origin){external.push(u.protocol);return route.abort()}
   if(failNext&&u.pathname==='/api/soc/search'){
    failNext=false;return route.fulfill({status:503,contentType:'application/json',body:'{"code":"timeout"}'});
   }
   const result=await rpc({url:u.pathname+u.search,method:request.method(),body:request.postData(),headers:await request.allHeaders()});
   if(dropActionReceipt&&u.pathname==='/api/team/shifts/action'&&result.status===200){
    dropActionReceipt=false;return route.abort('connectionreset');
   }
   try{await route.fulfill({status:result.status,headers:result.headers,body:result.body})}
   catch(e){if(!String(e).includes('closed'))throw e}
  });
  const page=await ctx.newPage();page.setDefaultTimeout(15000);
  await page.clock.setFixedTime(new Date(cfg.at));
  return page;
 }
 let outcome={};
 try{
"""
SUFFIX = r"""
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  send({done:{...outcome,browser:version,width:cfg.width,external:external.length,errors:errors.length}});
 }finally{await browser.close();reader.close()}
})().then(()=>process.exit(0)).catch(e=>{console.error(e.stack,errors);process.exit(1)});
"""


def run_browser(client, config, script, allowed, *, prefix="soc", timeout=180, step=None):
    node = shutil.which("node")
    if not node or not os.environ.get("RISKOPS_PLAYWRIGHT_MODULE"):
        pytest.skip("Run the pinned offline browser acceptance job")
    transcript, finish = [], None
    with (
        tempfile.TemporaryFile("w+", encoding="utf-8") as errors,
        subprocess.Popen(
            [node, "-e", PREAMBLE + script + SUFFIX],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
            text=True,
            encoding="utf-8",
        ) as process,
    ):
        timer = threading.Timer(timeout, process.kill)
        timer.start()
        try:
            for line in process.stdout:
                msg = json.loads(line)
                if "done" in msg:
                    finish = msg["done"]
                    break
                if "init" in msg:
                    packet = {"data": config}
                elif "step" in msg and step is not None:
                    # Offline fixture actions never become HTTP routes.
                    packet = {"data": step(msg["step"])}
                else:
                    path = msg["url"]
                    assert path in allowed, path
                    headers = {
                        k: v
                        for k, v in msg["headers"].items()
                        if k
                        in (
                            "content-type",
                            "origin",
                            "x-riskops-csrf",
                            "sec-fetch-site",
                            "cookie",
                        )
                    }
                    client.cookies.clear()
                    res = client.request(
                        msg["method"],
                        path,
                        headers=headers,
                        content=msg["body"],
                        follow_redirects=False,
                    )
                    transcript.append([msg["method"], path, res.status_code])
                    packet = {
                        "status": res.status_code,
                        "body": res.text,
                        "headers": {
                            k: v
                            for k, v in res.headers.items()
                            if k
                            in (
                                "content-security-policy",
                                "content-type",
                                "cache-control",
                                "set-cookie",
                                "location",
                            )
                        },
                    }
                process.stdin.write(json.dumps({"rid": msg["rid"], **packet}) + "\n")
                process.stdin.flush()
            rc = process.wait(timeout=timeout)
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
        errors.seek(0)
        assert rc == 0 and finish is not None, errors.read() + str(transcript)
    assert finish["external"] == finish["errors"] == 0
    assert finish["width"] == config["width"]
    report = dict(**finish, requests=transcript)
    dest = os.environ.get("RISKOPS_BROWSER_ARTIFACTS")
    if dest:
        (Path(dest) / f"{prefix}-{config['width']}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    return report
