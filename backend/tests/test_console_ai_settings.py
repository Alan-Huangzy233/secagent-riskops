"""Operator model selection and write-only credentials, using inert server fixtures."""
import json
import os
import shutil
import subprocess

import pytest

from app.telemetry.dashboard import CONTENT_SECURITY_POLICY, DASHBOARD_HTML
from test_console_workspace import FIXTURE
from test_dashboard_control import ControlsHTML, run_dashboard

STATUS = r"""
function service(id,label,base_url,models=[]){
 return {id,label,base_url,status:models.length?'available':'planned',key_ready:false,key_rejected:false,
  catalog:{updated_at:null,source:'builtin',stale:false,error:null},
  model:models[0],default_model:models[0],models:models.map((model,i)=>({model,label:model,
    group:i?'仅文本':'支持图文',estimated:false,input_usd:i?0.1:1,output_usd:i?0.5:5}))};
}
const providers=[
 service('glm','GLM','https://open.bigmodel.cn/api/paas/v4',['glm-4.6v','glm-5.3']),
 service('deepseek','DeepSeek','https://api.deepseek.com',['deepseek-flash','deepseek-v4-pro']),
 service('openai','OpenAI（ChatGPT API）','https://api.openai.com/v1',['model-standard','model-economy']),
 service('claude','Claude','https://api.anthropic.com/v1',['claude-sonnet-5-5','claude-haiku-5-5']),
 service('custom','其他兼容 API','')
];
const openai={provider:'openai',base_url:'https://api.openai.com/v1',confirm_provider:false};
const cfg={enabled:true,model_auto_update:true,mode:'api',model:'model-standard',provider:'openai',providers,key_ready:false,key_managed:true,
 csrf_token:'csrf-test',payments_paused:false,background_analysis:true,auto_resolve:true,auto_daily_limit:10,
 models:[{model:'model-standard',input_usd:1,output_usd:5},{model:'model-economy',input_usd:0.1,output_usd:0.5}],
 budget:{period:'monthly',daily_usd:5,total_usd:100,charged_usd:0.88,reserved_usd:0.12,today_committed_usd:0.12}};
cfg.budget.weekly={simulation:true,known:true,unit:'micro_usd',scope:'local_owner',reason:null,reset_at:1801000000,timezone:'UTC',
 limit:5000000,charged:880000,reserved:120000,left:4000000,all_unsettled:1,all_reserved:120000,uncertain:1,conflicts:0};
"""


def test_ai_connection_is_dedicated_and_lazy():
    html = ControlsHTML()
    html.feed(DASHBOARD_HTML)
    assert html.elements["workspace-tab-ai-settings"][1]["aria-controls"] == "workspace-ai-settings"
    assert "hidden" in html.elements["workspace-ai-settings"][1]
    assert html.elements["monitor-model-select"][0] == "select"
    field = html.elements["monitor-key"][1]
    assert field["type"] == "password" and "name" not in field and "value" not in field
    run_dashboard(STATUS + r"""
assert.equal(calls.length,0);
route=path=>{assert.equal(path,'/api/ai/status');return response(cfg);};
await selectWorkspace('ai-settings');
assert.equal(calls.length,1);
assert.equal($('workspace-header').hidden,true);assert.equal($('monitor-keys').hidden,false);
assert.equal($('monitor-model-select').value,'model-standard');
assert.match($('settings-key-state').textContent,/待输入密钥/);
assert.ok($('settings-limits').textContent.includes('$0.120 / $5'));
$('monitor-key').value='bad key';
const submit=()=> $('settings-form').listeners.submit({preventDefault(){}});
await submit();assert.equal(calls.length,1);assert.equal($('monitor-key').value,'');
assert.match($('settings-response').textContent,/密钥格式/);
$('monitor-model-select').value='model-economy';
route=(path,options)=>{
 if(path==='/api/ai/status'){cfg.providers.find(p=>p.id==='openai').model='model-economy';return response({...cfg,model:'model-economy'});}
 assert.equal(path,'/api/ai/settings');assert.equal(options.method,'POST');
 assert.equal(options.headers['X-RiskOps-CSRF'],'csrf-test');
 assert.deepEqual(JSON.parse(options.body),{...openai,model:'model-economy'});
 return response({saved:true});
};
await submit();assert.equal(calls.length,3);
assert.match($('settings-active').textContent,/model-economy/);
assert.match($('settings-response').textContent,/模型已保存/);
assert.match($('settings-key-state').textContent,/待输入密钥/);
""")


def test_reject_ambiguous_providers_and_avoid_cross_provider_key_submission():
    run_dashboard(STATUS + r"""
for(const invalid of [{providers:[...providers,providers[3]]},{provider:'unknown'},{provider:'custom'}]){
 route=()=>response({...cfg,...invalid});
 await selectWorkspace('ai-settings');
 assert.equal($('monitor-keys').hidden,true);
 assert.equal($('monitor-store').disabled,true);
 assert.equal($('settings-info').dataset.error,'true');
 setWorkspace('events');
}
route=()=>response(cfg);await selectWorkspace('ai-settings');
const before=calls.length;
$('monitor-key').value='sk-ant-'+'synthetic-only-'.repeat(2);
await $('settings-form').listeners.submit({preventDefault(){}});
assert.equal($('monitor-key').value,'');
assert.match($('settings-response').textContent,/其他服务商/);
assert.equal(calls.length,before);
""")


def test_operator_errors_never_echo_fields_and_do_not_replace_saved_model():
    run_dashboard(STATUS + r"""
route=path=>response(cfg);await selectWorkspace('ai-settings');
const key='sk-'+'synthetic-only-'.repeat(2);
for(const status of [400,401,403,409,422,503]){
 route=()=>({ok:false,status,json:async()=>({detail:key})});
 $('monitor-model-select').value='model-economy';$('monitor-key').value=key;
 await $('settings-form').listeners.submit({preventDefault(){}});
 assert.equal($('monitor-key').value,'');
 assert.equal($('settings-response').dataset.error,'true');
 assert.ok(!$('settings-response').textContent.includes(key));
 if(status===409)assert.match($('settings-response').textContent,/分析正在进行/);
 assert.equal($('settings-active').textContent,'model-standard');
}
$('monitor-key').value=key;setWorkspace('events');assert.equal($('monitor-key').value,'');
""")


def test_cached_updates_while_open_are_read_only_and_cannot_race_a_toggle():
    run_dashboard(STATUS + r"""
cfg.providers.find(p=>p.id==='openai').catalog.stale=true;
route=()=>response(cfg);await selectWorkspace('ai-settings');
const key='draft-kept-local',auto=$('model-auto-update'),select=$('monitor-model-select');
$('monitor-key').value=key;select.value='model-economy';
const status=JSON.parse(JSON.stringify(cfg)),fresh=status.providers.find(p=>p.id==='openai');
fresh.catalog={source:'account',updated_at:1797015600,stale:false,listed_count:2};
fresh.models.push({...fresh.models[0],model:'just-released'});
route=()=>response(status);
assert.equal(timers.at(-1).ms,10000);await timers.at(-1).fn();
assert.equal(calls.at(-1).path,'/api/ai/status');assert.equal(calls.at(-1).options.body,undefined);
assert.equal(select.value,'model-economy');assert.match(select.textContent,/just-released/);
assert.match($('model-sync-status').textContent,/账号目录 · 2 个模型 \+ 1 个其他预设/);
assert.equal($('monitor-key').value,key);
assert.equal(timers.at(-1).ms,60000);
let finish;route=()=>new Promise(resolve=>{finish=()=>resolve(response(cfg));});
const pending=timers.at(-1).fn(),before=timers.length;
route=()=>response({...status,model_auto_update:false});auto.checked=false;
await auto.listeners.change();finish();await pending;
assert.equal(auto.checked,false);assert.equal(timers.length,before);
assert.match(select.textContent,/just-released/);
assert.equal($('monitor-key').value,key);assert.ok(!JSON.stringify(calls).includes(key));
""")


def test_catalog_errors_restore_the_toggle_and_never_replace_an_unsaved_form():
    run_dashboard(STATUS + r"""
route=()=>response(cfg);await selectWorkspace('ai-settings');
const sync=$('model-refresh'),auto=$('model-auto-update'),note=$('model-sync-status');
const key='draft-never-posted';$('monitor-key').value=key;
$('model-base-url').value='https://draft.invalid';
for(const status of [401,403,409,429,503]){
 route=()=>({ok:false,status,json:async()=>({detail:key})});
 auto.checked=false;
 await auto.listeners.change();assert.equal(auto.checked,true);assert.equal(auto.disabled,false);
 assert.equal(note.dataset.error,'true');assert.ok(!note.textContent.includes(key));
 assert.deepEqual(JSON.parse(calls.at(-1).options.body),{enabled:false});
 await sync.listeners.click();assert.equal(sync.disabled,false);
 assert.equal(note.dataset.error,'true');assert.ok(!note.textContent.includes(key));
 assert.equal($('monitor-key').value,key);assert.equal($('model-base-url').value,'https://draft.invalid');
 assert.deepEqual(JSON.parse(calls.at(-1).options.body),{provider:'openai'});
}
route=()=>response({providers:cfg.providers.map(p=>({...p,catalog:{
 source:'official',updated_at:1797015600,error:'permission',stale:true}})),model_auto_update:true});
await sync.listeners.click();
assert.equal(note.dataset.error,'true');assert.match(note.textContent,/账号目录访问受限.*缓存.*官方目录.*2026/);
assert.equal($('monitor-key').value,key);
let finish;route=()=>new Promise(resolve=>{finish=()=>resolve(response({providers,model_auto_update:false}));});
const pending=sync.listeners.click();
assert.ok(sync.disabled&&auto.disabled&&$('monitor-store').disabled);
const n=calls.length;await sync.listeners.click();assert.equal(calls.length,n);
setWorkspace('events');finish();await pending;
assert.equal($('monitor-keys').hidden,true);assert.equal($('monitor-key').value,'');
assert.equal(auto.checked,true);
assert.ok(!JSON.stringify(calls).includes(key));
""")


BROWSER = r"""
const assert=require('node:assert/strict');
const {chromium}=require(process.env.RISKOPS_PLAYWRIGHT_MODULE);
const response=x=>x;let route;
""" + FIXTURE + STATUS + r"""
(async()=>{
 const parts=[];for await(const part of process.stdin)parts.push(part);
 const {html,csp}=JSON.parse(Buffer.concat(parts));
 const browser=await chromium.launch({executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE,
  headless:true,args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage']});
 try{
  for(const viewport of [{width:1440,height:880},{width:390,height:844},{width:320,height:600}]){
   const ctx=await browser.newContext({viewport,serviceWorkers:'block'});
   const errors=[],posts=[],syncs=[],state=structuredClone(cfg),key='sk-'+'synthetic-only-'.repeat(2);
   const catalog=state.providers.find(p=>p.id==='openai').models;
   // The server has sorted across sources. Grouping by source would break this order.
   const versions=['gpt-6.10-sol','gpt-6.3-astra','gpt-6.1-terra','gpt-5.6'];
   catalog.unshift(...versions.map((model,i)=>({...catalog[0],model,label:model,group:i===1?'其他预设':'账号列表'})));
   let reads=0;
   await ctx.route('**/*',async handler=>{
    const request=handler.request(),url=new URL(request.url());
    if(url.origin!=='http://console.invalid'){errors.push('external');return handler.abort();}
    if(request.method()==='POST'){
     const params=request.postDataJSON();
     if(request.headers()['x-riskops-csrf']!==state.csrf_token)errors.push('csrf');
     if(url.pathname==='/api/ai/models/refresh'||url.pathname==='/api/ai/models/auto'){
      syncs.push(params);
      if(url.pathname.endsWith('/auto'))state.model_auto_update=params.enabled;
      else{
       const item=state.providers.find(p=>p.id===params.provider);
       item.catalog={updated_at:1797015600,source:'account',error:null,stale:false};
       item.models.push({...item.models[1],model:'new-model-id',label:'New'});
      }
      return handler.fulfill({json:{model_auto_update:state.model_auto_update,providers:state.providers}});
     }
     if(url.pathname==='/api/ai/settings'){
      const item=state.providers.find(p=>p.id===params.provider);
      if(!item||item.status!=='available'||item.base_url!==params.base_url||
         params.confirm_provider!==(item.id!==state.provider))errors.push('destination');
      state.model=item.model=params.model;state.provider=item.id;
      if('key' in params)item.key_ready=params.key===key||params.key==='fixture-service-key';
      state.key_ready=item.key_ready;
     }else if(url.pathname==='/api/ai/payments')state.payments_paused=params.paused;
     else errors.push('unexpected write');
     posts.push(params);return handler.fulfill({json:{saved:true}});
    }
    if(url.pathname==='/')return handler.fulfill({contentType:'text/html',body:html,headers:{'Content-Security-Policy':csp}});
    if(url.pathname==='/api/ai/status'){reads++;return handler.fulfill({json:state});}
    if(url.pathname==='/api/notifications/unread')return handler.fulfill({json:{others:0,scans:0}});
    return handler.fulfill({json:route(url.pathname)});
   });
   const tab=await ctx.newPage();tab.setDefaultTimeout(10000);tab.on('pageerror',e=>errors.push(e.message));
   await tab.goto('http://console.invalid/');
   await tab.locator('#incidents .selectable').first().waitFor();assert.equal(reads,0);
   const entry=tab.getByRole('tab',{name:'AI 设置',exact:true});
   const box=await entry.boundingBox();
   assert.ok(box.x>=0&&box.x+box.width<=viewport.width&&box.y<240);
   await entry.click();
   const input=tab.locator('#monitor-key'),select=tab.locator('#monitor-model-select'),save=tab.locator('#monitor-store');
   await input.waitFor();assert.equal(await input.getAttribute('type'),'password');
   assert.equal(await input.inputValue(),'');assert.equal(await select.inputValue(),cfg.model);
   assert.equal(await tab.evaluate(()=>location.hash),'#ai-settings');
   assert.ok(await tab.evaluate(()=>document.documentElement.scrollWidth<=innerWidth&&
      document.getElementById('workspace-main').scrollWidth<=document.getElementById('workspace-main').clientWidth+1));
   const card=id=>tab.locator('#model-options [data-provider="'+id+'"]');
   assert.equal(await tab.locator('#model-options [role=radio]').count(),5);
   assert.deepEqual(await tab.locator('#model-options [role=radio]').evaluateAll(xs=>xs.map(x=>x.dataset.provider)),
    ['glm','deepseek','openai','claude','custom']);
   const sync=tab.locator('#model-refresh'),auto=tab.locator('#model-auto-update'),syncStatus=tab.locator('#model-sync-status');
   assert.ok(await sync.isVisible()&&await auto.isChecked());
   assert.match(await syncStatus.innerText(),/内置目录/);
   assert.equal(await card('openai').getAttribute('aria-checked'),'true');
   const cardsBox=await tab.locator('#model-options').boundingBox();
   assert.ok(cardsBox.y+cardsBox.height<=viewport.height,JSON.stringify(cardsBox));
   assert.deepEqual(await select.locator('optgroup').evaluateAll(xs=>xs.map(x=>x.label)),
    ['GPT-6 系列','GPT-5 系列','其他型号']);
   assert.deepEqual(await select.locator('option').evaluateAll(xs=>xs.map(x=>x.value)),
    [...versions,'model-standard','model-economy','__custom__']);
   assert.match(await select.locator('[value="gpt-6.3-astra"]').innerText(),/其他预设/);
   await input.fill(key);await card('deepseek').click();
   assert.equal(await input.inputValue(),'');
   assert.equal(await tab.innerText('#settings-provider'),'OpenAI');
   assert.equal(await tab.innerText('#settings-active'),'model-standard');
   assert.equal(await select.inputValue(),'deepseek-flash');
   assert.equal(await tab.inputValue('#model-base-url'),'https://api.deepseek.com');
   assert.ok(await save.isDisabled());
   await tab.check('#settings-confirm');assert.ok(await save.isEnabled());
   await select.selectOption('deepseek-v4-pro');
   assert.ok(await save.isDisabled());assert.equal(await tab.isChecked('#settings-confirm'),false);
   await input.fill('draft-deepseek');await tab.check('#settings-confirm');
   await sync.click();
   await tab.waitForFunction(()=>document.getElementById('model-sync-status').textContent.includes('更新完成'));
   assert.match(await syncStatus.innerText(),/账号目录 · 3 个模型/);
   assert.ok(await tab.isChecked('#settings-confirm'));
   assert.equal(await input.inputValue(),'draft-deepseek');assert.equal(await select.inputValue(),'deepseek-v4-pro');
   assert.equal(await select.locator('[value=new-model-id]').count(),1);
   assert.deepEqual(syncs,[{provider:'deepseek'}]);
   await card('deepseek').press('ArrowLeft');
   assert.equal(await select.inputValue(),'glm-4.6v');
   await card('glm').press('ArrowRight');
   assert.equal(await select.inputValue(),'deepseek-v4-pro');
   await card('custom').click();assert.equal(await input.isVisible(),false);
   assert.equal(await save.isEnabled(),false);assert.equal(await sync.isVisible(),false);
   await card('openai').click();assert.equal(await save.isEnabled(),true);
   assert.deepEqual(posts,[]);
   await tab.fill('#model-base-url','https://wrong.invalid');
   await input.fill(key);await save.click();
   assert.equal(await input.inputValue(),'');assert.equal(posts.length,0);
   await tab.click('#reset-model-config');assert.equal(await tab.inputValue('#model-base-url'),openai.base_url);
   await select.selectOption('model-economy');
   assert.match(await tab.innerText('#settings-price'),/0\.1/);
   await input.fill(key);await save.click();
   await tab.waitForFunction(()=>document.getElementById('settings-key-state').dataset.ready==='true');
   assert.equal(await input.inputValue(),'');
   assert.deepEqual(posts,[{...openai,model:'model-economy',key}]);
   assert.ok(!await tab.evaluate(k=>(document.body.innerText+JSON.stringify(localStorage)+JSON.stringify(sessionStorage)+location.href).includes(k),key));
   await tab.reload();await input.waitFor();assert.equal(await select.inputValue(),'model-economy');
   assert.equal(await input.inputValue(),'');
   await select.selectOption('model-standard');await save.click();
   await tab.waitForFunction(()=>document.getElementById('settings-response').textContent.includes('模型已保存'));
   assert.deepEqual(posts[1],{...openai,model:'model-standard'});assert.equal(state.key_ready,true);
   await tab.locator('#monitor-pause').click();await tab.getByRole('button',{name:'恢复付费调用'}).waitFor();
   assert.deepEqual(posts[2],{paused:true});
   await tab.locator('#monitor-pause').click();await tab.getByRole('button',{name:'暂停付费调用'}).waitFor();
   assert.deepEqual(posts[3],{paused:false});
   await card('claude').click();
   assert.equal(await tab.innerText('#settings-key-state'),'待输入密钥');
   assert.equal(await tab.inputValue('#model-base-url'),'https://api.anthropic.com/v1');
   assert.equal(await select.inputValue(),'claude-sonnet-5-5');
   await select.selectOption('__custom__');
   await tab.fill('#model-name','fixture-private-model');
   assert.match(await tab.innerText('#settings-price'),/预估/);
   await input.fill('fixture-service-key');
   await tab.check('#settings-confirm');
   await sync.click();await tab.waitForFunction(()=>document.getElementById('model-sync-status').textContent.includes('更新完成'));
   await auto.uncheck();await tab.waitForFunction(()=>document.getElementById('model-sync-status').textContent.includes('已关闭'));
   assert.equal(await select.inputValue(),'__custom__');
   assert.equal(await tab.inputValue('#model-name'),'fixture-private-model');
   assert.equal(await input.inputValue(),'fixture-service-key');
   assert.deepEqual(syncs,[{provider:'deepseek'},{provider:'claude'},{enabled:false}]);
   assert.equal(await tab.innerText('#settings-active'),'model-standard');
   await save.click();
   await tab.waitForFunction(()=>document.getElementById('settings-provider').textContent==='Claude');
   assert.equal(await input.inputValue(),'');
   assert.deepEqual(posts[4],{model:'fixture-private-model',provider:'claude',
    base_url:'https://api.anthropic.com/v1',confirm_provider:true,key:'fixture-service-key'});
   await tab.reload();await input.waitFor();
   assert.ok(!await auto.isChecked());await auto.check();
   await tab.waitForFunction(()=>document.getElementById('model-sync-status').textContent.includes('已开启'));
   assert.deepEqual(syncs[3],{enabled:true});
   assert.equal(await select.inputValue(),'__custom__');
   assert.equal(await tab.inputValue('#model-name'),'fixture-private-model');
   await tab.click('#reset-model-config');assert.equal(await select.inputValue(),'claude-sonnet-5-5');
   await card('openai').click();
   assert.equal(await tab.innerText('#settings-key-state'),'密钥已保存');
   assert.equal(await select.inputValue(),'model-standard');assert.equal(await input.inputValue(),'');
   assert.equal(await tab.isChecked('#settings-confirm'),false);
   await tab.check('#settings-confirm');await save.click();
   await tab.waitForFunction(()=>document.getElementById('settings-provider').textContent==='OpenAI');
   assert.deepEqual(posts[5],{...openai,model:'model-standard',confirm_provider:true});
   await input.fill(key);await tab.locator('#workspace-tab-incidents').click();
   assert.equal(await input.inputValue(),'');assert.equal(await tab.evaluate(()=>location.hash),'');
   await tab.goto('http://console.invalid/#ai-settings');await input.waitFor();
   assert.equal(await input.inputValue(),'');
   await entry.press('End');
   const pinned=await entry.boundingBox();
   assert.ok(pinned.x>=0&&pinned.x+pinned.width<=viewport.width);
   await entry.click();await input.waitFor();
   assert.deepEqual(errors,[]);
   await ctx.close();
  }
 }finally{await browser.close();}
})().catch(e=>{console.error(e.stack);process.exitCode=1});
"""


def test_optional_browser_settings_discovery_save_rotate_and_reload():
    node = shutil.which("node")
    if not node or not os.environ.get("RISKOPS_PLAYWRIGHT_MODULE"):
        pytest.skip("Set RISKOPS_PLAYWRIGHT_MODULE for offline settings acceptance")
    result = subprocess.run(
        [node, "-e", BROWSER],
        input=json.dumps({"html": DASHBOARD_HTML, "csp": CONTENT_SECURITY_POLICY}),
        text=True, capture_output=True, timeout=90,
    )
    assert result.returncode == 0, result.stderr
