"""Operator controls for paid traffic reviews, recent jobs, and key rotation."""

PANEL = """
<details id="monitor-ai" class="monitor-box">
 <summary>AI 流量分析 <span id="monitor-caption">脱敏预览与任务记录</span></summary>
 <div class="monitor-top">
  <div><strong id="monitor-model">分析服务</strong><div id="monitor-mode"></div></div>
  <div class="monitor-actions"><button id="monitor-settings" type="button">AI 设置 · 模型与密钥</button>
   <button id="monitor-load" type="button">刷新任务</button></div>
 </div>
 <div id="monitor-budget"></div>
 <div id="monitor-note" role="status"></div>
 <div class="monitor-actions">
  <button type="button" id="monitor-preview" disabled>预览当前筛选的脱敏摘要</button>
  <button type="button" id="monitor-submit" disabled>提交模型分析</button>
 </div>
 <div class="tm-sub">汇总按最近整分钟截止，仅包含匿名节点、协议、日志计数和采集限制。选中地图位置不会改变摘要范围。汇总不能直接结案或封禁。</div>
 <pre id="monitor-data" hidden></pre>
 <div id="monitor-result" role="status" hidden></div>
 <details id="monitor-history"><summary>最近 20 次分析</summary>
  <div id="monitor-jobs"></div>
 </details>
</details>
"""

STYLE = """
.monitor-box{margin:12px 0;padding:0 14px;background:#101e30;border:1px solid #31485f;border-radius:9px;line-height:1.6}
.monitor-box summary{padding:10px 0;cursor:pointer;color:#a6e6e1;font-weight:600}
#monitor-caption{margin-left:8px;color:#abbed2;font-weight:400}
.monitor-top,.monitor-actions{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:10px 0}
.monitor-top{justify-content:space-between}
#monitor-mode,#monitor-budget,#monitor-jobs{color:#c0d0e1;overflow-wrap:anywhere}
#monitor-budget{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
#monitor-budget span{padding:6px 10px;background:#192e43;border-radius:5px;font-variant-numeric:tabular-nums}
#monitor-note{color:#f5d28e;overflow-wrap:anywhere}
#monitor-data{max-height:245px;overflow:auto;padding:12px;background:#0b1625}
#monitor-result{padding:12px;background:#102f38;border-left:3px solid #73dec8;white-space:pre-wrap;overflow-wrap:anywhere}
#monitor-jobs{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:6px;max-height:270px;overflow:auto;margin:0 0 12px}
#monitor-jobs button{text-align:left;white-space:normal;overflow-wrap:anywhere}
#ai-resolution{color:#a3e8d9}
"""

SCRIPT = r"""
const monitorAI=(()=>{
 let config=null,preview=null,sequence=0,watch=null;
 const root=$('monitor-ai');
 const note=message=>text('monitor-note',message);
 const allowed=()=>aiCanSubmit(config);
 function reset(){
  sequence++;clearTimeout(watch);preview=null;
  $('monitor-data').hidden=true;$('monitor-result').hidden=true;
  $('monitor-submit').disabled=true;
 }
 async function post(path,body){
  const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
   headers:{'Content-Type':'application/json','X-RiskOps-CSRF':config?.csrf_token||''},body:JSON.stringify(body)});
  if(!response.ok)throw new Error(response.status===409?'证据或配置已变化，请重新预览。':'未能保存，请核对输入和当前权限。');
  return response.json();
 }
 function render(cfg){
  config=cfg;
  text('monitor-model',cfg.enabled?cfg.model:'未启用分析服务');
  text('monitor-caption',cfg.key_rejected?'密钥被拒绝':cfg.key_managed&&!cfg.key_ready?'待输入密钥':
    cfg.payments_paused?'付费调用已暂停':cfg.mode==='api'?(cfg.providers?.find(p=>p.id===cfg.provider)?.label||cfg.provider||'云端模型'):'本地模式');
  const schedule=cfg.background_analysis?'每 30 分钟分析近一小时流量，超出采样上限时改看最近 15 分钟。每 15 分钟最多复核一条候选告警':'仅手动提交';
  text('monitor-mode',cfg.enabled?schedule+(cfg.auto_resolve?' · 每日最多自动结案 '+cfg.auto_daily_limit+' 条已授权的低风险 SSH 告警':' · 人工处置'):'');
  $('monitor-budget').replaceChildren();
  if(cfg.mode==='api'){
   const b=cfg.budget;
   const labels=aiKnownWeek(cfg)?['今日 $'+b.today_committed_usd.toFixed(3)+' / $'+b.daily_usd,(b.period==='monthly'?'本月':'累计')+' $'+(b.charged_usd+b.reserved_usd).toFixed(3)+' / $'+b.total_usd,
    '含预留 $'+b.reserved_usd.toFixed(3)+' · 按 UTC 结算']:[];
   for(const label of [...labels,aiWeekText(cfg)]){
    const span=document.createElement('span');span.textContent=label;$('monitor-budget').append(span);
   }
  }
  text('monitor-submit',cfg.mode==='api'?'提交模型分析':cfg.mode==='offline'?'提交本地演练':'读取录制结果');
  $('monitor-preview').disabled=!cfg.traffic_enabled;
  $('monitor-submit').disabled=!allowed()||!preview?.case?.evidence?.length;
  note(cfg.key_rejected?'密钥被拒绝，已暂停新请求。请更新密钥。':cfg.payments_paused?'付费请求已暂停。':
   cfg.key_managed&&!cfg.key_ready?'请在 AI 设置中核对密钥。付费前会重新检查授权和共享预算。':
   cfg.budget?.halted?'账本已暂停，请核对超支记录。':'');
 }
 const signals={incomplete_coverage:'数据覆盖不完整',filtered_scope:'仅包含筛选范围',no_observations:'无可用观测',
  unclassified_protocol:'存在未知协议',concentrated_protocol:'单一协议占比较高'};
 const verdicts={escalate:'建议优先核查',abstain:'需要人工复核',dismiss:'倾向正常或噪声'};
 async function result(id,seq,attempt=0){
  try{
   const job=await get('/api/ai/jobs/'+encodeURIComponent(id));
   if(seq!==sequence||!root.open)return;
   const res=job.result,check=res?.metadata?.evidence_validation,info=job.case;
   $('monitor-result').hidden=false;
   const parts=[when(job.created*1000)+' · '+(aiReason(job.error_code)||aiStates[job.state]||job.state)+(job.stale?' · 历史版本':'')];
   if(info.kind==='traffic_review'){
    parts.push(info.minutes+' 分钟 · '+info.total+' 条日志 · '+(info.signals.map(s=>signals[s]||s).join(' · ')||'仅供趋势复核'));
   }
   if(res){
    parts.push((verdicts[res.verdict]||'需复核')+' · '+({high:'高',medium:'中',low:'低'}[res.confidence]||'未知')+'置信度');
    if(check?.status==='valid'&&check.proposal?.rationale)parts.push('模型说明，需复核\n'+check.proposal.rationale);
    else parts.push('摘要或证据校验未通过，保留人工复核。');
    if(job.resolution?.job_id===job.id)parts.push(job.resolution.state==='resolved'?'已按授权策略结案':'已重新打开');
    for(const e of info.evidence||[])if(e.node&&res.evidence_ids?.includes(e.event_id))
     parts.push(e.node.slice(0,9)+' · '+e.protocol+' · '+e.count+' 条');
   }
   text('monitor-result',parts.join('\n'));
   if(attempt<80&&['running','queued','recoverable'].includes(job.state))watch=setTimeout(()=>result(id,seq,attempt+1),3000);
  }catch(e){if(seq===sequence)note(e.message);}
 }
 async function load(){
  try{
   const cfg=await get('/api/ai/status');render(cfg);
   if(!cfg.enabled)return;
   const {items}=await get('/api/ai/recent');
   const list=$('monitor-jobs');list.replaceChildren();
   if(!items.length)list.textContent='暂无分析任务';
   for(const job of items){
    const btn=document.createElement('button');btn.type='button';
    btn.textContent=when(job.created*1000)+' · '+(job.kind==='traffic_review'?'流量':'SSH')+' · '+(job.automatic?'定时':'手动')+' · '+(verdicts[job.verdict]||aiStates[job.state]||job.state);
    btn.addEventListener('click',()=>{reset();return result(job.id,sequence);});list.append(btn);
    if(job.kind==='ssh'&&job.incident_id){
     const link=document.createElement('a');link.className='soc-pivot';link.textContent='查看对应告警 ↗';
     link.href='/investigate#case='+encodeURIComponent(job.incident_id)+'&job='+encodeURIComponent(job.id);
     link.target='_blank';link.rel='noopener noreferrer';list.append(link);
    }
   }
  }catch(e){note('分析状态暂不可用，请重试。');}
 }
 root.addEventListener('toggle',()=>{reset();if(root.open)return load();});
 $('monitor-load').addEventListener('click',load);
 $('monitor-settings').addEventListener('click',()=>selectWorkspace('ai-settings'));
 $('monitor-preview').addEventListener('click',async()=>{
  reset();const seq=sequence;
  const query=new URLSearchParams({minutes:$('traffic-minutes').value||'15',source_id:$('traffic-source').value||'all',protocol:$('traffic-protocol').value||'all'});
  note('正在本地汇总…');
  try{
   const data=await get('/api/ai/traffic/preview?'+query);
   if(seq!==sequence)return;
   preview=data;render({...config,...data.execution});
   const c=data.case;
   text('monitor-data',JSON.stringify(c,null,2));$('monitor-data').hidden=false;
   note(when(data.meta.scope.end_us/1000)+' 截止 · '+c.total+' 条 · '+(c.signals.map(s=>signals[s]||s).join(' · ')||'已汇总')+
    (allowed()?'。核对摘要后再提交。':'。当前仅可本地预览。'));
  }catch(e){if(seq===sequence)note('暂时无法汇总，请稍后刷新或缩短时间范围。');}
 });
 $('monitor-submit').addEventListener('click',async()=>{
  if(!preview||!allowed())return;
  const p=preview,seq=++sequence;preview=null;$('monitor-submit').disabled=true;
  try{const job=await post('/api/ai/traffic',{...p.meta.scope,preview_key:p.preview_key});
   if(seq!==sequence)return;note('已提交任务。');await result(job.id,seq);}
  catch(e){if(seq===sequence)note(e.message);}
 });
 return {reset,resume:()=>{if(root.open)return load();}};
})();
"""

SETTINGS = """
<section id="ai-settings-section" aria-labelledby="settings-title">
 <div class="settings-head">
  <div><h2 id="settings-title">AI 设置</h2><div>流量分析、告警复核和联合案件共用一组连接。</div></div>
  <button type="button" id="settings-reload">刷新状态</button>
 </div>
 <div id="settings-info" role="status">正在读取设置…</div>
 <div class="settings-layout" id="monitor-keys" hidden>
  <div class="settings-card">
   <div class="settings-top">
    <h3 id="settings-picker-title">选择服务商</h3>
    <div class="settings-current">当前使用 <strong id="settings-provider"></strong> · <span id="settings-active"></span></div>
   </div>
   <div id="model-options" role="radiogroup" aria-labelledby="settings-picker-title"></div>
   <div id="selected-model-note" role="status" hidden></div>
   <form id="settings-form" autocomplete="off" novalidate>
    <div class="settings-top">
     <h3 id="settings-connection"></h3>
     <button id="reset-model-config" type="button">恢复默认地址和模型</button>
    </div>
    <div class="settings-top model-sync-head">
     <label for="monitor-model-select">选择模型</label>
     <label id="model-auto-label"><input type="checkbox" id="model-auto-update" autocomplete="off"
      aria-describedby="model-sync-help" disabled>每日自动更新</label>
    </div>
    <div class="model-select-row">
     <select id="monitor-model-select" aria-describedby="model-sync-status settings-price" disabled></select>
     <button type="button" id="model-refresh" aria-describedby="model-sync-help" disabled>更新模型</button>
    </div>
    <div class="settings-hint" id="model-sync-status" role="status" aria-live="polite"></div>
    <div class="settings-hint" id="model-sync-help">自动更新适用于所有服务商。查询账号列表只用已保存的密钥，不发起分析或切换模型。</div>
    <div id="model-name-field" hidden>
     <label for="model-name">自定义模型 ID</label>
     <input type="text" id="model-name" autocomplete="off" autocapitalize="off" spellcheck="false"
            maxlength="160" placeholder="输入此服务商的 API 模型 ID" disabled>
    </div>
    <div id="settings-price" class="settings-hint"></div>
    <label for="model-base-url">API Base URL <span class="settings-hint">仅支持官方地址</span></label>
    <input type="url" id="model-base-url" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="256" disabled>
    <div class="settings-key-label"><label id="monitor-key-label" for="monitor-key">API 密钥</label>
     <span id="settings-key-state"></span></div>
    <input id="monitor-key" type="password" autocomplete="new-password" autocapitalize="off"
           spellcheck="false" maxlength="4096" aria-describedby="settings-key-help" disabled>
    <div id="settings-key-help" class="settings-hint">密钥按服务商分别保存在服务器，不回显。请使用 WireGuard 或 HTTPS。</div>
    <label id="settings-consent" hidden><input id="settings-confirm" type="checkbox" autocomplete="off" disabled>
     <span id="settings-confirm-label"></span></label>
    <div class="settings-submit">
     <button type="submit" id="monitor-store" disabled>保存设置</button>
     <span id="settings-cost"></span>
    </div>
    <div id="settings-response" role="status" aria-live="polite"></div>
   </form>
  </div>
  <div class="settings-side">
   <div class="settings-card" id="settings-budget">
    <div class="settings-top"><h3>共享预算</h3><span>美元 · UTC</span></div>
    <div id="settings-limits"></div>
    <div id="settings-reserved" class="settings-hint"></div>
   </div>
   <div class="settings-card">
    <div class="settings-top"><h3>分析计划</h3><span id="settings-schedule"></span></div>
    <ul id="settings-rules"></ul>
    <button type="button" id="monitor-pause" disabled>暂停付费调用</button>
    <div class="settings-hint">暂停后不再发起新请求。已提交的请求仍可能计费。</div>
   </div>
  </div>
 </div>
</section>
"""

STYLE += """
#workspace-ai-settings{padding-top:20px}
#workspace-ai-settings #ai-settings-section{background:transparent;padding:0;border:none;max-width:1190px}
#ai-settings-section{line-height:1.55;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
#ai-settings-section .settings-head,#ai-settings-section .settings-top,.settings-key-label{
 display:flex;align-items:center;justify-content:space-between;gap:6px 10px;flex-wrap:wrap;color:var(--text-muted);font-size:13px
}
#ai-settings-section .settings-head{margin-bottom:16px}
#ai-settings-section h2,#ai-settings-section h3{margin:0;font-size:16px;color:var(--text)}
#ai-settings-section h2{font-size:23px;margin-bottom:2px}
.settings-layout{display:grid;grid-template-columns:minmax(0,1.72fr) minmax(285px,1fr);gap:16px;align-items:start}
.settings-side{display:grid;gap:16px;min-width:0}
.settings-card{min-width:0;padding:20px;background:var(--bg-panel);border:1px solid var(--line);border-radius:12px}
.settings-current{font-size:12px}
#settings-provider{color:var(--mint);margin-left:4px}
#settings-active{font-family:var(--font-mono);color:var(--text)}
#model-options{display:grid;gap:9px;grid-template-columns:repeat(4,minmax(0,1fr));margin:15px 0 19px}
#model-options button{
 display:grid;grid-template-columns:30px 1fr;position:relative;gap:1px 9px;align-items:center;
 min-width:0;min-height:72px;padding:10px 12px;text-align:left;white-space:normal;border-radius:9px;
 border:1px solid var(--line-strong);background:var(--bg-elev);color:var(--text)
}
#model-options button:hover{border-color:#8fa6cb;background:var(--bg-hover)}
#model-options button[aria-checked=true]{background:var(--mint-dim);border-color:var(--mint);box-shadow:inset 0 0 0 1px var(--mint)}
#model-options button[aria-checked=true]::after{
 content:"";position:absolute;right:8px;top:8px;width:7px;height:7px;border-radius:50%;background:var(--mint)
}
#model-options button.provider-planned{
 grid-column:1/-1;display:flex;justify-content:center;align-items:center;min-height:32px;gap:9px;
 border-style:dashed;color:#bbcada;background:transparent;padding:5px 10px
}
#model-options .provider-planned :is(strong,small){align-self:center;font-size:12px}
#model-options .provider-planned .provider-symbol{display:none}
#model-options button:focus-visible{outline:2px solid #ccf9ff;outline-offset:2px}
#model-options strong{font-size:14px;align-self:end;line-height:1.4}
#model-options small{font-size:12px;color:var(--text-muted);align-self:start}
#model-options .provider-planned small{color:#f4c783}
#model-options [aria-checked=true] small{color:var(--mint)}
.provider-symbol{grid-row:span 2;display:grid;place-items:center;font-size:17px;font-weight:700;
 background:#273751;color:#c9d8ec;min-height:30px;border-radius:8px}
[data-provider=openai] .provider-symbol{background:#19594c;color:#a2ffe1}
[data-provider=deepseek] .provider-symbol{background:#1e438a;color:#bad6ff}
[data-provider=glm] .provider-symbol{background:#423464;color:#e0caff}
[data-provider=claude] .provider-symbol{background:#683826;color:#ffceb0}
#settings-form{display:block;margin:0;padding:14px 0 0;border-top:1px solid var(--line)}
#reset-model-config{font-size:13px;border:0;background:transparent;padding:4px 0;color:var(--mint)}
#reset-model-config:hover{text-decoration:underline}
#settings-key-state{padding:3px 10px;border-radius:20px;background:#463320;color:#ffd59b;font-weight:600;font-size:12px}
#settings-key-state[data-ready=true]{background:var(--mint-dim);color:var(--mint)}
#settings-form label{display:block;font-size:14px;color:var(--text);font-weight:600;margin:13px 0 6px}
.settings-key-label{margin:13px 0 6px}
#settings-form .settings-key-label label{margin:0}
#settings-form :is(input:not([type=checkbox]),select){
 width:100%;min-width:0;max-width:100%;font-size:15px;min-height:42px;padding:8px 11px
}
#settings-form #model-base-url{font:13px var(--font-mono)}
.model-select-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px}
#settings-form .model-sync-head{margin:10px 0 6px}
#settings-form .model-sync-head label{margin:0}
#settings-form #model-auto-label{
 display:flex;align-items:center;gap:7px;color:var(--text-muted);font-weight:500;cursor:pointer;
 font-size:13px;min-height:26px
}
#model-auto-update{margin:0;width:16px;height:16px;accent-color:var(--mint)}
#model-refresh{
 color:var(--mint);background:var(--mint-dim);border-color:var(--mint);padding:6px 14px;
 min-width:92px;font-weight:600;font-size:14px
}
#model-refresh:enabled:hover{background:var(--mint);color:var(--mint-ink)}
#model-sync-status{color:#bfcee1}
#model-sync-status[data-error=true]{padding:5px 8px;border-radius:5px}
#model-sync-help{font-size:12px;margin-top:3px}
#settings-form #settings-consent{
 display:flex;align-items:flex-start;gap:9px;font-size:13px;font-weight:500;line-height:1.55;
 padding:10px 12px;background:#182d40;border:1px solid #34557b;border-radius:7px;color:#d0e4ff;cursor:pointer
}
#settings-confirm{flex:none;margin:2px 0 0;width:17px;height:17px;accent-color:var(--mint)}
.settings-hint,#settings-cost,#settings-info,#settings-response,#selected-model-note{
 font-size:13px;font-weight:400;color:var(--text-muted);margin-top:6px
}
#settings-form label .settings-hint{margin-left:6px;font-size:12px}
#settings-price[data-estimate=true],#selected-model-note{color:#ffd59b}
.settings-submit{display:flex;align-items:center;flex-wrap:wrap;gap:12px;margin-top:18px}
#settings-cost{flex:1 1 165px;margin:0}
#monitor-store{background:var(--mint);color:var(--mint-ink);font-weight:650;padding:10px 22px;border-color:var(--mint);min-height:44px}
#monitor-store:enabled:hover{background:#82f2d1}
#settings-response:not(:empty),#settings-info:not(:empty){margin:12px 0 0;border-radius:7px;padding:10px 12px;background:var(--mint-dim);color:#a6f3dc}
#settings-info:not(:empty){margin-bottom:16px}
#ai-settings-section [data-error=true]:not(:empty){color:#ffdc9a;background:#372a1d}
.settings-limit{display:flex;justify-content:space-between;flex-wrap:wrap;margin-top:12px;gap:2px 8px;font-size:13px}
.settings-limit strong{font-weight:600}
#settings-limits progress{display:block;width:100%;height:8px;accent-color:var(--mint);margin-top:6px}
#settings-rules{font-size:13px;color:#c0d0e1;margin:12px 0 14px;padding-left:18px;display:grid;gap:5px}
#settings-rules li::marker{color:var(--mint)}
@media(max-width:1150px){
 #model-options button{grid-template-columns:25px 1fr;gap:1px 7px;padding:8px}
 .provider-symbol{min-height:25px;font-size:15px}
 #model-options strong{font-size:13px}
 .settings-card{padding:15px}
}
@media(max-width:1040px){.settings-layout{grid-template-columns:minmax(0,1fr)}.settings-side{grid-template-columns:1fr 1fr}}
@media(max-width:700px){
 #model-options{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:600px){
 #workspace-ai-settings{padding-top:12px}
 #ai-settings-section .settings-head{display:grid;grid-template-columns:1fr auto;gap:6px;margin-bottom:12px}
 #ai-settings-section .settings-head>div{display:contents}
 #ai-settings-section .settings-head>div>div{grid-column:1/-1;font-size:12px}
 #settings-reload{grid-column:2;grid-row:1;font-size:13px}
 .settings-card{padding:13px}.settings-layout,.settings-side{gap:12px}
 .settings-side{grid-template-columns:minmax(0,1fr)}
 #ai-settings-section h2{font-size:21px;margin-bottom:0}
 #model-options{gap:6px;margin:10px 0 13px}
 #model-options button{min-height:56px;padding:6px 9px}
 #model-refresh{min-width:78px;font-size:13px;padding:6px 9px}
 #model-sync-status{font-size:12px}
 #settings-form #model-auto-label{font-size:12px}
 #model-options small{font-size:11px}
 #model-options button[aria-checked=true]::after{width:5px;height:5px;top:5px;right:5px}
 #settings-form{padding-top:10px}
 #settings-form label,.settings-key-label{margin-top:10px}
 #settings-form :is(input:not([type=checkbox]),select),#settings-form #model-base-url{font-size:16px}
 .settings-submit{margin-top:13px;gap:8px}
 #monitor-store{width:100%}
 #settings-cost{order:-1}
 #settings-key-help,#settings-price,#settings-cost,#reset-model-config{font-size:12px}
}
"""

SCRIPT += r"""
const aiSettings=(()=>{
 const input=$('monitor-key'),select=$('monitor-model-select'),save=$('monitor-store');
 const reload=$('settings-reload'),pause=$('monitor-pause'),panel=$('monitor-keys');
 const base=$('model-base-url'),custom=$('model-name'),consent=$('settings-confirm'),reset=$('reset-model-config');
 const cards=$('model-options'),drafts=new Map(),CUSTOM='__custom__';
 const sync=$('model-refresh'),auto=$('model-auto-update');
 const names=new Map([['openai','OpenAI'],['glm','GLM'],['deepseek','DeepSeek'],['claude','Claude'],
  ['custom','其他兼容 API']]);
 const providerName=p=>names.get(p.id)||p.label||p.id;
 let cfg=null,provider=null,active=false,busy=false,visit=0,cacheTimer=null;
 function message(id,value,error=false){
  $(id).dataset.error=String(error);text(id,value);
 }
 function lock(value){
  if(value)stopWatching();
  reload.disabled=value;
  for(const button of cards.children)button.disabled=value||!cfg;
  pause.disabled=value||!cfg;
  const locked=value||!cfg||provider?.status!=='available';
  for(const field of [input,select,base,custom,consent,reset,sync,auto])field.disabled=locked;
  save.disabled=locked||(provider.id!==cfg.provider&&!consent.checked);
 }
 function selection(){
  return select.value===CUSTOM?custom.value.trim():select.value;
 }
 function displayPrice(){
  const rate=provider.models.find(item=>item.model===selection());
  const estimated=!rate||!!rate.estimated;
  const note=!rate?'自定义模型的能力和权限尚未核实。':estimated?'按保守单价估算。':'';
  $('settings-price').dataset.estimate=String(estimated);
  text('settings-price',note+(estimated?'预估每百万 token':'每百万 token')+
   ' · 输入 $'+(rate?.input_usd??30)+' / 输出 $'+(rate?.output_usd??180));
 }
 function changed(){
  if(!provider||provider.status!=='available')return;
  consent.checked=false;
  $('model-name-field').hidden=select.value!==CUSTOM;
  displayPrice();message('settings-response','');lock(busy);
 }
 function loadModels(model,preserve=false){
  const editing=preserve&&select.value===CUSTOM,groups=[];
  const series={openai:'GPT-',glm:'GLM-',claude:'Claude ',deepseek:'DeepSeek V'}[provider.id];
  // The server sorts all sources together. Only group consecutive major versions.
  for(const choice of provider.models){
   const major=choice.model.match(/[0-9]+/);
   const group=major?series+major[0]+' 系列':'其他型号';
   if(groups.at(-1)?.label!==group){
    const section=document.createElement('optgroup');section.label=group;groups.push(section);
   }
   const option=document.createElement('option');
   option.value=choice.model;
   const label=choice.label||choice.model;
   option.textContent=label.includes(choice.model)?label:label+' · '+choice.model;
   if(choice.group==='其他预设'||choice.group==='已配置')option.textContent+=' · '+choice.group;
   groups.at(-1).append(option);
  }
  const other=document.createElement('option');other.value=CUSTOM;other.textContent='自定义模型 ID…';
  select.replaceChildren(...groups,other);
  const preset=!editing&&provider.models.some(choice=>choice.model===model);
  select.value=preset?model:CUSTOM;
  if(!preserve||!preset)custom.value=preset?'':model;
  if(preserve){
   $('model-name-field').hidden=preset;
   displayPrice();
  }else changed();
 }
 function choose(item){
  if(provider===item)return;
  if(provider?.status==='available'){
   drafts.set(provider.id,{base:base.value,model:selection()});
  }
  input.value='';consent.checked=false;provider=item;
  for(const button of cards.children){
   const selected=button.dataset.provider===item.id;
   button.setAttribute('aria-checked',String(selected));button.tabIndex=selected?0:-1;
  }
  const planned=item.status!=='available';
  $('settings-form').hidden=planned;$('selected-model-note').hidden=!planned;
  if(planned){
   text('selected-model-note',providerName(item)+' 尚待接入。已启用的服务保持不变。');
   lock(busy);return;
  }
  const name=providerName(item),switching=cfg.provider!==item.id,ready=item.key_ready&&!item.key_rejected;
  text('settings-connection',name+' 连接');
  text('monitor-key-label',name+' API 密钥');
  $('settings-key-state').dataset.ready=String(ready);
  text('settings-key-state',item.key_rejected?'密钥被拒绝':ready?'密钥已保存':'待输入密钥');
  input.placeholder=ready?'留空保留 '+name+' 密钥':'输入 '+name+' API 密钥';
  $('settings-consent').hidden=!switching;
  text('settings-confirm-label','我同意将手动和定时分析的脱敏摘要发送给 '+name+'。保存后将切换服务商。');
  text('settings-cost',cfg.payments_paused?'付费调用已暂停，保存设置不会自动恢复。':
   !cfg.budget?.weekly?.known?'周额度未知，保存设置不会授权付费。':
   cfg.background_analysis?'保存有效密钥后，定时分析可能在 30 秒内计费。':'保存设置不会发起付费分析。');
  const draft=drafts.get(item.id);
  base.value=draft?.base??item.base_url;
  loadModels(draft?.model??(item.model||item.default_model));
  catalogStatus();
 }
 function renderProviders(){
  provider=null;drafts.clear();cards.replaceChildren();
  for(const item of cfg.providers){
   const button=document.createElement('button'),symbol=document.createElement('span');
   const title=document.createElement('strong'),state=document.createElement('small');
   const name=providerName(item);
   button.type='button';button.setAttribute('role','radio');button.dataset.provider=item.id;
   button.setAttribute('aria-label',item.label||name);
   symbol.setAttribute('aria-hidden','true');symbol.className='provider-symbol';
   symbol.textContent=item.id==='custom'?'+':name[0];
   title.textContent=name;
   if(item.status!=='available')button.className='provider-planned';
   state.textContent=item.status!=='available'?'待接入':item.id===cfg.provider?'使用中':
    item.key_rejected?'密钥被拒绝':item.key_ready?'密钥已保存':'未配置密钥';
   button.append(symbol,title,state);
   button.addEventListener('click',()=>{if(!busy&&active)choose(item);});
   button.addEventListener('keydown',event=>{
    if(!active||busy)return;
    const count=cfg.providers.length,index=cfg.providers.indexOf(item);
    const key=event.key;
    if(!['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End'].includes(key))return;
    event.preventDefault();
    const next=key==='Home'?0:key==='End'?count-1:(index+(['ArrowRight','ArrowDown'].includes(key)?1:-1)+count)%count;
    choose(cfg.providers[next]);cards.children[next].focus();
   });
   cards.append(button);
  }
  choose(cfg.providers.find(item=>item.id===cfg.provider));
 }
 function budget(b){
  $('settings-budget').hidden=false;
  const limits=$('settings-limits');limits.replaceChildren();
  if(!aiKnownWeek(cfg)){text('settings-reserved',aiWeekText(cfg));return;}
  for(const [label,used,limit] of [['今日',b.today_committed_usd,b.daily_usd],
      [b.period==='monthly'?'本月':'累计',b.charged_usd+b.reserved_usd,b.total_usd]]){
   const row=document.createElement('div'),name=document.createElement('span');
   const amount=document.createElement('strong'),meter=document.createElement('progress');
   row.className='settings-limit';name.textContent=label;
   amount.textContent='$'+used.toFixed(3)+' / $'+limit;
   row.append(name,amount);meter.setAttribute('aria-label',label+'预算已用');
   meter.max=limit;meter.value=used;limits.append(row,meter);
  }
  text('settings-reserved','已含 $'+b.reserved_usd.toFixed(3)+' 预留费用。'+(b.halted?'账本已暂停，请核对超支记录。':'')+aiWeekText(cfg));
 }
 function render(data){
  const providers=data.providers;
  if(!data.enabled||!data.key_managed||data.mode!=='api'||!Array.isArray(providers)||!data.csrf_token||
     new Set(providers.map(p=>p.id)).size!==providers.length||
     !providers.some(p=>p.id===data.provider&&p.status==='available')||
     providers.some(p=>p.status==='available'&&
      (!['openai','deepseek','glm','claude'].includes(p.id)||!Array.isArray(p.models)||!p.base_url||!p.default_model))){
   message('settings-info','当前服务没有可用的模型配置。请刷新状态或检查服务器设置。',true);
   return;
  }
  cfg=data;renderProviders();
  const name=providerName(provider),ready=cfg.key_ready&&!cfg.key_rejected;
  text('settings-provider',name);text('settings-active',cfg.model);
  text('settings-schedule',cfg.payments_paused?'付费已暂停':!ready?'等待密钥':!aiCanSubmit(cfg)?'仅免费预览':cfg.background_analysis?'定时运行':'手动运行');
  const rules=$('settings-rules');rules.replaceChildren();
  const items=cfg.background_analysis?['每 30 分钟汇总近一小时流量。超过采样上限时改看近 15 分钟。','每 15 分钟最多复核一条候选告警。']:['仅手动提交分析。'];
  items.push(cfg.auto_resolve?'每天最多自动结案 '+cfg.auto_daily_limit+' 条已授权的低风险 SSH 告警。':'告警由人工处置。');
  for(const line of items){const li=document.createElement('li');li.textContent=line;rules.append(li);}
  budget(cfg.budget);text('monitor-pause',cfg.payments_paused?'恢复付费调用':'暂停付费调用');
  const warning=provider.model_retired?'当前模型已下线，分析已暂停。请选择可用的模型并保存。':
   cfg.key_rejected?name+' 拒绝了上次请求。请核对密钥和模型权限。':'';
  message('settings-info',warning,!!warning);
  panel.hidden=false;
 }
 async function read(token,saved=''){
  try{
   const data=await get('/api/ai/status');
   if(!active||token!==visit)return;
   cfg=null;panel.hidden=true;render(data);
   message('settings-response',saved);
  }catch{
   if(!active||token!==visit)return;
   cfg=null;panel.hidden=true;
   message('settings-info',(saved?'已保存，但未能读取最新状态。':'无法读取 AI 设置。')+'请刷新状态重试。',true);
  }
 }
 function finish(token){
  busy=false;lock(false);
  if(active&&token!==visit)open();
  else watchCatalog(cfg?.providers.some(p=>p.catalog?.stale&&!p.catalog.error)?10000:60000);
 }
 async function open(){
  active=true;const token=++visit;
  input.value='';panel.hidden=true;cfg=null;
  message('settings-info','正在读取设置…');message('settings-response','');
  if(busy)return;
  busy=true;lock(true);
  try{await read(token);}finally{finish(token);}
 }
 function leave(){
  stopWatching();active=false;visit++;cfg=null;provider=null;drafts.clear();input.value='';consent.checked=false;panel.hidden=true;
 }
 function post(path,body){
  return fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
   headers:{'Content-Type':'application/json','X-RiskOps-CSRF':cfg.csrf_token},body:JSON.stringify(body)});
 }
 function catalogStatus(note='',failed=false){
  auto.checked=!!cfg.model_auto_update;
  const info=provider.catalog||{},source={account:'账号目录',official:'官方目录',builtin:'内置目录'}[info.source]||'内置目录';
  const when=info.updated_at?new Date(info.updated_at*1000).toLocaleString('zh-CN',
   {year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false}):'尚未更新';
  const problem={permission:'账号目录访问受限',busy:'正在更新，请稍后重试',invalid:'目录格式异常',
   unavailable:'目录暂不可用',rate_limit:'更新频率受限'}[info.error]||(info.error?'未能更新目录':'');
  const total=provider.models.length,listed=info.source==='builtin'?total:info.listed_count??total;
  const count=listed+' 个模型'+(total>listed?' + '+(total-listed)+' 个其他预设':'');
  const label=(info.stale&&info.updated_at?'缓存 · ':'')+source+' · '+count+' · '+when;
  const messageText=[note,problem,label].filter(Boolean).join(' · ');
  message('model-sync-status',messageText,failed||!!problem||!!info.stale);
 }
 function applyCatalog(result){
  if(!Array.isArray(result.providers)||typeof result.model_auto_update!=='boolean')throw new Error();
  // Only refresh directory fields. Draft keys, consent, model and URL belong to this form.
  const lists=new Map(result.providers.map(item=>[item.id,item]));
  if(!Array.isArray(lists.get(provider.id)?.models))throw new Error();
  const changed=JSON.stringify(provider.models)!==JSON.stringify(lists.get(provider.id).models);
  cfg.model_auto_update=result.model_auto_update;
  for(const item of cfg.providers){
   const fresh=lists.get(item.id);
   if(!Array.isArray(fresh?.models))continue;
   item.models=fresh.models;item.catalog=fresh.catalog;
  }
  if(changed&&provider.status==='available')loadModels(select.value===CUSTOM?custom.value:select.value,true);
 }
 function stopWatching(){clearTimeout(cacheTimer);cacheTimer=null;}
 function watchCatalog(delay){
  stopWatching();
  if(!active||busy||!cfg?.model_auto_update)return;
  // This reads the server cache only. Writes and navigation invalidate in-flight reads.
  const timer=setTimeout(async()=>{
   if(timer!==cacheTimer)return;
   try{
    if(document.hidden)return;
    const result=await get('/api/ai/status');
    if(timer!==cacheTimer)return;
    applyCatalog(result);
    if(provider.status==='available')catalogStatus();
   }catch{
    if(timer===cacheTimer&&provider.status==='available')catalogStatus('暂时无法读取最新目录',true);
   }finally{if(timer===cacheTimer)watchCatalog(60000);}
  },delay);
  cacheTimer=timer;
 }
 async function syncModels(manual){
  if(!active||busy||!cfg||provider?.status!=='available')return;
  const token=visit,body=manual?{provider:provider.id}:{enabled:auto.checked};
  busy=true;lock(true);
  message('model-sync-status',manual?'正在更新 '+providerName(provider)+' 模型列表…':'正在保存自动更新设置…');
  try{
   const response=await post(manual?'/api/ai/models/refresh':'/api/ai/models/auto',body);
   if(!active||token!==visit)return;
   if(!response.ok){
    const reason=response.status===429?'请间隔 10 秒再更新':response.status===409?'正在更新或密钥已变更，请稍后重试':
     [401,403].includes(response.status)?'权限已失效，请重新登录':'操作失败，请稍后重试';
    catalogStatus(reason,true);return;
   }
   const result=await response.json();
   if(!active||token!==visit)return;
   applyCatalog(result);
   const note=manual?(provider.catalog?.error||provider.catalog?.stale?'':'更新完成'):
    cfg.model_auto_update?'已开启每日自动更新':'已关闭每日自动更新';
   catalogStatus(note);
  }catch{
   if(active&&token===visit)catalogStatus('未能确认结果，请刷新状态后核对',true);
  }finally{finish(token);}
 }
 sync.addEventListener('click',()=>syncModels(true));
 auto.addEventListener('change',()=>syncModels(false));
 async function update(path,body,saved){
  const token=visit;
  busy=true;lock(true);message('settings-response','正在保存…');
  try{
   const reply=await post(path,body);
   if(!active||token!==visit)return;
   if(!reply.ok){
    const reason=reply.status===409?'分析正在进行，请等待任务完成后再切换模型。':
     [401,403].includes(reply.status)?'权限已失效，请刷新页面重新登录。':'未能保存。请检查模型是否可用，且不同服务商使用各自的密钥。';
    message('settings-response',reason,true);return;
   }
   monitorAI.reset();
   await read(token,saved);
  }catch{
   if(active&&token===visit)message('settings-response','无法确认保存结果，请刷新状态后核对。',true);
  }finally{finish(token);}
 }
 $('settings-form').addEventListener('submit',event=>{
  event.preventDefault();
  if(!active||busy||!cfg||provider?.status!=='available')return;
  const key=input.value.trim();input.value='';
  const switching=provider.id!==cfg.provider;
  if(switching&&!consent.checked)return message('settings-response','请先确认分析摘要的接收方。',true);
  const model=selection();
  if(!/^[A-Za-z0-9][A-Za-z0-9_.\/:@-]{0,159}$/.test(model)||/^(sk-|bearer|https?:)/i.test(model)||
      (select.value!==CUSTOM&&!provider.models.some(item=>item.model===model))){
   return message('settings-response','请核对所选服务商的模型 ID。',true);
  }
  const url=base.value.trim().replace(/\/+$/,'');
  const path={openai:'/responses',deepseek:'/chat/completions',glm:'/chat/completions',claude:'/messages'}[provider.id];
  if(url!==provider.base_url&&url!==provider.base_url+path){
   return message('settings-response','仅支持所选服务商的官方地址。请恢复默认地址和模型。',true);
  }
  if((provider.id!=='claude'&&key.startsWith('sk-ant-'))||
     (provider.id!=='openai'&&/^sk-(proj-|svcacct-)/.test(key))){
   return message('settings-response','这把密钥属于其他服务商。请核对当前服务商并重新输入。',true);
  }
  if(key&&(!/^[!-~]{1,4096}$/.test(key)||(provider.id==='openai'&&!/^sk-[a-zA-Z0-9_-]{20,500}$/.test(key)))){
   return message('settings-response','请检查 '+providerName(provider)+' API 密钥格式。',true);
  }
  const body={provider:provider.id,model,base_url:provider.base_url,confirm_provider:switching};
  if(key)body.key=key;
  const note=key?'模型和密钥已保存。首次分析时校验密钥与模型权限。':
   provider.key_ready?'模型已保存，该服务商的密钥保持不变。':'模型已保存。请添加该服务商的有效密钥以启用分析。';
  return update('/api/ai/settings',body,providerName(provider)+' '+note);
 });
 reset.addEventListener('click',()=>{
  if(!active||busy||provider?.status!=='available')return;
  base.value=provider.base_url;loadModels(provider.default_model);
 });
 consent.addEventListener('change',()=>lock(busy));
 select.addEventListener('change',changed);
 custom.addEventListener('input',changed);
 base.addEventListener('input',changed);
 pause.addEventListener('click',()=>{
  input.value='';
  if(!active||busy||!cfg)return;
  const paused=!cfg.payments_paused;
  return update('/api/ai/payments',{paused},paused?'新付费请求已暂停。':'已解除付费暂停。');
 });
 reload.addEventListener('click',open);
 if(typeof window!=='undefined')window.addEventListener('pagehide',()=>{input.value='';});
 return {open,leave};
})();
"""
