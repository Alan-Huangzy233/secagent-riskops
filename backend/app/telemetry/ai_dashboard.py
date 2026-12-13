"""Manual-analysis controls embedded in the existing self-contained console."""

AI_PANEL = """
<div id="ai-panel" hidden><h3>AI 人工复核</h3>
<p>模型建议与规则评分分开显示。复核意见会留档，人工处置可在告警列表操作。</p>
<div id="ai-policy" hidden><p id="ai-policy-note"></p>
<button id="ai-authorize" type="button">登记已核实的作业</button></div>
<p id="ai-resolution" role="status"></p>
<p id="ai-status" role="status"></p><p id="ai-weekly" class="muted"></p><p id="ai-meta" class="muted"></p>
<div class="actions"><button id="ai-preview-button" type="button">预览分析摘要</button>
<button id="ai-start" type="button" disabled>开始分析</button>
<button id="ai-reload" type="button">刷新结果</button></div>
<pre id="ai-preview" hidden></pre><p id="ai-job-state" role="status"></p>
<div id="ai-result" hidden><p id="ai-verdict"></p><p id="ai-rationale"></p>
<details><summary>查看证据引用、校验原因与版本</summary><pre id="ai-result-details"></pre></details></div>
<div id="ai-history" class="actions"></div>
<form id="ai-feedback" hidden><label for="ai-review">复核意见</label>
<select id="ai-review"><option value="agree">同意建议</option><option value="disagree">不同意建议</option>
<option value="needs_more">需要更多证据</option></select>
<label for="ai-note">说明（可选）</label><textarea id="ai-note" maxlength="1000" rows="2"></textarea>
<button id="ai-review-save" type="submit">保存复核意见</button><p id="ai-review-status" role="status"></p></form>
</div>
"""

AI_SCRIPT = """
let aiEpoch=0,aiPreview=null,aiConfig=null,aiJob=null,aiTimer=null,aiBusy=false;
const aiDrafts=new Map(),aiSaving=new Set();
function aiReason(code){
 const labels={weekly_unknown:'周额度未核实',weekly_mismatch:'周策略或所有者不匹配',weekly_exhausted:'周余额不足',
  weekly_approval_expired:'周授权不在有效期内',clock_rollback:'所有者时钟回退',reconciliation_required:'旧账或回执待核',
  paused:'付费调用暂停',ledger_halted:'账本已暂停',credentials_unavailable:'凭据不可用',simulation_only:'仅供本地模拟',
  insufficient_budget:'日限额或月度、累计额度不足',budget_period_changed:'额度周期已切换，请重新预览',unavailable:'无法读取共享账本',
  summary_approval_required:'摘要外发未获准',scheduled_not_eligible:'定时条件不再满足'};
 return Object.hasOwn(labels,code)?labels[code]:'';
}
function aiKnownWeek(cfg){
 const w=cfg?.budget?.weekly;
 return w?.known===true&&w.unit==='micro_usd'&&w.scope==='local_owner'&&w.reason===null&&
  typeof w.simulation==='boolean'&&typeof w.timezone==='string'&&w.timezone.length>0&&
  Number.isSafeInteger(w.reset_at)&&w.reset_at>0&&w.reset_at<253402300800&&
  [w.limit,w.charged,w.reserved,w.left,w.all_reserved,w.all_unsettled,w.uncertain,w.conflicts]
   .every(v=>Number.isSafeInteger(v)&&v>=0)&&w.limit>0&&w.conflicts===0&&
  w.reserved<=w.all_reserved&&w.uncertain<=w.all_unsettled&&w.left===Math.max(0,w.limit-w.charged-w.reserved);
}
function aiCanSubmit(cfg){
 if(!cfg?.enabled)return false;
 if(cfg.mode!=='api')return ['offline','recorded'].includes(cfg.mode);
 const w=cfg.budget?.weekly,cost=cfg.reservation_micro;
 return cfg.external_calls===true&&!cfg.budget?.halted&&Array.isArray(cfg.blockers)&&!cfg.blockers.length&&
  aiKnownWeek(cfg)&&(w.simulation||cfg.paid_available===true)&&Number.isSafeInteger(cost)&&cost>0&&w.left>=cost;
}
function aiWeekText(cfg){
 if(cfg?.mode!=='api')return '';
 const w=cfg.budget?.weekly,usd=n=>Number.isSafeInteger(n)?'$'+(n/1e6).toFixed(6):'未知';
 const reason=(Array.isArray(cfg.blockers)?cfg.blockers.map(aiReason).filter(Boolean):[]).join('、');
 const parts=[w?.simulation?'合成账本，本次不会真实付费':'本机共享账本，不含其他调用方'],known=aiKnownWeek(cfg);
 parts.push(known?'本周可用 '+usd(w.left)+' / '+usd(w.limit)+'，已结 '+usd(w.charged)+'，预留 '+usd(w.reserved):'周额度未知');
 if(w&&Number.isSafeInteger(w.reset_at)&&w.reset_at>0&&w.reset_at<253402300800&&w.timezone)
  parts.push('下次重置 '+new Date(w.reset_at*1000).toISOString().slice(0,16).replace('T',' ')+' UTC（按 '+w.timezone+'）');
 if(known)parts.push('全期未结 '+w.all_unsettled+' 笔 '+usd(w.all_reserved)+'，扣费不明 '+w.uncertain+' 笔，冲突 '+w.conflicts+' 笔');
 if(known&&cfg.reservation_micro)parts.push('单次最多预留 '+usd(cfg.reservation_micro));
 if(!aiCanSubmit(cfg))parts.push((reason||'无法确认付费条件')+'，仅可免费预览');
 return parts.join(' · ');
}
function aiFeedbackEnabled(enabled){
 for(const key of ['ai-note','ai-review','ai-review-save'])$(key).disabled=!enabled;
}
function aiDetachJob(){
 if(aiJob&&!$('ai-feedback').hidden&&!aiSaving.has(aiJob.id)){
  const draft={note:$('ai-note').value,verdict:$('ai-review').value};
  if(draft.note||draft.verdict!=='agree'){
   aiDrafts.set(aiJob.id,draft);
   if(aiDrafts.size>32)aiDrafts.delete(aiDrafts.keys().next().value);
  }else aiDrafts.delete(aiJob.id);
 }
 aiJob=null;aiFeedbackEnabled(false);$('ai-feedback').hidden=true;
 $('ai-note').value='';$('ai-review').value='agree';
 $('ai-result').hidden=true;text('ai-job-state','');text('ai-review-status','');text('ai-resolution','');
}
const aiStates={queued:'等待分析',running:'分析中',recoverable:'恢复已完成的调用',complete:'分析完成，待人工复核',
 review:'需要人工复核',uncertain:'调用结果待核实，费用预留保留',budget_exhausted:'预算不足，未发起调用',
 failed:'分析失败',stale:'证据已更新，请重新预览'};
function aiClear(){
 $('ai-policy').hidden=true;text('ai-resolution','');text('ai-weekly','');
 ++aiEpoch;if(aiTimer!==null)clearTimeout(aiTimer);aiTimer=null;aiPreview=null;aiDetachJob();aiBusy=false;
 $('ai-panel').hidden=true;$('ai-preview').hidden=true;$('ai-result').hidden=true;$('ai-feedback').hidden=true;
 $('ai-start').disabled=true;$('ai-history').replaceChildren();text('ai-job-state','');text('ai-review-status','');
}
async function aiPost(path,body){
 const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
  headers:{'Content-Type':'application/json','X-RiskOps-CSRF':aiConfig?.csrf_token||''},body:JSON.stringify(body)});
 const data=await response.json().catch(()=>null);
 if(!response.ok)throw new Error(response.status===409?'证据或配置可能已变化，请重新预览后再试。':
  response.status===403?'操作校验已过期，请刷新分析区域。':data?.detail&&typeof data.detail==='string'?data.detail:'分析服务暂不可用。');
 return data;
}
function aiRenderJob(job){
 if(!job||typeof job.id!=='string'||!job.id)throw new Error('无法核实任务，请刷新。');
 if(aiJob?.id!==job.id){
  aiDetachJob();
  const draft=aiDrafts.get(job.id);
  if(draft){$('ai-note').value=draft.note;$('ai-review').value=draft.verdict;}
 }
 const resolved=job.resolution?.job_id===job.id;
 text('ai-resolution',resolved?(job.resolution.state==='resolved'?'已按 AI 授权策略结案，可在已处理列表重开。':'曾自动结案，现已重开。'):'');
 aiJob=job;text('ai-job-state',(aiStates[job.state]||job.state)+(job.stale?' · 旧版本：证据或配置已更新':''));
 $('ai-result').hidden=!job.result;
 if(job.result){
  const result=job.result,checked=result.metadata?.evidence_validation||{};
  const labels={escalate:'建议优先人工核查',dismiss:resolved?'曾通过授权核查':'可能噪声，仍待人工复核',abstain:'需要人工复核'};
  text('ai-verdict',(labels[result.verdict]||'需人工复核')+' · '+result.model);
  text('ai-rationale',result.model==='offline-review'?'这是本地流程演练，未调用模型。':
   '模型原始理由（文字尚需复核）：'+(checked.proposal?.rationale||'未取得有效理由。'));
  text('ai-result-details',JSON.stringify({revision:job.case.revision,summary:job.local.meta,
   evidence_ids:result.evidence_ids,local_references:job.local.local_refs,claims:checked.proposal?.claims||[],
   validation_reasons:checked.reasons||[],estimated_additional_usd:result.metadata?.additional_usd||0},null,2));
 }
 $('ai-feedback').hidden=['queued','running','recoverable'].includes(job.state);
 aiFeedbackEnabled(!$('ai-feedback').hidden&&!aiSaving.has(job.id));
 const reviews=(job.audit||[]).filter(row=>row.event==='reviewed');
 text('ai-review-status',reviews.length?'最近复核：'+({agree:'同意',disagree:'不同意',needs_more:'需要更多证据'}[reviews[0].details.verdict]||'已记录')+
  (reviews[0].details.note?' · '+reviews[0].details.note:''):'');
 if(job.error_code)text('ai-status','本次状态：'+(aiReason(job.error_code)||aiStates[job.state]||job.state)+'。可保留给人工处理。');
}
async function aiWatch(id,epoch=aiEpoch,attempt=0){
 try{
  const job=await get('/api/ai/jobs/'+encodeURIComponent(id));
  if(epoch!==aiEpoch)return;
  if(job.id!==id)throw new Error('任务不匹配。');
  if(!attempt)text('ai-status','已加载分析任务。');
  aiRenderJob(job);
  if(['queued','running','recoverable'].includes(job.state)){
   if(attempt<100)aiTimer=setTimeout(()=>aiWatch(id,epoch,attempt+1),3000);
   else text('ai-status','任务仍在处理中，可稍后刷新结果；再次点击相同摘要会复用该任务。');
  }
 }catch(error){if(epoch===aiEpoch)text('ai-status',error.message+' 可刷新结果，已有任务会保留。');}
}
async function loadAnalysis(id,showPreview=false){
 if(!id||id!==detailIncident)return;
 const epoch=++aiEpoch;if(aiTimer!==null)clearTimeout(aiTimer);aiTimer=null;
 $('ai-policy').hidden=true;text('ai-resolution','');text('ai-weekly','');$('ai-panel').hidden=false;$('ai-start').disabled=true;aiPreview=null;
 aiDetachJob();aiBusy=false;$('ai-authorize').disabled=false;
 $('ai-result').hidden=true;$('ai-feedback').hidden=true;$('ai-preview').hidden=true;
 text('ai-status','正在读取分析状态…');text('ai-job-state','');text('ai-review-status','');$('ai-history').replaceChildren();
 try{
  let config=await get('/api/ai/status');
  if(epoch!==aiEpoch||id!==detailIncident)return;
  aiConfig=config;$('ai-preview-button').disabled=!config.enabled;
  if(!config.enabled){text('ai-status',config.error?'分析配置暂不可用，事件仍可人工处理。':'人工 AI 分析尚未启用。');text('ai-meta','');return;}
  const preview=await get('/api/incidents/'+encodeURIComponent(id)+'/ai/preview');
  if(epoch!==aiEpoch||id!==detailIncident)return;
  aiPreview=preview;
  if(preview.execution)aiConfig=config={...config,...preview.execution};
  text('ai-weekly',aiWeekText(config));
  const expiry=preview.meta.authorization_expires;
  $('ai-policy').hidden=!config.auto_resolve;
  text('ai-policy-note','自动结案只适用于证据完整、低风险、已授权且模型高度确信的 SSH 告警。新证据会重开，不会更改防火墙。'+
   (expiry?'本次授权截止 '+when(expiry*1000)+'。':'仅在已确认本次活动属于授权作业时登记，有效一小时，仅适用于当前证据。'));
  text('ai-authorize',expiry?'撤销本次授权':'登记已核实的作业');
  const destination=config.providers?.find(p=>p.id===config.provider)?.label||config.provider||'模型服务商';
  const mode={offline:'本地流程演练，不调用模型',recorded:'录制回放，本次不调用模型',api:'将已批准的脱敏摘要发送给 '+destination}[config.mode];
  text('ai-status',mode+'。'+(showPreview?'请核对下方摘要后开始。':'先预览将用于分析的摘要。'));
  text('ai-meta','模型：'+config.model+' · 本次纳入 '+preview.meta.observed_included+' / '+preview.meta.evidence_count+
   ' 条观测 · '+({complete:'证据完整',gapped:'存在采集缺口',truncated:'摘要已截断',unknown:'完整性或部分字段未知',stale:'证据过期'}[preview.case.evidence_status]||'需复核'));
  text('ai-start',config.mode==='offline'?'提交本地演练':config.mode==='recorded'?'读取录制结果':'开始模型分析');
  text('ai-preview',JSON.stringify(preview.case,null,2));$('ai-preview').hidden=!showPreview;$('ai-start').disabled=!showPreview||!aiCanSubmit(config);
  if(config.mode==='api'&&!aiCanSubmit(config))text('ai-status','付费调用暂停，请打开导航栏的「AI 设置」核对密钥或预算。');
  for(const job of preview.history){
   const button=document.createElement('button');button.type='button';
   button.textContent=when(job.created*1000)+' · '+(aiStates[job.state]||job.state)+(job.stale?' · 旧版本':'');
   button.addEventListener('click',()=>{
    if(detailIncident!==id||aiPreview!==preview)return;
    ++aiEpoch;if(aiTimer!==null)clearTimeout(aiTimer);aiBusy=false;aiDetachJob();
    text('ai-status','正在读取历史任务…');return aiWatch(job.id);
   });
   $('ai-history').append(button);
  }
  if(preview.history.length){aiRenderJob(preview.history[0]);if(['queued','running','recoverable'].includes(preview.history[0].state))aiWatch(preview.history[0].id,epoch);}
 }catch(error){if(epoch===aiEpoch)text('ai-status',error.message+' 请刷新分析区域，原有采集和人工处置不受影响。');}
}
$('ai-authorize').addEventListener('click',async()=>{
 if(!aiConfig?.auto_resolve||!detailIncident||!aiPreview||aiBusy)return;
 const id=detailIncident,p=aiPreview,approve=!p.meta.authorization_expires,epoch=aiEpoch;
 if(approve&&!window.confirm('我已核对原始日志，确认本次活动属于已授权作业。仅授权当前证据，分析通过后可自动结案。'))return;
 aiBusy=true;$('ai-authorize').disabled=true;
 try{await aiPost('/api/incidents/'+encodeURIComponent(id)+'/ai/authorization',{preview_key:p.preview_key,approve});
  if(epoch===aiEpoch)await loadAnalysis(id,true);}
 catch(e){if(epoch===aiEpoch)text('ai-status','授权变更未通过。只支持最近一小时、同一账号的完整低风险失败记录。');}
 finally{if(epoch===aiEpoch){aiBusy=false;$('ai-authorize').disabled=false;}}
});
$('ai-preview-button').addEventListener('click',()=>loadAnalysis(detailIncident,true));
$('ai-reload').addEventListener('click',()=>loadAnalysis(detailIncident));
$('ai-start').addEventListener('click',async()=>{
 if(aiBusy||!aiPreview||!detailIncident||$('ai-start').disabled||!aiCanSubmit(aiConfig))return;
 const epoch=++aiEpoch,id=detailIncident,preview=aiPreview;aiBusy=true;aiDetachJob();$('ai-start').disabled=true;
 try{
  const job=await aiPost('/api/incidents/'+encodeURIComponent(id)+'/ai',{preview_key:preview.preview_key});
  if(epoch!==aiEpoch||id!==detailIncident)return;
  text('ai-status','任务已保存；相同证据和配置会复用此任务。');aiRenderJob(job);await aiWatch(job.id,epoch);
 }catch(error){if(epoch===aiEpoch){aiPreview=null;text('ai-status',error.message);}}
 finally{if(epoch===aiEpoch)aiBusy=false;}
});
$('ai-feedback').addEventListener('submit',async event=>{
 event.preventDefault();
 if(!aiJob||aiBusy||$('ai-feedback').hidden||$('ai-review-save').disabled||aiSaving.has(aiJob.id))return;
 const epoch=aiEpoch,id=aiJob.id,draft={verdict:$('ai-review').value,note:$('ai-note').value};
 aiDrafts.set(id,draft);aiSaving.add(id);aiFeedbackEnabled(false);
 try{
  const job=await aiPost('/api/ai/jobs/'+encodeURIComponent(id)+'/review',draft);
  if(job?.id!==id)throw new Error('复核响应与任务不符，请刷新核实。');
  aiDrafts.delete(id);
  if(aiJob?.id===id){$('ai-note').value='';$('ai-review').value='agree';}
  if(epoch!==aiEpoch||aiJob?.id!==id)return;aiRenderJob(job);text('ai-status','复核意见已保存。');
 }catch(error){if(epoch===aiEpoch)text('ai-review-status',error.message);}
 finally{aiSaving.delete(id);if(aiJob?.id===id&&!$('ai-feedback').hidden)aiFeedbackEnabled(true);}
});
"""
