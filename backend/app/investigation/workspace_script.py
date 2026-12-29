SCRIPT = r"""
'use strict';
(()=>{
const $=id=>document.getElementById(id);
const el=(name,txt,cls)=>{const node=document.createElement(name);if(txt!==undefined)node.textContent=txt;if(cls)node.className=cls;return node};
const button=(txt,fn,cls)=>{const node=el('button',txt,cls);node.type='button';node.addEventListener('click',fn);return node};
function option(menu,name,value){const o=el('option',name);o.value=value;menu.append(o)}
const show=(node,value)=>node.hidden=!value;
const tag=(txt,cls='')=>el('span',txt,'badge '+cls);
const panel=(title,id)=>{const section=el('section',undefined,'panel');if(id)section.id=id;section.append(el('h2',title));return section};
function facts(parent,rows){
 const dl=el('dl');
 for(const [k,v] of rows)if(v!==undefined&&v!==null&&v!=='')dl.append(el('dt',k),el('dd',String(v)));
 if(dl.childElementCount)parent.append(dl);
}
function disclosure(parent,label,child){
 const d=el('details');d.append(el('summary',label),child);parent.append(d);return d;
}
function line(parent,...nodes){const l=el('div',undefined,'line');l.append(...nodes);parent.append(l);return l}
const names={ssh:'SSH 告警',events:'SSH 日志',network:'网络观察',http:'HTTP 案件',http_events:'HTTP 观察'};
const states={pending:'待复核',acknowledged:'已知晓',resolved:'已解决',unknown:'未知',ok:'已读取',no_match:'保留范围内无匹配',
 unavailable:'来源暂不可用或尚未配置',forbidden:'无权查看此来源',outside_filter:'无符合筛选的来源',outside_scope:'无可核验的映射或查看权限',
 timeout:'查询超时或达到读取预算，请缩短范围后重试',expired:'数据、索引或快照已过期，请重新查询',
 ip_required:'输入完整 IP 后查询',incomplete:'覆盖不完整',unsupported:'尚未支持',invalid_note:'请填写复核意见',
 incompatible_filters:'这些筛选条件不能一起使用',invalid_query:'请核对完整 IP 和起止时间，最长 7 天',
 evidence_changed:'案件已变化，请刷新后重新核对',case_too_large:'这个案件行数太多，不能申请审批、导出或跨班引用',not_found:'未找到可查看的案件',login:'登录已过期，请返回控制台重新登录',
 disabled:'未启用',configured:'已配置',blocked:'有条件未满足',offline_only:'当前为离线模式',budget_restricted:'无预算权限',
 paused:'已暂停付费分析',credentials_unavailable:'凭据缺失或不可用',insufficient_budget:'预算不足',ledger_halted:'账本暂停',
 weekly_unknown:'周额度未知',weekly_exhausted:'周余额不足',weekly_approval_expired:'周额度授权不在有效期',
 weekly_mismatch:'额度归属或授权不一致',clock_rollback:'账本时钟回退',budget_period_changed:'预算周期已变化',
 simulation_only:'仅限离线模拟',reconciliation_required:'存在待对账费用',summary_approval_required:'摘要尚未获准',
 summary_unavailable:'摘要不可用',incomplete_evidence:'证据不完整',no_eligible_incident:'无符合条件的新告警',
 submission_unavailable:'未能提交',scheduled_not_eligible:'已处置、证据变化或不在调度窗口',expired_slot:'调度时段已过期',
 complete:'完成',review:'需复核',queued:'排队中',running:'处理中',recoverable:'可恢复',skipped:'已跳过',stale:'已过期',
 escalate:'建议升级',dismiss:'建议降级',abstain:'拒答，交人工复核',agree:'同意',disagree:'不同意',needs_more:'需要更多证据',
 auth_failure:'认证失败',invalid_user:'无效账号',auth_success:'认证成功',preauth_abort:'认证前断开',ssh_failure:'认证失败',
 collection_gap:'采集有缺口',collection_not_caught_up:'采集尚未追平',collection_coverage_unknown:'覆盖范围未知',
 upstream_message_truncated:'上游消息截断',sample_truncated:'证据样本截断',unsupported_or_incomplete_record:'记录缺项或不受支持',
 invalid_analysis_record:'分析回执损坏，需人工复核',budget_exhausted:'预算不足',uncertain:'结果未知',recording_missing:'缺少录制结果',
 linked:'存在映射证据',partial:'部分证据',unmatched:'未匹配',retracted:'已撤回',burst:'密集失败',success_after_failures:'失败后成功',
 slow_scan:'低频尝试',multi_account:'多账号尝试',cross_source:'跨来源尝试',
 manual:'人工复核',ai:'AI 策略',new_evidence:'新增证据',low:'低',medium:'中',high:'高',reviewed:'已复核',valid:'校验通过'};
const titleOf=row=>row.title?.startsWith('SSH authentication activity from ')?'SSH 认证活动':row.title;
const scoringReason=value=>value.replace('login succeeded after failed attempts','多次失败后登录成功')
 .replace(/attempts against (\d+) existing non-root account\(s\)/,'涉及 $1 个已知非 root 账号')
 .replace(/activity on (\d+) hosts/,'在 $1 个节点上观察到活动')
 .replace(/persisted for ([.\d]+) h/,'持续 $1 小时')
 .replace(/(\d+) failed-authentication records/,'$1 条认证失败记录');
const name=k=>Object.hasOwn(states,k)?states[k]:String(k||'未知');
const date=t=>t==null?'未记录':new Date(t).toLocaleString('zh-CN',{hour12:false,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const local=t=>new Date(t-new Date(t).getTimezoneOffset()*60000).toISOString().slice(0,19);
const millis=r=>r.occurred_us==null?Date.parse(r.occurred):r.occurred_us/1000;
const received=r=>date(r.received_us==null?r.received:r.received_us/1000);
const usd=n=>n==null?'未知':'$'+Number(n).toFixed(6);
let context=null,sequence=0,controller=null,current=null,lastControl=null,applied=null;
const drafts=new Map(),saving=new Set(),pages=new Map();
const params=new URLSearchParams(location.hash.slice(1));
if(location.hash)history.replaceState(null,'',location.pathname);
function announce(msg,bad=false,again=null){
 $('banner').textContent=msg;$('banner').className=bad?'warn':'muted';
 $('retry').replaceChildren();if(again)$('retry').append(button('重试',again));
}
function next(){
 if(controller)controller.abort();
 controller=new AbortController();return ++sequence;
}
async function api(path,body,signal){
 const init={cache:'no-store',credentials:'same-origin',signal};
 if(body!==undefined){init.method='POST';init.headers={'Content-Type':'application/json','X-RiskOps-CSRF':context.csrf};init.body=JSON.stringify(body)}
 const res=await fetch('/api/soc'+path,init);
 const data=await res.json().catch(()=>null);
 if(!res.ok||!data)throw new Error(name(res.status===401?'login':res.status===403?'forbidden':data?.code||'unavailable'));
 return data;
}
const error=e=>e instanceof TypeError?'连接失败，请重试。':e.message||'暂时无法读取数据。';
async function reauthorize(){
 if(context.pilot)return true;
 const seq=sequence;
 try{
  const now=await api('',undefined,controller.signal);
  if(seq!==sequence)return false;
  if(now.actor===context.actor&&now.csrf===context.csrf&&now.evidence_epoch===context.evidence_epoch&&
     JSON.stringify(now.sources)===JSON.stringify(context.sources))return true;
 }catch(e){if(seq!==sequence)return false}
 pages.clear();drafts.clear();$('results').replaceChildren();$('recent').replaceChildren();
 $('record').replaceChildren();announce('会话、授权或证据已变化，请重新打开查询。',true);
 location.replace('/');return false;
}
async function groups(q,signal){
 if(q.channel!=='http_events')return api('/search',q,signal);
 const {channel,...query}=q;
 const result=await api('/http/timeline',query,signal);
 return {query,groups:[{...result,kind:channel,key:channel}]};
}
function setTime(hours){const end=Date.now();$('end').value=local(end);$('start').value=local(end-hours*3600000)}
function filters(){
 const q={};for(const key of ['channel','node','source','protocol','service','triage'])if($(key).value)q[key]=$(key).value;
 if($('peer').value.trim())q.ip=$('peer').value.trim();
 const start=new Date($('start').value),end=new Date($('end').value);
 if(!Number.isFinite(start.valueOf())||!Number.isFinite(end.valueOf())||start>end||end-start>604800000)throw new Error(name('invalid_query'));
 q.start=start.toISOString();q.end=end.toISOString();return q;
}
function configureFilters(changed){
 const channel=$('channel').value;
 const family=channel==='events'?'ssh':channel==='http_events'?'http':channel;
 if(changed==='channel')for(const id of ['source','service','triage','protocol'])$(id).value='';
 if(changed==='source')for(const id of ['service','triage','protocol'])$(id).value='';
 const type=$('source').value.split('/')[0]||family;
 const needed={service:'http',protocol:'network',triage:'ssh'};
 for(const key of Object.keys(needed)){
  const unavailable=type!=='all'&&type!==needed[key]||key==='triage'&&channel==='events';
  if(unavailable||needed[changed]&&changed!==key&&$(changed).value)$(key).value='';
  $(key).disabled=unavailable;
 }
 for(const item of $('source').options){
  if(!item.value)continue;
  const entry=context.sources.find(s=>s.key===item.value);
  item.disabled=channel!=='all'&&entry.channel!==family||!!$('node').value&&$('node').value!==entry.node;
  if(item.disabled&&item.selected){$('source').value='';return configureFilters('source')}
 }
}
function displayStatus(parent,status){
 parent.replaceChildren();
 if(status.mode==='restricted'){
  parent.append(el('p',status.paid_available===true?'付费分析可用':'付费分析不可用'));
  return;
 }
 facts(parent,[['当前模型',status.model||'未配置'],['定时分析',name(status.scheduler_state||'disabled')],
  ['最近调度',status.schedule?date(status.schedule.at*1000)+' · '+name(status.schedule.state)+(status.schedule.error_code?' · '+name(status.schedule.error_code):''):'无可见记录']]);
 const w=status.budget?.weekly;
 const reset=Number.isSafeInteger(w?.reset_at)&&w.reset_at>0&&w.reset_at<253402300800?
  new Date(w.reset_at*1000).toISOString().slice(0,16).replace('T',' ')+' UTC（按 '+w.timezone+'）':'未知';
 if(w?.known===true){
  const b=status.budget,micro=n=>Number.isSafeInteger(n)?n.toLocaleString('zh-CN')+' 微美元':'未知';
  facts(parent,[['费用范围',w.simulation?'仅离线模拟':'本机共享账本'],['本周余量',micro(w.left)],
   ['本周已结',micro(w.charged)],['本周预留',micro(w.reserved)],['周重置',reset],
   ['全期未结',micro(w.all_reserved)+' · '+w.all_unsettled+' 笔'],['扣费不明',w.uncertain+' 笔'],['冲突',w.conflicts+' 笔']]);
  facts(parent,[['今日余量',usd(b.daily_left_usd)],[b.period==='monthly'?'月度余量':'总额余量',usd(b.left_usd)],
   ['未结预留',usd(b.reserved_usd)+' · '+b.unsettled+' 笔'],['预计预留',usd(status.estimated_usd)]]);
 }else if(status.budget){
  facts(parent,[['周额度','未知'],['周重置',reset]]);
 }
 if(status.mode==='api')parent.append(el('p',status.paid_available===true?'付费分析可用':'付费分析不可用'));
 if(status.blockers.length)parent.append(el('div',status.blockers.map(name).join(' · '),'note notice'));
 parent.append(el('p','此处仅免费预览，不提交任务。预算以账本再次核对为准。','explain'));
}
function displayRecent(list){
 const parent=$('recent');parent.replaceChildren();
 if(!list?.length)parent.append(el('small',list?'暂无可见任务':'历史暂不可用'));
 for(const job of list||[]){
  const btn=button('',()=>openCase('ssh',job.incident_id,btn,job.id),'recentBtn');
  btn.append(el('strong',name(job.state)+' · '+date(job.created*1000)),el('code',job.incident_id));
  parent.append(btn);
 }
}
function httpFacts(parent,row){
 facts(parent,[['节点 / 服务',row.node+' / '+row.service_id],['连接对端',row.src_ip],
   ['发生时间',date(row.occurred)],['采集时间',date(row.collected)],['首次接收',received(row)],
   ['证据编号',row.event_id],['首次批次',row.batch_id||'未记录']]);
 parent.append(el('small','连接对端可能是代理。不从转发头推断客户端身份。'));
}
function httpObservation(item,row,summary){
 summary.append(el('small','采集 '+date(row.collected)),el('small',row.node));
 const panel=el('div');panel.setAttribute('role','status');
 const inspect=button('核验证据',async()=>{
  if(inspect.disabled)return;
  if(panel.childElementCount){panel.replaceChildren();inspect.textContent='核验证据';return}
  const seq=sequence;panel.textContent='正在核验…';inspect.disabled=true;
  const {source_id,service_id,event_id,version}=row;
  try{
   const saved=await api('/http/event',{source_id,service_id,event_id,version},controller.signal);
   if(seq!==sequence||!item.isConnected)return;
   panel.replaceChildren();httpFacts(panel,saved);inspect.textContent='收起证据';
  }catch(e){if(seq===sequence)panel.textContent=error(e)}
  finally{inspect.disabled=false}
 });
 item.append(inspect,panel);panel.className='reference';
}
function displayRow(parent,kind,row){
 const item=el('article',undefined,'result'),title=el('div'),when=el('div'),evaluation=el('div');item.dataset.id=row.incident_id||row.event_id;
 title.append(el('strong',titleOf(row)||name(row.event_type||row.protocol)),el('span',row.src_ip,'mono'),
              el('small',(row.source_ids?.join(' · ')||row.source_id)+(row.service_id?' / '+row.service_id:'')));
 when.append(el('time',date(millis(row))),el('small',row.registered?'建案 '+date(row.registered):row.updated?'修订 '+date(row.updated):'接收 '+received(row)));
 if(row.incident_id){
  evaluation.append(tag(row.score==null?'未评分':row.score+' 分',row.score>=30?'amber':''),
     el('small',kind==='ssh'?name(row.triage):'v'+row.revision+' · '+(row.active?'有效':'已撤回')));
  const btn=button('查看案件',()=>openCase(kind,row.incident_id,btn,null,kind==='http'?String(row.revision):null));
  btn.setAttribute('aria-label','查看案件 '+row.incident_id);btn.dataset.open=row.incident_id;
  item.append(title,when,evaluation,btn);
 }else if(kind==='http_events'){
  item.append(title,when,evaluation);httpObservation(item,row,evaluation);
 }else{
  evaluation.append(el('small',kind==='network'?'目标端口 '+(row.dst_port??'未知'):'SSH 观察'));
  if(row.coverage?.length)evaluation.append(tag('字段有限','amber'));
  item.append(title,when,evaluation);disclosure(item,'证据引用',el('code',row.event_id));
 }
 parent.append(item);
}
function renderGroup(slot,focus=false){
 const g=slot.active,parent=slot.node;
 parent.replaceChildren();const title=el('h3',names[g.kind]+(g.kind==='network'&&g.sources.length?' / '+g.sources[0]:''));title.tabIndex=-1;
 line(parent,title,tag(g.items.length?'本页 '+g.items.length+' 条':name(g.status),g.items.length?'teal':''));
 parent.append(el('p',g.note+(g.observed_ip?' 当前地址 '+g.observed_ip:'')+' · 仅限留存数据，覆盖不完整'));
 if(g.projection){
  const p=g.projection;
  if(p.backlog!=null)parent.append(el('small','本来源待索引 '+(p.backlog_at_least?'至少 ':'')+p.backlog+' 条'));
  if(p.action==='offline_refresh'){
   parent.append(el('p','索引待刷新。当前结果无法核实，请勿按零条处理。','warn'));
   const guide=el('div');
   guide.append(el('p','由维护员在隔离的合成副本执行。刷新完成后重新查询。'),
    el('code','python scripts/build_soc_projection.py --source-copy "$NETWORK_COPY" --output "$INDEX_PATH" --refresh'));
   disclosure(parent,'查看离线刷新步骤',guide);
  }else if(p.action==='restart')parent.append(el('p','上一页已失效，请重新查询。','warn'));
 }
 if(g.known_gap)parent.append(el('p','所选时间窗存在已知采集缺口。','warn'));
 if(g.oldest_last_receipt||g.last_receipt_us)parent.append(el('p','最近接收（取各来源中最早者） '+date(g.oldest_last_receipt||g.last_receipt_us/1000)));
 if(!g.items.length)parent.append(el('div',name(g.status),'empty '+(['timeout','expired','unavailable'].includes(g.status)?'warn':'muted')));
 for(const row of g.items)displayRow(parent,g.kind,row);
 const pager=el('div',undefined,'actions pager');
 if(slot.history.length)pager.append(button('上一页',async e=>{
  const btn=e.currentTarget;if(btn.disabled||slot.busy)return;btn.disabled=true;
  if(await reauthorize()&&slot.active===g){slot.active=slot.history.pop();renderGroup(slot,true)}
  else btn.disabled=false;
 }));
 if(slot.history.length||g.next)pager.append(el('small','第 '+(slot.history.length+1)+' 页'));
 if(g.next)pager.append(button('下一页',e=>loadNext(slot,e.currentTarget)));
 if(['timeout','expired','unavailable'].includes(g.status))pager.append(button('重新查询',()=>lookup(applied)));
 parent.append(pager);if(focus)title.focus();
}
async function loadNext(slot,btn){
 if(btn.disabled||slot.busy||!applied)return;
 const before=slot.active,seq=sequence;slot.busy=true;btn.disabled=true;btn.textContent='读取中…';
 let msg=slot.node.querySelector('[role="status"]');
 if(!msg){msg=el('p',undefined,'warn');msg.setAttribute('role','status');slot.node.append(msg)}
 msg.replaceChildren();
 try{
  const data=await groups({...applied,cursor:before.next},controller.signal);
  if(seq!==sequence||slot.active!==before)return;
  const [page]=data.groups;
  if(!page||page.key!==before.key||page.status!=='ok')throw new Error(name(page?.status||'expired'));
  slot.history.push(before);slot.active=page;renderGroup(slot,true);
 }catch(e){
  if(seq===sequence&&slot.active===before)msg.append(error(e)+' ',button('重新查询',()=>lookup(applied)));
 }finally{
  slot.busy=false;btn.disabled=false;btn.textContent='下一页';
 }
}
async function lookup(q){
 const seq=next();$('run').disabled=true;pages.clear();applied=null;
 $('results').replaceChildren(el('p','正在检索各来源…','panel'));$('asof').textContent='';$('querySummary').textContent='';
 $('results').setAttribute('aria-busy','true');announce('正在查询保留数据…');
 try{
  const result=await groups(q,controller.signal);
  if(seq!==sequence)return;
  applied=q;$('results').replaceChildren();$('asof').textContent='快照 · '+date(Date.now());
  if(window.matchMedia('(max-width:600px)').matches)$('advanced').open=false;
  $('querySummary').textContent=[result.query.ip||'未指定地址',date(q.start)+' – '+date(q.end),q.source,q.node,q.protocol,q.service,q.triage?name(q.triage):''].filter(Boolean).join(' · ');
  for(const g of result.groups){
   const slot={node:el('section',undefined,'panel group'),active:g,history:[],busy:false};
   slot.node.dataset.group=g.key;pages.set(g.key,slot);$('results').append(slot.node);renderGroup(slot);
  }
  const failed=result.groups.filter(g=>['timeout','unavailable','expired'].includes(g.status)).length;
  announce(failed?'已有 '+failed+' 组未能完成，请查看各组状态。':'已读取当前可见范围。',!!failed);
 }catch(e){
  if(seq!==sequence)return;
  $('results').replaceChildren(el('p',error(e),'warn'),button('重试查询',()=>lookup(q)));announce(error(e),true);
 }finally{if(seq===sequence){$('run').disabled=false;$('results').setAttribute('aria-busy','false')}}
}

const stepTo=(view,lines,obs,label)=>button(label,()=>openCase('ssh',view.case.incident_id,null,null,view.case.version,1,'已读取这些行。',undefined,
 {lines,...(obs?{line:obs.event_id,line_source:obs.source_id}:{})}));
function timeline(view,left){
 const c=view.case,box=panel('证据时间线','timeline'),many=view.lines;
 box.append(el('p','按发生时间排列。跨来源的多条观察可能来自同一活动。未保存的接收时间标为未记录。','explain'));
 if(many)box.append(el('p','这个案件有 '+many.total+' 行，这里显示 '+view.events.length+' 行'+(many.gap?'：最早的 '+many.gap+' 行和最新的 '+(view.events.length-many.gap)+' 行':'')
  +'。行数太多，不逐行核对，数字来自每次入库时的统计。'+(many.gap||!view.joint.items.length?'':'映射观察见开头。'),'note'));
 const gapAfter=many&&many.gap?view.events[many.gap-1]:null;
 const byTime=(a,b)=>millis(a)-millis(b)||a.source_id.localeCompare(b.source_id)||a.event_id.localeCompare(b.event_id);
 const mapped=[],ordered=[];
 if(view.page===1&&(!many||many.gap))for(const joint of view.joint.items)mapped.push(...joint.network);
 if(!many)ordered.push(...[...view.events,...mapped].sort(byTime));
 else{ // The lines keep the order of the answer, so that the gap stands where it belongs.
  mapped.sort(byTime);
  for(const obs of view.events){while(mapped.length&&millis(mapped[0])<millis(obs))ordered.push(mapped.shift());ordered.push(obs)}
  ordered.push(...mapped);
 }
 const list=el('ol',undefined,'trailList');
 for(const obs of ordered){
  const row=el('li');row.dataset.kind=obs.kind;
  line(row,el('strong',obs.kind.toUpperCase()+' · '+(obs.kind==='network'?'映射观察':name(obs.event_type))),el('time',date(millis(obs))));
  row.append(el('small',obs.source_id+(obs.kind==='http'?' · 采集 '+date(obs.collected)+' · 首次':' · ')+'接收 '+received(obs)));
  const ref=el('div');
  if(obs.kind==='http')httpFacts(ref,obs);
  else facts(ref,[['证据编号',obs.event_id],['记录摘要',obs.record_hash],['联合案件',obs.case_id],['修订',obs.revision]]);
  disclosure(row,'查看证据引用',ref);list.append(row);
  if(obs===gapAfter){
   const gap=el('li',undefined,'gap');gap.append(el('strong','中间还有 '+(many.total-view.events.length)+' 行'),
    stepTo(view,'after',obs,'接着往后看'),stepTo(view,'before',view.events[many.gap],'从最新的往前看'));list.append(gap);
  }
 }
 if(!ordered.length)box.append(el('p','本版没有可显示的证据。'));
 box.append(list);
 const total=many?1:Math.max(1,Math.ceil(c.evidence_count/40));
 if(many){
  const p=el('div',undefined,'actions');
  if(!many.gap){
   if(many.before)p.append(stepTo(view,'first',null,'最早的行'),stepTo(view,'before',view.events[0],'更早的行'));
   if(many.after)p.append(stepTo(view,'after',view.events.at(-1),'更晚的行'),stepTo(view,'last',null,'最新的行'));
   p.append(button('回到开头和最新',()=>openCase('ssh',c.incident_id)));
  }
  box.append(p);
 }
 if(total>1){
  const p=el('div',undefined,'actions');
  for(const change of [-1,1]){
   if(change===1)p.append(el('small',view.page+' / '+total+' 页 · 映射观察见首页'));
   if(view.page+change>=1&&view.page+change<=total)p.append(button(change<0?'上一页证据':'下一页证据',
     ()=>openCase(view.channel,c.incident_id,null,null,c.version,view.page+change,'',c.export_version)));
  }
  box.append(p);
 }
 left.append(box);
}
function related(view,parent){
 const box=panel('关联案件','related');
 if(!view.joint.items.length)box.append(el('p',name(view.joint.status)+'。仅有相同地址时不建立关联。','explain'));
 for(const item of view.joint.items){
  box.append(el('h3',item.asset+' · 第 '+item.revision+' 版 · '+name(item.state)),el('code',item.case_id));
  const ev=item.evidence;
  for(const [key,label] of [['support','支持证据'],['conflicts','矛盾证据'],['missing','缺失与限制']]){
   box.append(el('h4',label));if(!ev[key].length)box.append(el('small','本版未记录'));
   for(const msg of ev[key])box.append(el('p',msg,'note'+(key==='support'?'':' notice')));
  }
  if(item.limited)box.append(el('small','只显示本联合案件前 20 条网络观察。'));
 }
 if(view.joint.status==='incomplete'){
  const why={timeline:'保存的时间线或留存引用有缺口，请核对来源后刷新。',timeout:'查询超时，结果不完整。',
   budget:'到达本次读取上限，结果不完整。',window:'候选案件未全部核对。'};
  box.append(el('p',why[view.joint.reason]||'候选案件或证据未全部显示。','warn'));
  if(view.joint.next)box.append(button('继续核对关联案件',e=>continueJoint(view,e.currentTarget),'primary'));
  box.append(button('重新查询案件',()=>openCase('ssh',view.case.incident_id)));
 }
 parent.append(box);
}
async function continueJoint(view,btn){
 if(current!==view||btn.disabled)return;
 const seq=sequence,c=view.case;btn.disabled=true;
 try{
  const next=await api('/case',{incident_id:c.incident_id,version:c.version,joint_cursor:view.joint.next},controller.signal);
  if(seq!==sequence||current!==view)return;
  if(next.case.incident_id!==c.incident_id||next.case.version!==c.version)throw new Error(name('evidence_changed'));
  next.joint.items=[...view.joint.items,...next.joint.items];
  current=next;renderCase(next,null);
  const target=$('related');target.tabIndex=-1;target.focus();target.scrollIntoView({block:'start'});
  announce(next.joint.next?'本次核对结束，可继续读取。':'已读取该快照中可核对的关联案件。');
 }catch(e){
  if(seq!==sequence)return;
  current=null;$('record').replaceChildren(el('p',error(e),'warn'),button('重新查询案件',()=>openCase('ssh',c.incident_id)));
 }
}
function explainAI(view,right,selected){
 const ai=view.ai;if(!ai)return;
 const box=panel('模型建议与校验','explanation'),info=el('div');displayStatus(info,ai.status);box.append(info);
 box.append(el('h4','免费证据预览'),el('small','观察样本 '+ai.sample_count+' / '+ai.evidence_count+' · 已隐藏原始消息、账号与地址'));
 if(ai.summary)disclosure(box,'查看本地摘要',el('pre',JSON.stringify(ai.summary,null,2)));
 else box.append(el('p','摘要暂不可用，请核对左侧规则事实。'));
 if(ai.gaps.length)box.append(el('div',ai.gaps.map(name).join(' · '),'note notice'));
 if(ai.history==='unavailable')box.append(el('div','历史读取失败，请刷新案件后重试。','note notice'));
 if(!ai.jobs.length)box.append(el('p','暂无可见 SSH 分析结果。'));
 else{
  const label=el('label','任务历史');const menu=el('select');menu.id='jobList';
  for(const job of ai.jobs)option(menu,date(job.created*1000)+' · '+name(job.state)+' · '+job.id.slice(0,8),job.id);
  if(selected&&ai.jobs.some(j=>j.id===selected))menu.value=selected;
  if(selected&&menu.value!==selected)box.append(el('p','该任务未在本案最近 20 条记录中。','warn'));
  const out=el('div');out.id='job';label.append(menu);box.append(label,out);
  function render(){
   out.replaceChildren();
   const job=ai.jobs.find(j=>j.id===menu.value);
   if(!job)return;
   out.dataset.id=job.id;
   if(job.stale)out.append(el('div','旧版任务 · 证据或配置已变化，不沿用结论。','note notice'));
   facts(out,[['任务编号',job.id],['任务模型',job.model],['摘要版本',job.revision],['提交方式',job.scheduled?'定时':'手动'],
              ['排队时间',job.wait_seconds==null?'未知':job.wait_seconds+' 秒'],['任务状态',name(job.state)],['跳过或错误',job.error?name(job.error):'']]);
   out.append(el('h4','模型原建议 · 尚需核实'));
   out.append(el('div',job.proposal?name(job.proposal.verdict)+'\n'+(job.model==='offline-review'?'本地流程演练，未调用模型。':job.proposal.rationale):'无可用建议','note'));
   out.append(el('h4','证据校验结论'),el('div',job.validated?name(job.validated.verdict)+' · '+name(job.validated.confidence)+'置信度':'未通过或暂无记录','note'));
   for(const reason of job.validated?.reasons||[])out.append(el('p',name(reason)));
   for(const ref of job.references)out.append(el('p',ref.alias+' → '+(ref.source?ref.source+' / '+ref.event:'登记上下文'),'mono'));
   out.append(el('small','校验结果不授权处置。'));
   if(job.reviews.length)out.append(el('h4','任务复核意见'));
   for(const r of job.reviews)out.append(el('div',date(r.at*1000)+' · '+r.actor+' · '+name(r.verdict)+' · '+r.note,'note'));
  }
  menu.addEventListener('change',render);render();
 }
 right.append(box);
}
function httpExport(view,box){
 const form=el('form'),proof=el('input'),label=el('label','再次输入当前账号密码以导出本版摘要');
 proof.type='password';proof.id='httpProof';proof.autocomplete='current-password';proof.required=true;proof.maxLength=256;
 const submit=el('button','导出脱敏摘要','primary');submit.type='submit';
 const msg=el('p');msg.setAttribute('role','status');
 label.append(proof);form.append(label,submit,msg);box.append(form);
 form.addEventListener('submit',async e=>{
  e.preventDefault();
  if(current!==view||submit.disabled)return;
  const seq=sequence,body=JSON.stringify({incident_id:view.case.incident_id,version:view.case.export_version,passphrase:proof.value});
  proof.value='';submit.disabled=true;msg.textContent='正在核对授权与证据…';
  try{
   const response=await fetch('/api/team/http/export',{method:'POST',cache:'no-store',credentials:'same-origin',
    headers:{'Content-Type':'application/json','X-RiskOps-CSRF':context.csrf},body,signal:controller.signal});
   const data=await response.json();
   if(current!==view||seq!==sequence)return;
   if(!response.ok)throw new Error(name(data.code||'unavailable'));
   if(data.export_version!==view.case.export_version)throw new Error(name('evidence_changed'));
   const a=el('a','下载摘要'),url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
   a.href=url;a.download='http-evidence.json';box.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
   msg.textContent='已记录本次导出，请核对下载的文件。';
  }catch(e){if(current===view)msg.textContent=error(e)}
  finally{submit.disabled=false}
 });
}
function reviewPanel(view,parent){
 const c=view.case,box=panel('人工复核','decisions');
 if(view.channel!=='ssh'){
  box.append(el('p','仅查看登记服务的 HTTP 案件。连接对端可能是代理，不能据此确认身份。'));
  if(context.http_export&&c.export_version)httpExport(view,box);
  parent.append(box);return;
 }
 const key=c.incident_id+'/'+c.version;
 if(view.review_allowed){
  const form=el('form');form.id='review';
  const dest=el('label','操作员决定'),menu=el('select');menu.id='decision';
  for(const k of ['acknowledged','resolved','pending'])if(k!==c.triage&&(c.triage!=='resolved'||k==='pending'))option(menu,k==='pending'?'重开 · 待复核':name(k),k);
  dest.append(menu);const label=el('label','复核意见（必填，最多 300 字）'),note=el('textarea');note.maxLength=300;note.required=true;note.id='note';label.append(note);
  const proof=el('input');proof.type='password';proof.id='reviewProof';proof.autocomplete='current-password';proof.maxLength=256;
  const proofLabel=el('label','再次输入当前账号密码以确认本次复核');proofLabel.append(proof);
  if(!context.pilot)proof.required=true;
  const send=el('button','保存决定','primary');send.type='submit';send.id='save';
  const msg=el('div');msg.id='saveState';msg.setAttribute('role','status');
  const draft=drafts.get(key);if(draft){note.value=draft.note;menu.value=draft.state}
  function saveDraft(){drafts.set(key,{state:menu.value,note:note.value});if(drafts.size>30)drafts.delete(drafts.keys().next().value)}
  menu.addEventListener('change',saveDraft);note.addEventListener('input',saveDraft);
  function busy(value){proof.disabled=send.disabled=note.disabled=menu.disabled=value}
  busy(saving.has(key));
  if(saving.has(key))msg.append('先前提交仍在核实。',button('刷新案件',()=>openCase('ssh',c.incident_id)));
  form.addEventListener('submit',async e=>{
   e.preventDefault();
   if(current!==view||saving.has(key)||send.disabled)return;
   if(!note.value.trim()){msg.textContent='请填写复核意见。';note.focus();return}
   const command={incident_id:c.incident_id,version:c.version,state:menu.value,note:note.value.trim()};
   if(!context.pilot){command.passphrase=proof.value;proof.value=''}
   saveDraft();saving.add(key);busy(true);msg.textContent='正在保存…';
   try{
    const saved=await api('/review',command);
    if(!saved.changed||saved.incident_id!==c.incident_id||saved.state!==command.state)throw new Error('无法核实保存结果，请刷新。');
    drafts.delete(key);
    for(const slot of pages.values())for(const g of [slot.active,...slot.history]){
     for(const row of g.items)if(row.incident_id===c.incident_id){row.triage=command.state}
     if(slot.active===g)for(const item of slot.node.querySelectorAll('[data-id]'))if(item.dataset.id===c.incident_id){
      const label=item.children[2]?.querySelector('small');if(label)label.textContent=name(command.state);
     }
    }
    if(current===view)await openCase('ssh',c.incident_id,null,null,null,1,'已保存。列表保留原查询位置，重新查询可更新筛选。');
   }catch(err){
    if(current===view){
     msg.replaceChildren(error(err)+' 请先核对记录。',button('刷新案件',()=>openCase('ssh',c.incident_id)));
     busy(false);
    }
   }finally{saving.delete(key)}
  });
  form.append(dest,label);if(!context.pilot)form.append(proofLabel);form.append(send,msg);box.append(form);
 }else box.append(el('p','当前身份只可查看复核记录。'));
 if(!context.pilot){
  const action=el('a',view.review_allowed&&c.triage==='acknowledged'&&!view.lines?'前往协作台申请审批 →':'在协作台查看可用操作 →');
  action.id='teamCase';action.href='/#case='+encodeURIComponent(c.incident_id);box.append(action);
 }
 box.append(el('h4','决定与重开记录'));
 if(!c.log.length)box.append(el('small','暂无人工复核记录。'));
 for(const row of c.log){
  const section=el('div',undefined,'review');section.append(el('strong',name(row.from_state)+' → '+(row.to_state==='pending'?'重开':name(row.to_state))),
    el('p',date(row.at)+' · '+row.actor+' · '+name(row.cause),'explain'));
  if(row.note)section.append(el('div',row.note,'note'));
  if(row.reference)section.append(el('code',row.reference));
  box.append(section);
 }
 if(c.more_reviews)box.append(el('small','仅显示最近 50 条记录。'));
 parent.append(box);
}

function renderCase(view,job){
 const r=$('record');r.replaceChildren();
 const c=view.case,hero=el('section',undefined,'panel caseHero'),title=el('h1',titleOf(c));title.id='caseTitle';title.tabIndex=-1;
 line(hero,title,tag(c.triage?name(c.triage):'HTTP · 第 '+c.version+' 版','teal'));
 line(hero,el('strong',c.src_ip,'mono'),el('span',c.source_ids.join(' · ')+(c.service_id?' / '+c.service_id:''),'muted'));
 const versions=el('div');facts(versions,[['案件编号',c.incident_id],['证据摘要',c.evidence_sha256||'行数太多，未计算'],['当前版本',c.version]]);
 disclosure(hero,'案件与证据版本',versions);
 const left=el('div'),right=el('div'),grid=el('div',undefined,'detailGrid'),rules=panel('规则事实与评分','rules');
 const a=c.assessment;
 facts(rules,[['证据时间',date(c.first_seen)+' — '+date(c.last_seen)],['观察数量',c.evidence_count],
  ['失败 / 成功',c.failure_count!=null?c.failure_count+' / '+c.success_count:null],
  ['评分',a.score==null?'未评分':a.score+' 分 · '+(a.priority||'优先级未知')+(a.threshold!=null?' · 阈值 '+a.threshold:'')]]);
 for(const rule of c.rules){
  const item=el('div',undefined,'rule');item.append(el('strong',rule.label||name(rule.rule_id)),el('small',' · v'+rule.rule_version+' · '+rule.window_seconds+' 秒'));
  if(rule.reason)disclosure(item,'原始规则说明',el('p',rule.reason));rules.append(item);
 }
 for(const reason of a.reasons||[])rules.append(el('div',typeof reason==='string'?scoringReason(reason):reason.criteria||reason.label||'参见规则说明','note'));
 if(c.gaps.length)rules.append(el('div',c.gaps.map(name).join(' · '),'note notice'));
 else rules.append(el('small','当前版本未记录额外缺口，完整覆盖仍未经证实。'));
 left.append(rules);timeline(view,left);related(view,left);explainAI(view,right,job);reviewPanel(view,right);
 grid.append(left,right);r.append(hero,grid);
 const jump=el('nav',undefined,'actions');jump.setAttribute('aria-label','案件内容');
 for(const [id,label] of [['timeline','证据'],['related','关联'],['explanation','模型依据'],['decisions','复核']]){
  const dest=$(id);if(dest)jump.append(button(label,()=>{dest.tabIndex=-1;dest.focus();dest.scrollIntoView({block:'start'})},'subtle'));
 }
 hero.append(jump);title.focus({preventScroll:true});window.scrollTo(0,0);
}
async function openCase(channel,id,control=null,job=null,version=null,page=1,msg='',http_snapshot=undefined,step={}){
 const seq=next();current=null;
 if(control)lastControl=control;
 show($('explore'),false);show($('inspection'),true);
 $('record').replaceChildren(el('p','正在核对证据与版本…','panel'));$('back').focus();announce('正在读取案件…');
 try{
  const view=await api('/case',{channel,incident_id:id,version,page,http_snapshot,...step},controller.signal);
  if(seq!==sequence)return;
  if(view.channel!==channel||view.requested_id!==id||!view.case?.incident_id)throw new Error('案件编号无法核实。');
  current=view;renderCase(view,job);announce(msg||'已读取案件。此页不会提交模型任务。');
  if(step.lines){const lines=$('timeline');lines.tabIndex=-1;lines.focus({preventScroll:true});lines.scrollIntoView({block:'start'})}
 }catch(e){
  if(seq!==sequence)return;
  current=null;$('record').replaceChildren(el('p',error(e),'warn'),button('刷新案件',()=>openCase(channel,id,null,job)));
  if(step.lines&&error(e)!==name('evidence_changed'))$('record').append(button('再试一次',()=>openCase(channel,id,null,job,version,page,msg,http_snapshot,step)));
  announce('未能打开案件，请重试或返回列表。',true);
 }
}
async function back(){
 if($('inspection').hidden)return;
 next();current=null;$('record').replaceChildren();
 if(!await reauthorize())return;
 show($('inspection'),false);show($('explore'),true);$('run').disabled=false;
 if(!applied)lookup(filters());else announce('已返回原查询快照，重新查询可获取最新记录。');
 if(lastControl?.isConnected)lastControl.focus();else $('heading').focus();
 lastControl=null;
}
async function init(){
 const seq=next();
 try{
  const data=await api('',undefined,controller.signal);if(seq!==sequence)return;context=data;
  $('home').textContent=data.pilot?'返回控制台':'返回协作台';
  if(!data.pilot&&'BroadcastChannel' in window){
   const channel=new BroadcastChannel('riskops-team');
   channel.onmessage=()=>location.replace('/');
  }
  $('operator').textContent=data.actor;$('scope').textContent='可见来源 '+data.sources.length+' 个';
  if(data.http_timeline&&data.sources.some(s=>s.channel==='http')){
   option($('channel'),'HTTP 观察','http_events');
   $('coverageNote').textContent='选择 HTTP 观察按发生时间核对采集、首次接收和批次。连接对端可能是代理。地址与端口不能证明访问成功。';
  }
  for(const s of data.sources)option($('source'),s.channel.toUpperCase()+' / '+s.id,s.key);
  for(const n of new Set(data.sources.map(s=>s.node)))option($('node'),n,n);
  for(const name of new Set(data.sources.flatMap(s=>s.services)))option($('service'),name,name);
  for(const p of data.protocols)option($('protocol'),p,p);
  displayStatus($('aiStatus'),data.ai);displayRecent(data.recent);
  show($('explore'),true);setTime(24);$('peer').value=(params.get('ip')||'').slice(0,45);
  $('advanced').open=!window.matchMedia('(max-width:600px)').matches;
  if(params.has('case'))await openCase('ssh',params.get('case'),null,params.get('job'));
  else await lookup(filters());
 }catch(e){if(seq===sequence)announce(error(e),true,init)}
}
$('lookup').addEventListener('submit',e=>{
 e.preventDefault();
 try{lookup(filters())}catch(err){announce(error(err),true);$('peer').focus()}
});
for(const node of document.querySelectorAll('[data-hours]'))node.addEventListener('click',()=>setTime(Number(node.dataset.hours)));
for(const node of document.querySelectorAll('select'))node.addEventListener('change',()=>configureFilters(node.id));
$('resetFilters').addEventListener('click',()=>{$('lookup').reset();setTime(24);configureFilters('channel');$('peer').focus()});
$('back').addEventListener('click',back);
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!e.defaultPrevented)back()});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
init();
})();
"""
