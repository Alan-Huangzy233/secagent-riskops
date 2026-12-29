"""No external resources or interpolation of database content into HTML."""

from .planning_script import PLANNING
from .reading_script import READING

SCRIPT = (
    r"""
(()=>{
'use strict';
const $=id=>document.getElementById(id);
const node=(tag,value,css)=>{const n=document.createElement(tag);if(value!=null)n.textContent=value;if(css)n.className=css;return n};
const btn=(text,fn,css)=>{const n=node('button',text,css);n.type='button';n.onclick=fn;return n};
const tabNames={open:'待处理',unclaimed:'未认领',mine:'我负责',incoming:'待我接班',recheck:'待重审',overdue:'逾期',archived:'已归档',all:'全部'};
const verbs={claim:'认领',offer:'发起交班',accept:'接班',decline:'退回交班',cancel:'撤回申请',reassign:'重新认领',
 attach:'引用证据',withdraw:'撤销引用',submit:'提交归档',return:'退回复核',archive:'独立复核并归档',
 opened:'进入队列',updated:'证据已更新',reviewed:'人工处置已更新',export:'导出筛选结果'};
const states={unclaimed:'等待认领',working:'核对证据',pending:'等待接班确认',expired:'交班超时，请重新分派',
 receiver_changed:'接班人权限有变，请撤回交班',reassign:'原负责人资格有变，请重新分派',independent:'等待独立复核',
 archived:'已归档',recheck:'新证据待重审',refresh:'撤销失效引用并核对新版本'};
const labels={http:'HTTP 案件',network:'网络观察',joint:'联合修订',count:'证据条数',sources:'涉及来源',
 gaps:'证据缺口',priority:'优先级',first:'最早观察',last:'最新观察',score:'评分',evidence:'证据摘要',
 assessment:'评估依据',evidence_detail:'证据内容'};
const errors={login:'会话已失效，请返回协作台重新登录。',csrf:'会话已变化，请重新登录。',credentials:'密码未通过核验，请重试。',
 not_found:'案件不存在或当前无权查看。',invalid_note:'请填写不含控制字符的说明。',offer_expired:'交班已过期，请刷新后重新分派。',
 projection_changed:'交接状态或时限已变化，请刷新队列并重新估算。',
 version_changed:'案件版本已变化，请刷新并重新核对。',expired:'查询快照已失效，请刷新队列。',
 evidence_changed:'证据代已变化，请刷新后逐项核对。',reference_changed:'引用依据已变化，请重新核对。',case_too_large:'这个案件行数太多，不能跨班引用。',action_unavailable:'当前身份或案件状态不允许这项操作。',
 invalid_recipient:'接班人不符合当前涉及来源的接班条件。',request_conflict:'请求内容与已有回执不符，请重新核对。',
 throttled:'核验次数过多，请稍后再试。',invalid_request:'请核对输入内容和筛选条件。',refine_filters:'请先缩小导出范围。'};
const when=t=>t==null?'未知':new Date(t*1000).toISOString().replace('T',' ').slice(0,19);
const span=s=>s<60?s+' 秒':Math.floor(s/3600)+' 时 '+Math.floor(s%3600/60)+' 分';
const value=x=>x==null?'已失效':Array.isArray(x)?x.join('、')||'无':String(x).length===64?x.slice(0,12)+'…':String(x);
const gapNames={collection_gap:'采集有缺口',collection_not_caught_up:'采集尚未追平',collection_coverage_unknown:'采集覆盖范围未知',
 upstream_message_truncated:'上游消息已截断',sample_truncated:'证据样本已截断',unsupported_or_incomplete_record:'记录缺项或不受支持'};
const gapName=k=>Object.hasOwn(gapNames,k)?gapNames[k]:k;
const priority=x=>x==='unranked'?'未分级':x;
const pretty=i=>i.sources.join(' · ');
const deadline=i=>i.status==='archived'?'已完成':i.due==null?'时限未知':(i.overdue?'已逾期 · ':'截止 ')+when(i.due);
const notice=(msg,bad=false)=>{$('notice').textContent=msg;$('notice').className=bad?'warn':'muted'};
const nonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
let expiry=null;
let me=null,filters={tab:'open'},current=null,listing=null,historyPages=[],page=null,serial=0,active=null,saving=false;
async function api(path,data,soc=false){
 const init={credentials:'same-origin',redirect:'error',cache:'no-store'};
 if(data!==undefined){
  init.method='POST';init.headers={'Content-Type':'application/json','X-RiskOps-CSRF':me.csrf};
  init.body=JSON.stringify(data);
 }
 const response=await fetch((soc?'/api/soc/':'/api/team/')+path,init),result=await response.json().catch(()=>null);
 if(!response.ok||!result){const e=new Error('request');e.code=result?.code||'unavailable';e.status=response.status;throw e}
 return result;
}
const call=(op,body)=>api('shifts/'+op,body);
function resetDialog(){
 $('dialog').close();$('confirm').reset();$('err').textContent='';active=null;
 $('question').replaceChildren();$('summary').replaceChildren();
}
"""
    + PLANNING
    + READING
    + r"""
function closeCase(){
 clearReading();$('planDetail').replaceChildren();
 current=null;delete $('record').dataset.version;delete $('record').dataset.status;
 $('record').hidden=true;$('empty').hidden=false;$('desk').classList.remove('selected');
 for(const key of ['links','facts','operations','delta','timeline','candidates','caseName','revision'])$(key).replaceChildren();
 $('investigate').removeAttribute('href');
 for(const item of entries())item.removeAttribute('aria-current');
}
function wipe(){
 clearProjection();clearTimeout(expiry);expiry=null;
 resetDialog();closeCase();listing=null;remaining=[];$('groupNote').textContent='';$('desk').hidden=true;
 for(const id of ['tabs','list','pageNav','heading'])$(id).replaceChildren();
}
function problem(e){
 ++serial;wipe();notice(errors[e.code]||'无法确认最新状态，请刷新后重新核对。',true);
 if(e.status===401||e.status===403||e.status===404){
  $('filters').hidden=true;$('source').replaceChildren(new Option('全部有权来源',''));
  $('identity').textContent='';me=null;filters={tab:'open'};historyPages=[];page=null;
  $('filters').reset();$('owner').value='';$('priority').value='';separated=false;
  history.replaceState(null,'',location.pathname);
 }
}
function route(replace=true){
 const args=new URLSearchParams(filters);
 if(me?.guided&&separated)args.set('reading','single');
 if(current){args.set('case',current.incident_id);args.set('v',String(current.version))}
 history[replace?'replaceState':'pushState'](null,'',location.pathname+'#'+args);
}
function validFilters(){
 filters={tab:filters.tab};
 for(const key of ['source','owner','priority']){
  const raw=$(key).value.trim();if(raw)filters[key]=raw;
 }
}
function tabs(){
 $('tabs').replaceChildren();
 for(const [key,label] of Object.entries(tabNames)){
  const b=btn('',()=>{filters.tab=key;refresh()});
  b.dataset.tab=key;b.setAttribute('aria-pressed',String(key===filters.tab));
  b.append(node('span',label),node('strong',listing.counts[key]));$('tabs').append(b);
 }
}
function itemRow(i){
 const row=node('article',null,'entry');row.dataset.case=i.incident_id;
 const header=node('div',null,'line');
 header.append(node('strong',pretty(i)),node('span',priority(i.priority)+' · '+(i.score??'—')+' 分','badge'));
 const last=node('div',null,'line'),open=btn('查看案件',()=>openCase(i.incident_id,i.version,true),'open');
 open.dataset.open=i.incident_id;open.setAttribute('aria-label','查看案件 '+i.incident_id);
 last.append(node('span',states[i.status],i.recheck||i.stale?'amber':'teal'),open);
 if(i.estimate)row.append(projectionLine(i));
 row.append(header,node('code',i.incident_id),node('p','负责人 '+(i.owner||'暂无')+(i.target?' → '+i.target:'')+' · 等待 '+span(i.wait_seconds)),
 node('p',i.observations+' 条 SSH 证据 · '+i.linked+' 项引用 · '+(i.gaps.length+i.stale)+' 项缺口'),
 node('p',(verbs[i.recent]||i.recent)+' · '+when(i.changed)),node('p',deadline(i),i.overdue?'amber':''),last);
 return row;
}
async function changePage(to){
 page=to;
 const request=capacity;
 await refresh(null,null,true,null,request);
 if(request&&request===capacity)$('heading').focus();
}
function renderList(forecast,started){
 $('desk').hidden=false;$('filters').hidden=false;tabs();
 $('heading').textContent=tabNames[filters.tab]+' · '+listing.counts[filters.tab]+' 件';
 renderGroups();
 if(!listing.items.length)$('list').append(node('p','当前范围内没有符合条件的案件。','panel'));
 $('pageNav').replaceChildren();
 if(listing.groups||listing.projection){
  page=listing.here;
  if(listing.previous)$('pageNav').append(btn('上一页',()=>changePage(listing.previous)));
 }else if(historyPages.length)$('pageNav').append(btn('上一页',()=>{page=historyPages.pop();refresh(null,null,true)}));
 if(listing.next)$('pageNav').append(btn('下一页',()=>{if(!listing.groups&&!listing.projection)historyPages.push(page);changePage(listing.next)}));
 $('export').hidden=!me.permissions.includes('cases.export');
 $('openEstimate').hidden=!me.review_planning;
 if(forecast)showProjection(listing.projection,forecast,started);
 notice('已按当前权限核对 · '+when(listing.as_of));
}
async function refresh(id=null,version=null,retain=false,rest=null,forecast=null){
 const seq=++serial;
 if(!retain){historyPages=[];page=null}
 wipe();notice('正在更新值班队列…');
 try{
  const who=await api('me');if(seq!==serial)return;
  if(!who.shifts)throw {code:'not_found',status:404};
  if(!Number.isSafeInteger(who.lease_seconds)||who.lease_seconds<1)throw {code:'login',status:401};
  expiry=setTimeout(()=>problem({code:'login',status:401}),Math.min(900,who.lease_seconds)*1000);
  me=who;$('identity').textContent=who.name;
  $('source').replaceChildren(new Option('全部有权来源',''),...who.sources.map(s=>new Option(s,s)));
  for(const key of ['source','owner','priority'])$(key).value=filters[key]||'';
  if(filters.source&&!who.sources.includes(filters.source))throw {code:'not_found',status:404};
  const position=page?{cursor:page}:{locate:id,remaining:rest||[]};
  if(forecast&&(!who.review_planning||who.csrf!==forecast.session))throw {code:'login',status:401};
  const started=performance.now();
  const result=forecast?await call('plan',{filters,remaining_today:forecast.remaining_today,day_utc:forecast.day_utc,cursor:page}):
   who.guided?await call('groups',{...filters,...position,separated}):
   await call('list',{...filters,cursor:page});
  if(seq!==serial)return;
  listing=result;renderList(forecast,started);
  if(id)await openCase(id,version,false,rest);else route();
 }catch(e){if(seq===serial)problem(e)}
}
function addHistory(events){
 for(const event of events){
  const li=node('li');li.dataset.version=event.version;
  li.append(node('time',when(event.at)+' · v'+event.version),
   node('strong',event.actor+' · '+(verbs[event.action]||event.action)+(event.target?' → '+event.target:'')));
  if(event.reason)li.append(node('p',event.reason));
  if(event.reference)li.append(refCard(event.reference,null));
  for(const diff of event.changes||[])if(diff.field!=='new')li.append(node('p',diffText(diff)));
  $('timeline').append(li);
 }
}
function diffText(d){return (labels[d.field]||d.field)+'　'+value(d.before)+' → '+value(d.after)}
function refCard(r,op,cursor=null){
 const card=node('details',null,'ref');card.dataset.kind=r.kind;card.dataset.ref=r.reference;
 const heading=labels[r.kind]+' · '+(r.service||r.source_id||r.asset)+' · v'+r.version;
 card.append(node('summary',heading+(r.stale?' · 已失效':'')),node('code',r.id),
  node('p',r.sources.join(' · ')+' · '+r.asset),node('p',r.window.map(v=>when(v/1000000)).join(' — ')));
 if(r.kind==='network')card.append(node('p',when(r.occurred_us/1000000)+' · '+r.protocol+' / '+r.port),
  node('code','联合修订 '+r.joint));
 if(r.observations!=null)card.append(node('p',r.observations+' 条观测'+(r.complete===false?' · 时间线不完整':'')));
 if(r.reason)card.append(node('p',r.by+' · '+r.reason));
 card.append(node('code','摘要 '+r.material));
 if(op){
  const button=btn(verbs[op],()=>ask(op,r,cursor));button.dataset.act=op;card.append(button);
 }
 return card;
}
async function candidates(cursor=null){
 const seq=++serial,id=current.incident_id;
 $('candidates').replaceChildren(node('p','核对授权、登记映射及实际留存引用…'));
 try{
  const result=await call('references',{incident_id:id,version:current.version,joint_cursor:cursor});
  if(seq!==serial)return;
  const area=$('candidates');
  area.replaceChildren(node('h3','可引用的证据'),node('p','须核对资产映射、时间窗和独立依据，手动填写引用理由。'));
  if(result.incomplete)area.append(node('p','查询不完整，请继续核对或离线刷新。','amber'));
  if(!result.items.length)area.append(node('p','本页没有其他可验证的引用。'));
  for(const ref of result.items)area.append(refCard(ref,'attach',cursor));
  if(result.next)area.append(btn('继续核对联合修订',()=>candidates(result.next)));
  area.scrollIntoView({block:'nearest'});
 }catch(e){if(seq===serial)problem(e)}
}
function renderCase(i){
 current=i;
 $('record').hidden=false;$('empty').hidden=true;$('desk').classList.add('selected');
 for(const row of entries())if(row.dataset.case===i.incident_id)row.setAttribute('aria-current','true');
 $('record').dataset.version=String(i.version);$('record').dataset.status=i.status;
 $('caseName').textContent=pretty(i)+' · '+states[i.status];
 $('revision').textContent='版本 '+i.version;
 $('facts').replaceChildren(node('code',i.incident_id),
 node('p','负责人 '+(i.owner||'暂无')+(i.target?'　待接班 '+i.target:'')+' · 等待 '+span(i.wait_seconds)),
 node('p',i.archive?'已完成':(i.overdue?'已逾期 · ':'')+'案件截止 '+when(i.case_due)+(i.target?' · 接班截止 '+when(i.handoff_due):''),i.overdue?'amber':''),
 node('p',i.observations+' 条 SSH 证据 · '+priority(i.priority)+' · '+(i.score??'—')+' 分'),
 node('p',when(Date.parse(i.first)/1000)+' — '+when(Date.parse(i.last)/1000)),node('p','证据缺口　'+(i.gaps.map(gapName).join('、')||'未发现已知缺口')+(i.stale?' · '+i.stale+' 项引用已失效':'')));
 if(i.archive)$('facts').append(node('p',i.archive.submitted_by+' 提交，'+i.archive.by+' 独立复核 · '+when(i.archive.at)));
 if(i.recheck)$('facts').append(node('p','归档后证据有变化，提交前请逐项核对下方差异。','amber'));
 $('operations').replaceChildren();
 for(const op of i.actions){
  if(op==='withdraw')continue;
  const b=btn(op==='attach'?'查找证据':verbs[op],()=>op==='attach'?candidates():ask(op),
    ['claim','accept','archive','reassign','submit'].includes(op)?'primary':'');
  b.dataset.act=op;$('operations').append(b);
 }
 $('delta').replaceChildren();
 if(i.changes.length||i.recheck)$('delta').append(node('strong',i.recheck?'归档后有变化，请重新核对':'最近一次证据变化'),
  ...i.changes.map(d=>node('p',diffText(d))));
 $('investigate').href='/investigate#case='+encodeURIComponent(i.incident_id);
 $('links').replaceChildren(...i.links.map(r=>refCard(r,i.actions.includes('withdraw')?'withdraw':null)));
 if(!i.links.length)$('links').append(node('p','尚无手动关联的支持证据。'));
 $('candidates').replaceChildren();$('timeline').replaceChildren();addHistory(i.history);
 $('older').hidden=i.next_offset==null;
 $('caseName').focus();
}
async function openCase(id,version,push=false,rest=null){
 const seq=++serial;closeCase();
 try{
  const result=await call('read',{incident_id:id,version});
  if(seq!==serial)return;
  const selected=listing.items.find(x=>x.incident_id===id);
  if(listing.projection&&(!selected||selected.version!==result.version||
     selected.status!==result.status||selected.due!==result.due||selected.overdue!==result.overdue||
     JSON.stringify(selected.actions)!==JSON.stringify(result.actions)))throw {code:'projection_changed',status:409};
  const item=listing.groups&&selected;
  const needsReading=rest===null||push||result.actions.length>0;
  const view=item&&needsReading?await evidencePage(result,item,1):null;
  if(seq!==serial)return;
  renderCase(result);
  if(selected?.estimate)$('planDetail').append(projectionLine(selected));
  if(view)showReading(result,item,view);
  stageNext(result,rest);route(!push);
 }catch(e){if(seq===serial)problem(e)}
}
$('older').onclick=async()=>{
 const seq=++serial;$('older').disabled=true;
 try{
  const r=await call('read',{incident_id:current.incident_id,version:current.version,offset:current.next_offset});
  if(seq!==serial)return;
  addHistory(r.history);current.next_offset=r.next_offset;$('older').hidden=r.next_offset==null;
 }catch(e){if(seq===serial)problem(e)}finally{$('older').disabled=false}
};
function ask(action,ref=null,cursor=null){
 if(active||saving)return;
 const exp=action==='export';
 const body=exp?{filters:{...filters},snapshot:listing.snapshot}:
  {action,incident_id:current.incident_id,version:current.version,request_id:nonce()};
 if(ref)body.reference=ref.reference;
 if(cursor)body.joint_cursor=cursor;
 active={action,body};
 $('confirm').reset();$('question').textContent=verbs[action];
 $('summary').textContent=exp?'仅导出当前有权查看的脱敏列表，按服务端最新状态复核。':
  '案件 v'+current.version+' · '+(ref?labels[ref.kind]+' · '+ref.id:current.incident_id)+
  (action==='archive'?'。请独立核对证据。此操作不授予处置权。':'');
 $('targetLabel').hidden=action!=='offer';$('target').required=action==='offer';
 $('reasonLabel').hidden=exp;$('reason').required=!exp;
 $('dialog').showModal();$(exp?'proof':action==='offer'?'target':'reason').focus();
}
function download(data){
 const link=node('a'),url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
 link.href=url;link.download='riskops-duty.json';document.body.append(link);link.click();link.remove();
 setTimeout(()=>URL.revokeObjectURL(url),3000);
}
$('confirm').onsubmit=async event=>{
 event.preventDefault();if(!active||saving)return;
 const {action,body}=active,exp=action==='export';
 saving=true;$('confirmAction').disabled=$('cancel').disabled=true;$('err').textContent='';
 const input={...body,passphrase:$('proof').value};$('proof').value='';
 if(!exp)input.reason=$('reason').value.trim();
 if(action==='offer')input.target=$('target').value.trim();
 try{
  const result=await call(exp?'export':'action',input);
  if(!active||active.body!==body)return;
  resetDialog();
  if(exp){download(result);notice('已保存本机脱敏副本。')}else{
   const projected=Boolean(listing?.projection);
   await refresh(body.incident_id,result.replay?null:result.version,false,projected?null:remaining);
   if(current)notice(verbs[action]+(result.replay?' · 已核对原回执。':' · 已记录。')+
    (projected?'旧估算已清除，请按实际剩余名额重新计算。':''));
  }
 }catch(e){
  if(!active||active.body!==body)return;
  if(['credentials','invalid_recipient','invalid_note','invalid_request','throttled'].includes(e.code)){
   $('err').textContent=errors[e.code];$('proof').focus();
  }else if(!e.status||e.status>=500){
   $('err').textContent='未确认写入结果。核对说明后重新输入密码，可用原请求号重试。';
  }else problem(e);
 }finally{saving=false;$('confirmAction').disabled=$('cancel').disabled=false}
};
$('cancel').onclick=resetDialog;
$('dialog').oncancel=e=>{e.preventDefault();if(!saving)resetDialog()};
$('filters').onsubmit=e=>{e.preventDefault();validFilters();refresh()};
$('clear').onclick=()=>{filters={tab:'open'};refresh()};
$('back').onclick=()=>{
 const last=current?.incident_id;++serial;closeCase();route();
 const focus=Array.from($('list').querySelectorAll('button')).find(b=>b.dataset.open===last);
 (focus||$('heading')).focus();
};
$('refresh').onclick=()=>refresh(current?.incident_id||null);
$('export').onclick=()=>ask('export');
function restore(){
 const p=new URLSearchParams(location.hash.slice(1));
 separated=p.get('reading')==='single';
 filters={tab:Object.hasOwn(tabNames,p.get('tab'))?p.get('tab'):'open'};
 for(const key of ['source','owner','priority'])if(p.get(key))filters[key]=p.get(key);
 refresh(p.get('case'),p.has('v')?Number(p.get('v')):null);
}
if('BroadcastChannel' in window){
 const channel=new BroadcastChannel('riskops-team');channel.onmessage=()=>{problem({code:'login',status:401});location.replace('/')};
}
window.addEventListener('offline',()=>{++serial;wipe();notice('连接已断开。请恢复连接后刷新并核对最新状态。',true)});
window.addEventListener('pageshow',e=>{if(e.persisted)restore()});
window.addEventListener('popstate',restore);
window.addEventListener('pagehide',()=>{++serial;wipe()});
restore();
})();
"""
)
