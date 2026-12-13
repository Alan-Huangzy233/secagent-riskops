"""Static code. No file contents, session secrets or fragments in URL queries."""

SCRIPT = r"""
(()=>{
'use strict';
const $=s=>document.getElementById(s);
const make=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n};
const labels={
 handoff:'待接班',overdue:'逾期',evidence:'证据变化',recheck:'待重审',unassigned:'待分派',review:'待独立复核',
 pending:'等待接班',expired:'接班已超时',independent:'待独立复核',receiver_changed:'接班资格变化',unclaimed:'未认领',
 reassign:'需重新分派',working:'跟进中',archived:'已归档',refresh:'引用待核实',newer_version:'班次结束后有更新',
 updated:'证据换代',attach:'新增引用',withdraw:'撤销引用',uncertain:'扣费待核',conflict:'回执冲突',
 reserved:'仍有预留',overrun:'超出原预留',self:'本人',independent_reviewer:'独立复核人',current_team:'当前有权人员',
 eligible_analyst:'有权分析员',budget_owner:'预算负责人'
};
const duties={respond:'确认或退回交接',renew:'重新安排交接',review:'独立复核',complete:'已完成',
 assign:'认领或重新分派',verify:'核对新证据',continue:'继续跟进',reopen:'重查当前版本',reconcile:'在原账本核对回执'};
const messages={
 login:'会话已失效，请返回协作台重新登录。',csrf:'会话已变化，请重新登录。',credentials:'口令未通过核验。',
 not_found:'无法访问这份记录，请核对当前权限。',forbidden:'当前权限不允许查看这份记录。',
 version_changed:'版本或授权已经变化，请重新生成摘要。', invalid_window:'请填写已结束的 UTC 班次，范围不超过 24 小时。',
 invalid_request:'请核对班次格式或文件内容。',refine_filters:'超出本地核对范围，请缩小时间范围或改用值班台逐项核对。',
 bad_file:'文件内容与核对记录不符，已停止显示。',offline:'连接已断开，恢复后请刷新页面。'
};
const label=x=>labels[x]||String(x||'未分派');
const stamp=t=>new Date(t*1000).toISOString().slice(0,19).replace('T',' ');
function seconds(id){
 const text=$(id).value.trim(), value=Date.parse(text.replace(' ','T')+'Z')/1000;
 if(!Number.isSafeInteger(value)||stamp(value)!==text)throw {code:'invalid_window'};
 return value;
}
let me,version=0,expiry;
const fileText=data=>JSON.stringify(data,null,2)+'\n';
function say(text,warn=false){$('notice').setAttribute('role',warn?'alert':'status');$('notice').textContent=text}
function erase(){
 $('detail').replaceChildren();$('detail').hidden=true;$('overview').hidden=true;
 for(const id of ['cards','stats','range','total','metric','verified'])$(id).replaceChildren();
 $('empty').hidden=true;
}
function buttons(on){$('make').disabled=$('check').disabled=!on}
function lock(){
 ++version;clearTimeout(expiry);me=null;erase();$('briefForm').hidden=true;$('briefForm').reset();
 $('scope').textContent='隔离演练 · 本地文件';$('explain').textContent='请返回协作台核对身份。';
}
function problem(e){
 erase();$('proof').value='';$('local').value='';
 if(['login','csrf','offline','forbidden'].includes(e.code))lock();
 say(messages[e.code]||'暂时无法核对，未生成任何文件。',true);
}
async function api(path,body){
 const init={credentials:'same-origin',redirect:'error',cache:'no-store'};
 if(body!==undefined){
  init.method='POST';init.headers={'Content-Type':'application/json','X-RiskOps-CSRF':me.csrf};
  init.body=JSON.stringify(body);
 }
 const r=await fetch('/api/team/'+path,init), value=await r.json().catch(()=>null);
 if(!r.ok||!value)throw {code:value?.code||'unavailable'};
 return value;
}
function nextLine(item){
 const res=item.next?label(item.next)+' · '+duties[item.action]:duties[item.action];
 return make('p','下一步　'+res,'next');
}
function money(parent,item){
 const billed=item.charged_micro==null?'未知':String(item.charged_micro);
 parent.append(make('p','原预留 '+item.reserved_micro+'　已结 '+billed+'　待核预留 '+item.outstanding_micro+' 微美元'));
}
function assigned(parent,item){
 if(item.owner)parent.append(make('p','当前负责　'+label(item.owner)));
 if(item.receiver)parent.append(make('p','等待回应　'+label(item.receiver)));
 if(item.due)parent.append(make('p','时限　'+stamp(item.due)+' UTC',item.overdue?'warn':''));
 else if(!['newer_version','archived'].includes(item.status))parent.append(make('p','时限未配置'));
}
function card(item,fees){
 const box=make('article'), row=make('div',null,'row');
 const link=make('a',fees?'核对归档版本':'核对案件版本');
 link.href=item.link;link.setAttribute('data-check',item.alias);
 const title=make('h3',item.alias);row.append(title,link);box.append(row);
 const badges=fees?[item.status]:[item.status,...item.flags.filter(k=>k!==item.status&&k!=='handoff')];
 const tags=make('p');
 for(const key of new Set(badges)){tags.append(make('span',label(key),key==='overdue'?'tag late':'tag'),document.createTextNode(' '))}
 box.append(tags);
 if(fees)money(box,item);
 else{
  assigned(box,item);
  if(item.changes.length)box.append(make('p','班内变化　'+item.changes.map(label).join('、')));
 }
 box.append(nextLine(item));return box;
}
function render(data,recheck){
 erase();
 const fees=data.kind==='fees', n=data.items.length;
 $('total').textContent=fees?'待核费用 · '+n+' 笔':'待交接事项 · '+n+' 件';
 $('verified').textContent=recheck?'本地文件核对一致':'已核对当前权限';
 $('range').textContent=stamp(data.start)+' 至 '+stamp(data.end)+' UTC';
 if(fees){
  $('metric').textContent=data.archive==='absent'?'没有账本归档。':data.archive==='later'?
    '所选班次截止时还没有这份归档。':'只读归档截至 '+stamp(data.as_of)+' UTC。仅供核对，无法发起付费。';
 }else{
  for(const [key,n] of Object.entries(data.counts)){
   const group=make('div');group.append(make('dt',label(key)),make('dd',n));$('stats').append(group);
  }
  $('metric').textContent='同一案件只列一次。可同时列入多个分类，分类数不相加。';
 }
 for(const item of data.items)$('cards').append(card(item,fees));
 if(!n)$('cards').append(make('p','此范围内没有待交接事项。','empty'));
 $('overview').hidden=false;$('total').focus();
}

async function follow(ref){
 if(!me)return;
 const seq=++version;
 $('detail').replaceChildren();$('detail').hidden=true;buttons(false);
 $('proof').value='';$('local').value='';
 try{
  if(!/^[cf](\.[0-9a-f]{64}){3}$/.test(ref))throw {code:'not_found'};
  const fees=me.brief.kind==='fees';
  if(ref[0]!== (fees?'f':'c'))throw {code:'not_found'};
  const result=await api(fees?'brief/fee':'brief/case',{reference:ref});if(seq!==version)return;
  const box=$('detail');
  if(fees){
   box.append(make('h2','归档核对 · '+label(result.item.status)),make('p','归档时点　'+stamp(result.as_of)+' UTC'));
   money(box,result.item);
   box.append(nextLine(result.item),make('p','当前仅供核对，无法付款或清除预留。'));
  }else{
   box.append(make('h2','案件版本 '+result.version+' · '+label(result.status)));
   assigned(box,result);box.append(nextLine(result));
   const link=make('a','打开对应的值班记录 →');
   link.href='/shifts#'+new URLSearchParams({tab:'all',case:result.incident_id,v:String(result.version)});
   link.id='goCase';box.append(link);
  }
  box.hidden=false;$('empty').hidden=true;say('此项已按当前身份重新核对。');box.focus();
 }catch(e){if(seq===version)problem(e)}
 finally{if(seq===version)buttons(true)}
}
function readHash(){
 const input=location.hash.slice(1);
 if(input)history.replaceState(null,'',location.pathname);
 return input;
}
function save(data){
 const url=URL.createObjectURL(new Blob([fileText(data)],{type:'application/json'}));
 const a=make('a');a.download='riskops-brief-'+data.start+'-'+data.end+'.json';
 a.href=url;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
$('briefForm').onsubmit=async e=>{
 e.preventDefault();if(!me||$('make').disabled)return;
 const seq=++version, recheck=e.submitter===$('check'), proof=$('proof').value;
 const file=$('local').files[0];
 $('proof').value='';$('local').value='';buttons(false);erase();
 try{
  if(!proof)throw {code:'credentials'};
  let original=null,start,end,previous;
  if(recheck){
   if(!file||file.size>3*1024*1024)throw {code:'bad_file'};
   const raw=await file.arrayBuffer();if(seq!==version)return;
   try{
    original=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
    const data=JSON.parse(original);
    if(data.format!=='riskops-brief-v1'||data.kind!==me.brief.kind||
       !Number.isSafeInteger(data.start)||!Number.isSafeInteger(data.end)||
       typeof data.seal!=='string'||!(/^[0-9a-f]{64}$/).test(data.seal))throw Error();
    start=data.start;end=data.end;previous=data.seal;
   }catch(_){throw {code:'bad_file'}}
  }else{
   start=seconds('start');end=seconds('end');
   if(end<=start||end-start>86400)throw {code:'invalid_window'};
  }
  say('正在按当前身份核对…');
  const result=await api('brief/'+me.brief.kind,{start,end,previous,passphrase:proof});
  if(seq!==version)return;
  if(recheck&&original!==fileText(result))throw {code:'bad_file'};
  $('start').value=stamp(result.start);$('end').value=stamp(result.end);
  render(result,recheck);
  if(!recheck)save(result);
  say(recheck?'本地文件与当前可见版本一致。':'已生成本地文件。打开每个条目时将再次核对权限。');
 }catch(e){if(seq===version)problem(e)}
 finally{if(seq===version)buttons(true)}
};
async function boot(){
 lock();const ref=readHash(), seq=version;
 try{
  const user=await api('me');if(seq!==version)return;
  if(!user.brief)throw {code:'forbidden'};
  if(!Number.isSafeInteger(user.lease_seconds)||user.lease_seconds<1)throw {code:'login'};
  me=user;
  expiry=setTimeout(()=>problem({code:'login'}),1000*Math.min(user.lease_seconds,900));
  const at=user.brief.now+1,fees=user.brief.kind==='fees';
  $('scope').textContent=fees?'只读归档 · 预算交班':'值班队列 · 案件交班';
  $('explain').textContent=fees?'保留跨班未结责任。归档时点的费用仅供核对。':'班内证据变化和截止时仍需跟进的事项。确认接班前，原负责人继续负责。';
  $('start').value=stamp(at-28800);$('end').value=stamp(at);
  $('briefForm').hidden=false;buttons(true);$('empty').hidden=false;
  say('请核对班次时间。所有时间均为 UTC。');
  if(ref)await follow(ref);
 }catch(e){if(seq===version)problem(e)}
}
window.addEventListener('hashchange',()=>{const ref=readHash();if(ref)follow(ref)});
window.addEventListener('offline',()=>problem({code:'offline'}));
window.addEventListener('pagehide',lock);
window.addEventListener('pageshow',e=>{if(e.persisted)boot()});
if('BroadcastChannel' in window){
 const channel=new BroadcastChannel('riskops-team');
 channel.onmessage=()=>problem({code:'login'});
}
boot();
})();
"""
