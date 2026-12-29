"""Browser code uses only same-origin JSON and explicit text nodes."""

SCRIPT = r"""
(()=>{
'use strict';
const $=id=>document.getElementById(id);
const roles={viewer:'只读人员',analyst:'分析员',approver:'审批员',admin:'管理员',auditor:'审计员'};
const names={pending:'待审批',approved:'已批准',rejected:'已驳回',revoked:'已撤销',expired:'已过期',
 acknowledged:'已知晓',resolved:'已解决',ok:'成功',error:'未通过',manual:'人工复核',
 invalidated:'已失效',verified:'模拟已验证',rolled_back:'模拟已回滚',watch:'跟踪',priority:'优先复核',
 approve:'批准',reject:'驳回',revoke:'撤销',simulate:'手动模拟',follow_up:'持续跟踪',verify_coverage:'核查覆盖',
 checked:'已核对',insufficient:'依据不足',conditions_changed:'条件变化',withdrawn:'主动撤销',manual_test:'手动验证',
 submitted:'申请已保存',login:'会话已结束，请重新登录。',credentials:'账号或密码不正确，请重新输入。',
 invalid_request:'输入不符合要求。',throttled:'操作过于频繁，请稍后重试。',busy:'当前繁忙，请稍后重试。',
 unavailable:'暂时无法确认结果，请刷新并核对记录。',forbidden:'没有此操作的权限。',csrf:'会话已变化，请重新登录。',
 not_found:'找不到可访问的记录。',self_approval:'申请人不能审批自己的申请。',evidence_changed:'证据或复核记录已变化，请重新核对。',
 approval_required:'需先获得另一人的批准。',active_request:'已有有效申请，请先核对或修订该申请。',
 preview_expired:'预览已过期，请重新生成。',preview_changed:'申请内容已变化，请核对后重新申请。',
 preview_consumed:'本次预览已使用，请刷新记录并重新生成。',simulation_changed:'原模拟标签已变化',clock_changed:'时钟异常',
 unchanged:'没有变化，请选择其他标签或设置。',stale:'当前版本已变化，请刷新核对。',
 review_required:'请先在调查台完成本版人工复核，决定需为“已知晓”。',case_too_large:'这个案件行数太多，不能申请审批或导出。',
 already_executed:'本次模拟已经处理，请核对结果。',password_rejected:'新密码须与原密码不同，至少 15 个字符并避免简单重复。',
 'flow.started':'开始工作流','flow.status_changed':'工作流状态更新','case.reviewed':'人工复核',
 'plan.pending':'提交申请','plan.approved':'批准计划','plan.rejected':'驳回申请','plan.invalidated':'申请失效',
 'plan.revoked':'撤销申请','plan.expired':'审批超时','plan.verified':'模拟完成','plan.rolled_back':'模拟回滚',
 'simulation.started':'开始本地模拟','simulation.checked':'读取并验证结果','simulation.restored':'已恢复原标记',
 'step.ran':'运行步骤','task.started':'开始验证','tool.called':'读取标签',system:'系统',
 authority_changed:'人员权限变化',settings_changed:'设置变化',deadline:'超过有效期',plan_revised:'已修订',
 policy_changed:'策略变化',review_changed:'人工复核变化',verification_failed:'验证未通过',readback:'已验证',
 waiting_for_approval:'等待审批',running:'进行中',completed:'已完成',cancelled:'已取消',failed:'未通过'};
const label=s=>Object.hasOwn(names,s)?names[s]:s;
const dt=seconds=>new Date(seconds*1000).toLocaleString('zh-CN',{hour12:false});
const code=()=>crypto.randomUUID().replaceAll('-','');
const el=(tag,text,cls)=>{
 const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;
};
function button(text,action,cls,id){
 const n=el('button',text,cls);n.type='button';if(id)n.id=id;
 n.addEventListener('click',async()=>{
  if(n.disabled)return;
  n.disabled=true;
  try{await action(n)}catch(e){problem(e)}finally{n.disabled=false}
 });return n;
}
function fields(rows){
 const d=el('dl');
 for(const [k,v] of rows)d.append(el('dt',k),el('dd',v??'—'));
 return d;
}
function choice(parent,caption,options,value,id){
 const l=el('label',caption),s=el('select');if(id)s.id=id;
 for(const [key,title] of Object.entries(options)){const o=el('option',title);o.value=key;s.append(o)}
 if(value!=null)s.value=value;l.append(s);parent.append(l);return s;
}
function link(iid){
 const l=el('a','查看案件依据 ↗');l.href='/investigate#case='+encodeURIComponent(iid);return l;
}
function fold(parent,text,child){
 const d=el('details');d.append(el('summary',text),child);parent.append(d);return d;
}
let me,serial=0,caseSeq=0,after=null,back=[],following=null,active=null,submitting=false;
const initial=new URLSearchParams(location.hash.slice(1)).get('case');
if(location.hash)history.replaceState(null,'',location.pathname);
const channel='BroadcastChannel' in window?new BroadcastChannel('riskops-team'):null;
if(channel)channel.onmessage=()=>location.replace('/');
const can=permission=>me.permissions.includes(permission);
function notice(s,bad=false){$('banner').className=bad?'warn':'muted';$('banner').textContent=s}
function message(e){return names[e.code]||names.unavailable}
function problem(e){
 if(e.code==='login'||e.code==='csrf'){loggedOut(message(e));return}
 notice(message(e),true);
}
function closeDialog(){
 $('confirmForm').reset();$('confirmInfo').replaceChildren();$('confirmError').textContent='';
 active=null;$('confirm').close();
}
function loggedOut(reason){
 ++serial;++caseSeq;me=null;after=null;back=[];following=null;closeDialog();
 for(const id of ['members','sessions','tools','caseBanner','sources','cards'])$(id).replaceChildren();
 $('brief').hidden=$('blind').hidden=$('shifts').hidden=true;
 $('identity').textContent='';$('desk').hidden=$('nav').hidden=true;
 $('auth').hidden=false;$('auth').reset();$('authError').textContent=reason||'';notice('');$('user').focus();
}
async function call(path,body){
 const init={credentials:'same-origin',cache:'no-store',redirect:'error'};
 if(body!==undefined){
  init.method='POST';init.headers={'Content-Type':'application/json','X-RiskOps-CSRF':path==='login'?'login':me.csrf};
  init.body=JSON.stringify(body);
 }
 const r=await fetch(path.startsWith('/')?path:'/api/team/'+path,init);
 const data=await r.json().catch(()=>null);
 if(!r.ok||!data){const e=new Error('request');e.code=data?.code||'unavailable';throw e}
 return data;
}
function ask(title,summary,path,body,done,change=false){
 if(active||submitting)return;
 $('confirmTitle').textContent=title;$('confirmInfo').replaceChildren(summary);
 $('newLabel').hidden=!change;$('replacement').required=change;$('confirmError').textContent='';
 $('confirmForm').reset();$('accept').disabled=false;$('cancel').disabled=false;
 active={path,body,done,change,who:me};$('confirm').showModal();$('proof').focus();
}
$('cancel').onclick=closeDialog;
$('confirm').addEventListener('cancel',e=>{e.preventDefault();if(!submitting)closeDialog()});
$('confirmForm').onsubmit=async e=>{
 e.preventDefault();const context=active;if(!context||submitting||me!==context.who)return;
 submitting=true;$('accept').disabled=$('cancel').disabled=true;
 const body={...context.body,passphrase:$('proof').value};$('proof').value='';
 if(context.change){body.new_passphrase=$('replacement').value;$('replacement').value=''}
 try{
  const result=await call(context.path,body);
  if(active!==context)return;closeDialog();await context.done(result);
 }catch(err){
  if(err.code==='csrf'||err.code==='login'){problem(err);return}
  if(active!==context){problem(err);return}
  $('confirmError').textContent=message(err);
  $('accept').disabled=!['credentials','throttled','password_rejected','busy'].includes(err.code);
  $('proof').focus();
 }finally{submitting=false;$('cancel').disabled=false}
};
function download(filename,value){
 const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));
 const a=el('a');a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();
 setTimeout(()=>URL.revokeObjectURL(url),5000);
}
function renderSessions(){
 const box=$('sessions');box.replaceChildren();
 for(const s of me.sessions){
  const row=el('div',null,'entry');row.append(el('strong',s.current?'当前会话':'其他会话'),el('p','登录于 '+dt(s.start)));
  if(!s.current)row.append(button('撤销此会话',()=>ask('撤销会话',el('p','登录于 '+dt(s.start)),
    'sessions/revoke',{sid:s.sid},async()=>{await start();notice('该会话已撤销。')})));
  box.append(row);
 }
}
function planFacts(p,hash){
 const b=p.proof;
 return fields([['案件',b.incident],['标签',(p.previous?label(p.previous):'未设置')+' → '+label(p.parameters.label)],
  ['申请原因',label(p.parameters.reason)],['来源',b.sources.join(' · ')],['人工复核',b.review_by+' · #'+b.review],
  ['规则依据',b.rule_count+' 条规则 · 评分 '+b.score],
  ['证据',b.observations+' 条观察 · '+(b.gaps.length?'有缺口，需核对':'未报告缺口')],
  ['AI 历史',b.job?b.job.job+' · 仅供参考':'未关联'],['到期',dt(p.expires)],['策略','版本 '+p.policy_version],['计划摘要',hash]]);
}
async function loadCase(iid,replaces=null){
 const host=$('caseBanner');host.hidden=false;host.replaceChildren(el('p','正在核对案件版本…'));
 const seq=++caseSeq;
 let view;
 try{view=await call('/api/soc/case',{incident_id:iid})}
 catch(e){if(seq===caseSeq){host.replaceChildren(el('p',message(e)));problem(e)}return}
 if(seq!==caseSeq||view.requested_id!==iid)return;
 const c=view.case;
 const links=el('div',null,'line');
 links.append(el('h2',replaces?'修订申请':'当前案件'),link(c.incident_id));
 host.replaceChildren(links,el('p',c.title),el('code',c.incident_id));
 if(view.lines){host.append(el('p',names.case_too_large,'amber'));return}
 if(can('cases.export'))host.append(button('导出脱敏摘要',()=>ask('导出案件摘要',el('p',c.incident_id),
    'cases/export',{incident_id:c.incident_id,version:c.version},r=>download('case-summary.json',r)),'subtle','exportCase'));
 if(!can('request'))return;
 if(c.triage!=='acknowledged'){host.append(el('p',names.review_required,'amber'));return}
 const inputs=el('div',null,'row');
 const target=choice(inputs,'模拟标签',{watch:'跟踪',priority:'优先复核'},null,'mark');
 const why=choice(inputs,'申请原因',{follow_up:'持续跟踪',verify_coverage:'核查覆盖'},null,'why');
 host.append(inputs,el('p','有效期 15 分钟。生成预览后，请在 90 秒内核对并确认。'));
 host.append(button('预览申请',async()=>{
   const body={incident_id:c.incident_id,version:c.version,label:target.value,reason:why.value,ttl:900,replaces};
   const result=await call('plans/preview',body);
   if(seq!==caseSeq)return;
   ask(replaces?'确认修订并使原申请失效':'确认提交申请',planFacts(result.proposal,result.plan_hash),
      'plans/submit',{...body,issued:result.issued,ticket:result.ticket,idem:code()},
      async saved=>{host.hidden=true;await board('申请已提交，等待独立审批。',saved.id)});
 },'primary','preview'));
}
function decide(doc,action){
 const p=doc.proposal;
 const reason={approve:'checked',reject:'insufficient',revoke:'withdrawn',simulate:'manual_test'}[action];
 const info=el('div');
 info.append(el('p',action==='approve'?'本次批准仅记录决定，不会执行模拟。':action==='simulate'?'仅更改隔离标签。验证失败将恢复原标记。':'操作原因 · '+label(reason),'amber'),
             planFacts(p,doc.plan_hash));
 ask(label(action),info,'plans/decide',{id:doc.id,version:doc.version,plan_hash:doc.plan_hash,idem:code(),action,reason},
  async result=>board('决定已记录 · '+label(result.state),doc.id));
}
async function trace(doc,row){
 const result=await call('audit/trace',{id:doc.id});
 if(!row.isConnected)return;
 const timeline=el('ol',null,'timeline');
 for(const event of result.events){
  const li=el('li'),p=event.payload;
  li.append(el('time',dt(Date.parse(event.recorded_at)/1000)),el('strong',label(event.event_type)),
   el('p',[event.actor==='system'?'系统':event.actor,roles[p.role]||'工作流',
    event.event_type==='case.reviewed'&&p.after==='pending'?'重开':label(p.after||p.status||p.reason)].filter(Boolean).join(' · ')));
  timeline.append(li);
 }
 const area=row.querySelector('.trace');
 area.className='trace box';area.replaceChildren(el('h3','审计时间线'),el('p','本次流程摘录 · 完整性请核对独立链头'),timeline);
 area.tabIndex=-1;area.focus();
}
function card(doc){
 const p=doc.proposal,proof=p.proof;
 const live=['pending','approved'].includes(doc.state),own=p.applicant===me.name;
 const box=el('article',null,'panel approval'+(live?' active':''));box.dataset.plan=doc.id;box.dataset.state=doc.state;box.tabIndex=-1;
 const title=el('div',null,'line');
 title.append(el('h3','模拟标签 · '+label(p.parameters.label)),
  el('span',label(doc.state),'badge '+(live?'amber':doc.verified?'teal':'')));
 const line=el('p',null,'summary');
 for(const s of ['申请人 '+p.applicant,'审批人 '+(doc.approver||'—'),'有效至 '+dt(p.expires)])line.append(el('span',s));
 box.append(title,line,el('code',proof.incident),el('p',proof.sources.join(' · ')+'　/　'+proof.observations+' 条观察　/　复核 #'+proof.review));
 if(proof.gaps.length)box.append(el('p','采集范围不完整，请结合案件原始依据判断。','amber'));
 if(!live)box.append(el('p','状态原因 · '+label(doc.state_reason)));
 const facts=planFacts(p,doc.plan_hash);
 facts.append(el('dt','案件版本'),el('dd',proof.version),el('dt','策略摘要'),el('dd',p.policy),
              el('dt','申请编号'),el('dd',doc.id),el('dt','流程编号'),el('dd',doc.flow));
 fold(box,'计划与版本',facts);
 const actions=el('div',null,'actions');actions.append(link(proof.incident));
 if(doc.state==='pending'&&can('vote')&&!own){
  actions.append(button('批准',()=>decide(doc,'approve'),'primary','approve-'+doc.id),
                 button('驳回',()=>decide(doc,'reject')));
 }
 if(live&&can('withdraw')&&own)actions.append(button('修订',async()=>{
    await loadCase(proof.incident,doc.id);$('caseBanner').scrollIntoView({block:'start'});
 }));
 if(live&&((can('withdraw')&&own)||(can('revoke')&&doc.approver===me.name)))
  actions.append(button('撤销',()=>decide(doc,'revoke')));
 if(doc.state==='approved'&&can('simulate')&&own)
  actions.append(button('手动模拟',()=>decide(doc,'simulate'),'primary'));
 if(can('audit'))actions.append(button('查看审计',()=>trace(doc,box)));
 box.append(actions,el('div',null,'trace'));return box;
}
async function board(msg,focus){
 if(!can('decisions'))return;
 const seq=++serial;$('refresh').disabled=true;
 try{
  const page=await call('plans/list',{after});
  if(seq!==serial)return;
  const items=page.items.slice();
  if(focus&&!items.some(d=>d.id===focus)){
   const saved=await call('plans/read',{id:focus});
   if(seq!==serial)return;
   items.unshift(saved);
  }
  following=page.after;
  $('board').hidden=false;$('count').textContent='当前显示 '+items.length+' 项';
  $('cards').replaceChildren(...items.map(card));$('prev').hidden=!back.length;$('next').hidden=!following;
  if(!items.length)$('cards').append(el('div',can('request')?'暂无申请。请在统一调查台复核 SSH 告警后发起申请。':'当前范围暂无审批记录。','panel empty'));
  if(msg)notice(msg);
  if(focus)document.querySelector('[data-plan="'+focus+'"]')?.focus();
 }finally{$('refresh').disabled=false}
}

async function admin(){
 const meAtStart=me;
 const [people,settings,ledger]=await Promise.all(['accounts','settings','budget'].map(k=>call(k)));
 if(me!==meAtStart)return;
 const host=$('members');host.hidden=false;
 host.replaceChildren(el('h2','成员与数据范围'),el('p','变更会撤销该成员的全部会话，并使其有效申请与审批失效。'));
 for(const user of people){
  const row=el('div',null,'entry');
  row.append(el('strong',user.name),el('p',roles[user.role]+' · '+(user.enabled?'启用':'停用')+' · '+user.sources.join('、')));
  if(user.name!==me.name){
   const edit=el('div',null,'box'),group=el('div',null,'row');
   const role=choice(group,'角色',roles,user.role);
   const enabled=choice(group,'状态',{yes:'启用',no:'停用'},user.enabled?'yes':'no');
   edit.append(group);
   const scopes=el('div',null,'row');
   const sourceChecks=me.sources.map(key=>{
    const l=el('label',key),input=el('input');input.type='checkbox';input.value=key;
    input.checked=user.sources.includes(key);l.prepend(input);l.className='selectScope';scopes.append(l);return input;
   });
   edit.append(el('p','可访问范围 · 管理员需要完整来源'),scopes);
   edit.append(button('核对变更',()=>{
    const data={name:user.name,epoch:user.epoch,role:role.value,enabled:enabled.value==='yes',
     sources:sourceChecks.filter(i=>i.checked).map(i=>i.value)};
    ask('更改成员权限',fields([['账号',data.name],['角色',roles[data.role]],['状态',data.enabled?'启用':'停用'],
      ['来源',data.sources.join('、')]]),'accounts',data,async()=>{await admin();notice('成员权限已更新，原会话已撤销。')});
   }));
   fold(row,'更改权限',edit);
  }
  host.append(row);
 }
 const tools=$('tools');tools.hidden=false;tools.replaceChildren(el('h2','离线研判设置'),el('p','仅可调整归档记录的可见性。付费、外发和自动任务均关闭。'));
 tools.append(button(settings.history?'隐藏归档研判':'显示归档研判',()=>ask('更改归档可见性',
  el('p','更改将使当前有效申请失效，原始账目与归档仍会保留。'),'settings',
  {history:!settings.history,version:settings.version},async()=>{await admin();notice('归档设置已保存。')})));
 tools.append(el('h4','账本快照'));
 const n=ledger.accounting;
 if(n)tools.append(el('p','只读归档 · 迁移于 '+(ledger.as_of?dt(ledger.as_of):'未知时点')+' · 不代表当前可用余额。'));
 tools.append(n?fields([['已结算',n.charged_micro+' 微美元'],['已预留',n.reserved_micro+' 微美元'],['待结算',n.unresolved+' 笔']]):el('p','未关联账本。'));
 if(n){
  const week=ledger.period?.weekly;
  if(week?.known===true)tools.append(fields([['归档周余额',week.left+' 微美元'],['归档周已结',week.charged+' 微美元'],
     ['归档周预留',week.reserved+' 微美元'],['归档周重置',new Date(week.reset_at*1000).toISOString().slice(0,16).replace('T',' ')+' UTC（按 '+week.timezone+'）']]));
  else tools.append(el('p','归档周额度未知，付费关闭。'));
  if(Number.isSafeInteger(week?.uncertain))tools.append(fields([['全期扣费不明',week.uncertain+' 笔'],['全期冲突',week.conflicts+' 笔']]));
 }
}
function auditTools(){
 const tools=$('tools');tools.hidden=false;
 tools.replaceChildren(el('h2','审计校验'),el('p','完整导出含授权记录。请另行保管可信链头，并在独立环境校验。'));
 tools.append(button('导出完整审计链',()=>ask('确认导出审计记录',el('p','文件包含账号与权限变更记录，仅供授权人员保管。'),
   'audit/export',{},async data=>{
    const pin=await call('audit/anchor');
    if(pin.count!==data.events.length||pin.head!==data.events.at(-1)?.entry_hash){notice('链头已变化，请重新导出。',true);return}
    download('audit.json',data);notice('审计链已导出，请单独核对并保管链头。');
    $('pin').replaceChildren(el('p','共 '+pin.count+' 条'),el('code',pin.head),
      button('保存链头',()=>download('head.json',pin)));
   }),'primary','auditExport'),el('div'));tools.lastChild.id='pin';
}
async function start(){
 const seq=++serial;
 try{
  const current=await call('me');if(seq!==serial)return;
  me=current;$('auth').hidden=true;$('auth').reset();$('desk').hidden=$('nav').hidden=false;
  $('go').hidden=!can('read');$('shifts').hidden=!me.shifts||!can('read');
  $('blind').hidden=!me.blind||!can('review');
  $('brief').hidden=!me.brief;
  $('welcome').hidden=can('decisions')||!can('read');
  $('heading').textContent=can('accounts')?'成员管理':can('decisions')?'审批与复核':'调查工作区';
  $('identity').textContent=me.name+' · '+roles[me.role];
  $('about').textContent='当前可见 '+me.sources.length+' 个来源';
  $('sources').replaceChildren(...me.sources.map(s=>el('span',s,'badge')));renderSessions();
  $('heading').focus();notice('已核实当前身份与数据范围。');
  if(can('accounts'))await admin();
  if(can('audit.export'))auditTools();
  if(can('decisions'))await board();
  if(initial&&can('read'))await loadCase(initial);
 }catch(e){if(e.code==='login')loggedOut('');else problem(e)}
}
$('auth').onsubmit=async e=>{
 e.preventDefault();if($('login').disabled)return;
 $('login').disabled=true;$('authError').textContent='';
 const body={name:$('user').value.trim(),passphrase:$('pass').value};$('pass').value='';
 try{await call('login',body);channel?.postMessage('changed');await start()}
 catch(err){$('authError').textContent=message(err);$('pass').focus()}
 finally{$('login').disabled=false}
};
$('exit').onclick=async()=>{
 try{await call('logout',{});channel?.postMessage('changed');location.replace('/')}
 catch(e){problem(e)}
};
$('changePassword').onclick=()=>ask('修改密码',el('p','保存后所有会话都将结束，请使用新密码登录。'),
 'passphrase',{},()=>{channel?.postMessage('changed');location.replace('/')},true);
$('refresh').onclick=()=>{after=null;back=[];board('已刷新到最新记录。').catch(problem)};
$('next').onclick=()=>{if(following){back.push(after);after=following;board().catch(problem)}};
$('prev').onclick=()=>{if(back.length){after=back.pop();board().catch(problem)}};
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
start();
})();
"""
