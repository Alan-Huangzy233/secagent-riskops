"""Team-only, in-memory blind review client. No raw text or client identity input."""

SCRIPT = r"""
(()=>{
'use strict';
const $=id=>document.getElementById(id);
function node(tag,text,cls){
 const element=document.createElement(tag);
 if(text!=null)element.textContent=text;
 if(cls)element.className=cls;
 return element;
}
const phaseName={blind:'待初判',waiting:'初判已交',reveal:'待复判',waiting_final:'复判已交',complete:'已完成'};
const guides={
 blind:'请独立选择证据和结论。提交后，本轮答案将锁定。',
 waiting:'本人的初判已锁定。待另一位完成后，重新加载即可复判。',
 reveal:'双方初判已锁定。请核对建议，再次独立选择结论和证据。维持原判也要提交。',
 waiting_final:'本人的复判已锁定。待另一位完成后，重新加载即可比对。',
 complete:'两轮判断均已锁定。可逐项核对两人的证据和耗时。'
};
const verdicts={escalate:'升级复核',review:'继续复核',dismiss:'排除'};
const kindName={failure:'认证失败',success:'认证成功',http:'HTTP 事件',network:'网络事件',missing:'信息缺失',other:'其他事件'};
const channelName={ssh:'SSH',http:'HTTP',network:'网络'};
const errors={
 login:'团队会话已结束。请返回协作台登录。',
 credentials:'未能确认当前账号密码。请重新加载后再次核对。',
 forbidden:'当前账号没有盲审权限。请返回协作台。',
 csrf:'团队会话已变化，请重新加载。',
 not_found:'盲审未开启，或当前样本已不可访问。请重新加载。',
 stale:'样本版本已变化。请重新加载，按新版本独立判读。',
 invalid_packet:'文件或票据核验未通过。请重新加载并使用本人的原始签名文件。',
 duplicate:'本轮答案已提交，原记录保持不变。请重新加载核对。',
 conflict:'答卷冲突。已保留先提交的答案，请重新加载核对。',
 expired:'票据已过期，请重新加载当前样本。',
 closed:'本轮已锁定。请重新加载核对进度。',
 invalid_request:'请求格式不符合要求，请重新加载。',
 invalid_evidence:'证据引用无效。请重新加载并选择本版证据。',
 clock:'无法核对计时，请稍后重新加载。',
 throttled:'操作过于频繁，请稍后重新加载。',
 unavailable:'暂时无法确认结果。请重新加载，先核对进度再操作。'
};
const actions={submit:'提交',export:'导出样本',seal:'签署答卷',import:'导入答卷'};
const num=n=>String(n).padStart(2,'0');
const own=(o,k)=>Object.hasOwn(o,k);
const actionable=p=>p==='blind'||p==='reveal';
const sameSample=(a,b)=>a.sample_id===b.sample_id&&a.version===b.version;
const locator=v=>({sample_id:v.sample_id,version:v.version});
const hex=(v,n)=>typeof v==='string'&&v.length===n&&/^[0-9a-f]+$/.test(v);
const integer=(v,min,max)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
const seconds=v=>integer(v,0,253402257599);
const valid=(v,names)=>typeof v==='string'&&own(names,v);
function check(ok){if(!ok)throw new Error('invalid')}
function shape(o,keys,optional=[]){
 check(o!==null&&typeof o==='object'&&!Array.isArray(o)&&keys.every(k=>own(o,k))&&
  Object.keys(o).every(k=>keys.includes(k)||optional.includes(k)));
}
function same(a,b){
 if(a===b)return true;
 if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
 const keys=Object.keys(a);
 return keys.length===Object.keys(b).length&&keys.every(k=>own(b,k)&&same(a[k],b[k]));
}
function checkList(data){
 shape(data,['items','simulated']);
 check(typeof data.simulated==='boolean'&&Array.isArray(data.items)&&data.items.length<=512);
 const seen=new Set();
 for(const item of data.items){
  shape(item,['sample_id','version','phase','evidence_count']);
  check(hex(item.sample_id,32)&&hex(item.version,64)&&valid(item.phase,phaseName)&&
   integer(item.evidence_count,1,32)&&!seen.has(item.sample_id));
  seen.add(item.sample_id);
 }
}
function checkTicket(t,v){
 shape(t,['sample_id','version','stage','issued','expires','signature']);
 check(sameSample(t,v)&&['initial','final'].includes(t.stage)&&hex(t.signature,64)&&
  seconds(t.issued)&&seconds(t.expires)&&t.issued<t.expires);
}
function checkDecision(d,v){
 shape(d,['verdict','elapsed_s','evidence']);
 check(valid(d.verdict,verdicts)&&seconds(d.elapsed_s)&&Array.isArray(d.evidence)&&
  d.evidence.length>0&&d.evidence.length<=v.evidence.length&&
  new Set(d.evidence).size===d.evidence.length&&d.evidence.every(id=>v.evidence.some(e=>e.id===id)));
}
function checkView(v,item){
 const p=v.phase,fields=['sample_id','version','simulated','phase','evidence'];
 check(valid(p,phaseName)&&sameSample(v,item)&&v.simulated===simulated);
 if(actionable(p))fields.push('ticket');
 if(['reveal','waiting_final','complete'].includes(p))fields.push('initial','rule','advice');
 if(['waiting_final','complete'].includes(p))fields.push('final');
 if(p==='complete')fields.push('comparison');
 shape(v,fields);
 check(Array.isArray(v.evidence)&&v.evidence.length===item.evidence_count);
 const refs=new Set();
 let last=0;
 for(const e of v.evidence){
  shape(e,['id','channel','source','offset_s','kind'],['account','peer','port','status','service']);
  check(hex(e.id,32)&&!refs.has(e.id)&&hex(e.source,16)&&valid(e.channel,channelName)&&valid(e.kind,kindName));
  check(seconds(e.offset_s)&&e.offset_s>=last&&(refs.size||e.offset_s===0));
  for(const key of ['peer','account','service'])if(own(e,key))check(hex(e[key],16));
  if(own(e,'port'))check(integer(e.port,0,65535));
  if(own(e,'status'))check(integer(e.status,100,599));
  last=e.offset_s;refs.add(e.id);
 }
 if(actionable(p)){
  checkTicket(v.ticket,v);
  check(v.ticket.stage===(p==='blind'?'initial':'final'));
 }
 if(fields.includes('initial')){
  checkDecision(v.initial,v);
  check(valid(v.rule,verdicts)&&(v.advice===null||valid(v.advice,verdicts)));
 }
 if(fields.includes('final'))checkDecision(v.final,v);
 if(p==='complete'){
  const c=v.comparison;
  shape(c,['peer_initial','peer_final','initial_disagreement','final_disagreement','changed','peer_changed']);
  checkDecision(c.peer_initial,v);checkDecision(c.peer_final,v);
  check(c.initial_disagreement===(v.initial.verdict!==c.peer_initial.verdict)&&
    c.final_disagreement===(v.final.verdict!==c.peer_final.verdict)&&
    c.changed===(v.initial.verdict!==v.final.verdict)&&
    c.peer_changed===(c.peer_initial.verdict!==c.peer_final.verdict));
 }
}
// Never render a file's evidence or answers. Only authenticated server views are shown.
function checkPacket(packet){
 const {signature,...body}=packet;
 check(current.ticket&&hex(signature,64)&&same(body,current));
}
function checkSigned(s){
 const {ticket,signature,...decision}=s;
 check(hex(signature,64));checkTicket(ticket,current);checkDecision(decision,current);
 if(ticket.stage==='final')check(own(current,'initial'));
 if(ticket.stage===current.ticket?.stage)check(same(ticket,current.ticket));
}

let session=null,items=[],simulated=null,current=null,retry=null;
let packet=null,submission=null,pending=null,active=null,lease=null;
const urls=new Set();
function notice(text,bad=false){
 $('notice').textContent=text;
 $('notice').className=bad?'warn':'muted';
 if(bad)$('notice').focus();
}
function lock(on){
 $('desk').inert=on;
 $('refresh').disabled=on;
 $('main').setAttribute('aria-busy',String(on));
}
function closeDialog(){
 pending=null;
 $('proof').value='';
 $('confirmForm').reset();
 if($('confirm').open)$('confirm').close();
 for(const id of ['confirmTitle','confirmSample','confirmInfo'])$(id).textContent='';
}
function clearDetail(){
 current=packet=submission=null;
 closeDialog();
 $('detail').hidden=true;
 $('start').hidden=false;
 $('advice').hidden=$('comparison').hidden=$('decision').hidden=true;
 $('keys').open=$('refs').open=false;
 delete $('stage').dataset.phase;
 $('stage').className='badge';
 for(const id of ['title','stage','guide','shortVersion','sampleId','version','advice','comparison',
  'evidence','selected','refList','roundTitle','actionHint','fileStatus','fileHelp'])$(id).replaceChildren();
 for(const step of $('flow').children){step.className='';step.removeAttribute('aria-current')}
 $('file').value=$('verdict').value='';
 $('verdict').disabled=false;
 $('submit').textContent='确认提交';
 $('next').hidden=$('clearFile').hidden=$('export').hidden=$('seal').hidden=true;
 $('submit').disabled=$('import').disabled=$('seal').disabled=true;
}
function clear(){
 if(active)active.abort();
 active=null;
 clearTimeout(lease);lease=null;
 session=simulated=retry=null;items=[];
 clearDetail();
 $('desk').hidden=$('mode').hidden=true;
 $('filter').value='all';
 for(const id of ['samples','mode','summary','count'])$(id).replaceChildren();
 for(const url of urls)URL.revokeObjectURL(url);
 urls.clear();lock(false);
}
function stop(code){
 clear();
 $('home').textContent=code==='login'?'登录协作台':'返回协作台';
 notice(errors[code]||errors.unavailable,true);
}
class Failure extends Error{
 constructor(status,code){super('request');this.status=status;this.code=code}
}
async function run(task){
 if(active||pending)return;
 const owner=new AbortController();
 active=owner;lock(true);
 const timeout=setTimeout(()=>{if(active===owner)stop('unavailable')},20000);
 const ensure=()=>check(active===owner&&!owner.signal.aborted);
 async function request(action,data){
  ensure();
  const readSession=action==='me';
  const options={credentials:'same-origin',cache:'no-store',redirect:'error',signal:owner.signal};
  if(!readSession){
   options.method='POST';
   options.headers={'Content-Type':'application/json','X-RiskOps-CSRF':session.csrf};
   options.body=JSON.stringify(data);
   check(new TextEncoder().encode(options.body).length<=16384);
  }
  const response=await fetch(readSession?'/api/team/me':'/api/team/blind/'+action,options);
  const result=await response.json();
  ensure();
  if(!response.ok)throw new Failure(response.status,result?.code);
  check(response.status===200&&result);
  if(readSession){
   check(integer(result.lease_seconds,1,900));
   clearTimeout(lease);
   lease=setTimeout(()=>stop('login'),result.lease_seconds*1000);
  }
  return result;
 }
 try{await task(request,ensure)}
 catch(error){
  if(active!==owner)return;
  const code=error instanceof Failure&&valid(error.code,errors)?error.code:'unavailable';
  const recover=error.status===409&&current&&['duplicate','conflict','closed','expired','stale'].includes(code)
   ?{id:current.sample_id,csrf:session.csrf}:null;
  stop(code);retry=recover;
 }finally{
  clearTimeout(timeout);
  if(active===owner){active=null;lock(false)}
 }
}

function sampleName(item){
 const i=items.findIndex(row=>sameSample(row,item));
 return '样本 '+num(i+1)+' · '+item.sample_id.slice(0,8);
}
function tone(phase){
 return 'badge '+(actionable(phase)?'teal':phase==='complete'?'':'amber');
}
function renderQueue(){
 const list=$('samples'), filter=$('filter').value, top=list.scrollTop;
 list.replaceChildren();
 let mine=0,done=0;
 for(const [i,item] of items.entries()){
  const p=item.phase,group=actionable(p)?'mine':p==='complete'?'complete':'waiting';
  if(group==='mine')mine++;
  if(group==='complete')done++;
  if(filter!=='all'&&group!==filter)continue;
  const button=node('button');
  button.type='button';button.dataset.sample=item.sample_id;
  button.setAttribute('aria-controls','detail');
  if(current&&sameSample(item,current))button.setAttribute('aria-current','true');
  const line=node('span',null,'line'),meta=node('span',null,'line');
  line.append(node('span','样本 '+num(i+1),'number'),node('span',phaseName[p],tone(p)));
  meta.append(node('span',item.sample_id.slice(0,8),'mono'),node('small',item.evidence_count+' 条证据'));
  button.append(line,meta);
  button.onclick=()=>choose(item);
  list.append(button);
 }
 if(!list.children.length)list.append(node('p',items.length?'该进度下没有样本。':'当前没有可访问的样本。'));
 list.scrollTop=top;
 $('count').textContent=items.length+' 份';
 $('summary').textContent='待我判读 '+mine+' · 已完成 '+done;
}
function refsText(ids){
 return ids.map(id=>current.evidence.findIndex(e=>e.id===id)+1).sort((a,b)=>a-b).map(num).join('、');
}
function renderEvidence(){
 const aliases=new Map();
 const code=(k,value)=>{
  if(!aliases.has(k))aliases.set(k,new Map());
  const lookup=aliases.get(k);
  if(!lookup.has(value))lookup.set(value,num(lookup.size+1));
  return lookup.get(value);
 };
 for(const [i,e] of current.evidence.entries()){
  const row=node(current.ticket?'label':'div',null,'point');
  const index=node('span',null,'index'),action=node('span',null,'event'),facts=node('span',null,'detail');
  if(current.ticket){
   const checkbox=node('input');
   checkbox.type='checkbox';checkbox.name='evidence';checkbox.value=e.id;
   checkbox.setAttribute('aria-label','引用证据 '+num(i+1));
   checkbox.onchange=updateControls;index.append(checkbox);
  }
  index.append(node('span','证据 '+num(i+1)));
  action.append(node('strong',kindName[e.kind]),node('span','+'+e.offset_s+' 秒','when'));
  facts.append(node('span',channelName[e.channel]+' · 来源 '+code('source',e.source)));
  for(const [k,name] of [['service','服务'],['peer','对端'],['account','账号']]){
   if(e[k])facts.append(node('span',name+' '+code(k,e[k])));
  }
  if(own(e,'status'))facts.append(node('span','状态码 '+e.status));
  if(own(e,'port'))facts.append(node('span','端口 '+e.port));
  row.append(index,action,facts);$('evidence').append(row);
  $('refList').append(node('code','证据 '+num(i+1)+' · '+e.id));
 }
}
function round(title,d){
 const card=node('div',null,'round');
 card.append(node('h4',title),node('span',verdicts[d.verdict],'badge'),
  node('p','引用证据 '+refsText(d.evidence)+' · 耗时 '+d.elapsed_s+' 秒'));
 return card;
}
function renderReview(){
 if(!current.initial)return;
 const advice=$('advice'),pairs=node('div',null,'pairs');
 for(const [name,value] of [['规则建议',current.rule],['模型建议',current.advice]]){
  const box=node('div',null,'box');
  box.append(node('h3',name),node('strong',value===null?'暂无建议':verdicts[value]));
  pairs.append(box);
 }
 advice.append(node('h2','初判后的建议'),pairs);
 if(!current.comparison){
  advice.append(round('我的初判',current.initial));
  if(current.final)advice.append(round('我的复判',current.final));
 }
 advice.hidden=false;
 const c=current.comparison;
 if(!c)return;
 const panel=$('comparison'),status=node('div',null,'actions'),results=node('div',null,'pairs');
 for(const [name,differs] of [['初判',c.initial_disagreement],['复判',c.final_disagreement]]){
  status.append(node('span',name+(differs?'有分歧':'一致'),differs?'badge amber':'badge teal'));
 }
 for(const [name,before,after,changed] of [
  ['本人',current.initial,current.final,c.changed],['另一位',c.peer_initial,c.peer_final,c.peer_changed]]){
  const card=node('div',null,'box'),heading=node('div',null,'line');
  heading.append(node('h3',name),node('span',changed?'已改判':'维持原判',changed?'badge amber':'badge'));
  card.append(heading,round('初判',before),round('复判',after));results.append(card);
 }
 panel.append(node('h2','双人结果比对'),status,results);panel.hidden=false;
}
function selected(){
 return Array.from($('evidence').querySelectorAll('input:checked'),c=>c.value);
}
function updateControls(){
 if(!current)return;
 const available=Boolean(current.ticket),cited=selected(),canExport=available&&session.export;
 const ready=available&&valid($('verdict').value,verdicts)&&cited.length>0;
 $('selected').textContent=(available?'已选 '+cited.length+' / ':'')+current.evidence.length+' 条';
 $('verdict').disabled=Boolean(submission);
 for(const box of $('evidence').querySelectorAll('input'))box.disabled=Boolean(submission);
 $('submit').disabled=!ready||Boolean(submission);
 $('actionHint').textContent=submission?'将以签名答卷为准。要改用直接提交，请先清除文件。':
  ready?'确认后将锁定本轮结论和证据。':'请勾选至少一条证据，并选择本轮结论。';
 $('export').hidden=$('seal').hidden=!canExport;
 $('export').disabled=Boolean(submission);
 $('seal').disabled=!canExport||!ready||!packet;
 $('import').disabled=!submission;
 $('clearFile').hidden=!(packet||submission);
 $('fileHelp').textContent=(canExport?'可先导出样本，再签署答卷。签署后还需导入才会提交。本轮票据自签发起 24 小时内有效。':
  '可载入本人已签署的答卷。若本轮已有答案，导入不会覆盖原记录。')+' 仅支持本页生成的 JSON 文件，最大 16 KiB。';
 $('fileStatus').textContent=packet?'已载入样本包。签署时将核验身份和文件签名。':
  submission?'已载入答卷。导入时将核验身份、版本和签名。':'尚未载入文件。';
}
function nextItem(){
 if(!current)return;
 const start=items.findIndex(row=>sameSample(row,current));
 for(let n=1;n<items.length;n++){
  const item=items[(start+n)%items.length];
  if(actionable(item.phase))return item;
 }
}
function present(v,item,message){
 checkView(v,item);
 clearDetail();current=v;item.phase=v.phase;
 renderQueue();
 $('title').textContent=sampleName(item);
 $('stage').textContent=phaseName[v.phase];
 $('stage').className=tone(v.phase);
 $('stage').dataset.phase=v.phase;
 const index=v.phase==='complete'?2:v.initial?1:0;
 for(const [i,step] of Array.from($('flow').children).entries()){
  if(i===index)step.setAttribute('aria-current','step');
  if(i<index)step.className='passed';
 }
 $('guide').textContent=guides[v.phase];
 $('shortVersion').textContent='版本 '+v.version.slice(0,12)+' · 查看完整代号';
 $('sampleId').textContent=v.sample_id;$('version').textContent=v.version;
 $('next').hidden=!nextItem();
 renderReview();renderEvidence();
 if(v.ticket){
  const name=v.phase==='blind'?'初判':'复判';
  $('roundTitle').textContent='独立'+name;$('submit').textContent='提交'+name;
  $('decision').hidden=false;
 }
 updateControls();$('start').hidden=true;$('detail').hidden=false;
 notice(message||'当前样本已核对。每轮耗时从首次打开计至提交或签署。');
 const title=$('title');
 if(window.matchMedia('(max-width:765px)').matches||title.getBoundingClientRect().top<0){
  $('detail').scrollIntoView({block:'start'});
 }
 requestAnimationFrame(()=>{if(current===v&&!active)title.focus({preventScroll:true})});
}
async function read(request,item){
 const result=await request('read',locator(item));
 present(result,item);
}
function choose(item){
 if(!item||active||pending||current&&sameSample(item,current))return;
 clearDetail();notice('正在核对此版样本…');
 run(request=>read(request,item));
}
function refresh(){
 if(active||pending)return;
 const resume=current?{id:current.sample_id,csrf:session.csrf}:retry;
 clear();notice('正在核对团队会话…');
 run(async request=>{
  const me=await request('me');
  check(hex(me.csrf,64)&&Array.isArray(me.permissions));
  if(!me.permissions.includes('review'))throw new Failure(403,'forbidden');
  session={csrf:me.csrf,export:me.permissions.includes('cases.export')};
  const list=await request('list',{});
  checkList(list);
  items=list.items;simulated=list.simulated;
  $('mode').textContent=simulated?'模拟演练 · 仅限本地':'离线复核 · 仅限本地';
  $('mode').hidden=false;$('home').textContent='返回协作台';
  renderQueue();$('desk').hidden=false;
  const restore=resume?.csrf===session.csrf&&items.find(item=>item.sample_id===resume.id);
  if(restore){await read(request,restore);return}
  notice(items.length?'选择一份样本开始。重新加载或切换样本会清除未提交的选择和临时文件。':'当前没有可访问的样本。');
 });
}

function download(type,data){
 const url=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/json'}));
 urls.add(url);
 try{
  const a=node('a');
  a.download=['blind',type,current.sample_id.slice(0,8),current.version.slice(0,8),current.ticket.stage].join('-')+'.json';
  a.href=url;document.body.append(a);a.click();a.remove();
 }finally{
  setTimeout(()=>{if(urls.delete(url))URL.revokeObjectURL(url)},3000);
 }
}
function discard(){
 packet=submission=null;$('file').value='';updateControls();
}
function loadFile(){
 const file=$('file').files[0];
 $('file').value='';
 if(!current||!file||pending||active)return;
 discard();
 run(async (_,ensure)=>{
  try{
   check(file.size>0&&file.size<=16384);
   const bytes=await file.arrayBuffer();ensure();
   const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
   const data=JSON.parse(raw);
   // The exported format contains only ASCII identifiers, enums and numbers.
   // Round-tripping also rejects duplicate keys and ambiguous encodings.
   check(JSON.stringify(data)===raw.replace(/[ \r\n\t]/g,''));
   if(own(data,'packet')){
    shape(data,['packet']);check(session.export);checkPacket(data.packet);
    packet=data.packet;
   }else{
    shape(data,['submission']);checkSigned(data.submission);
    submission=data.submission;
    $('verdict').value='';
    for(const box of $('evidence').querySelectorAll('input'))box.checked=false;
   }
   updateControls();notice('文件已暂存，尚未提交。');
  }catch(_error){
   ensure();discard();
   $('fileStatus').textContent='无法载入。请使用当前样本、版本和轮次对应的本人文件，检查格式和大小。';
  }
 });
}
function ask(action){
 if(!current||!session||active||pending||$(action).disabled||$(action).hidden)return;
 let body,info;
 const label=current.phase==='blind'?'初判':'复判';
 if(action==='submit'||action==='seal'){
  const evidence=selected(),verdict=$('verdict').value;
  if(!current.ticket||!evidence.length||!valid(verdict,verdicts))return;
  body=action==='submit'?{ticket:current.ticket,verdict,evidence}:{packet,verdict,evidence};
  info=label+'选择“'+verdicts[verdict]+'”，引用证据 '+refsText(evidence)+'。';
  info+=action==='submit'?'提交后将锁定本轮答案。':'签署后下载答卷，导入后才会提交。';
 }else if(action==='export'){
  body=locator(current);
  info='导出本人当前轮次的脱敏样本包。请在受控目录保存，仅供本人签署。';
 }else{
  if(!submission)return;
  body={submission};
  info='将核验并提交本人签署的'+(submission.ticket.stage==='initial'?'初判':'复判')+'答卷。已有答案不会被覆盖。';
 }
 pending={action,body,view:current,who:session};
 $('confirmTitle').textContent=action==='submit'?'提交'+label:actions[action];
 $('confirmSample').textContent=sampleName(current)+' · 版本 '+current.version.slice(0,12);
 $('confirmInfo').textContent=info;
 $('proof').value='';$('confirm').showModal();$('proof').focus();
}
function confirm(event){
 event.preventDefault();
 const context=pending;
 if(!context||active||context.view!==current||context.who!==session||!$('proof').value)return;
 const {action,body}=context,params={...body,passphrase:$('proof').value};
 closeDialog();
 run(async (request,ensure)=>{
  const response=request(action,params);
  params.passphrase='';
  const data=await response;ensure();
  if(action==='export'){
   shape(data,['packet']);checkPacket(data.packet);
   download('packet',data);
   packet=data.packet;submission=null;updateControls();
   notice('已导出本轮样本。选择证据和结论后可签署答卷。');
  }else if(action==='seal'){
   shape(data,['submission']);checkSigned(data.submission);
   const s=data.submission;
   check(same(s.ticket,current.ticket)&&s.verdict===body.verdict&&
    same([...s.evidence].sort(),[...body.evidence].sort()));
   download('submission',data);
   submission=s;packet=null;updateControls();
   $('fileStatus').textContent='答卷已签署并下载，尚未提交。请导入答卷完成本轮。';
   notice('已签署，尚未提交。');
  }else{
   const ticket=action==='submit'?body.ticket:body.submission.ticket;
   check(ticket.stage==='initial'?['waiting','reveal'].includes(data.phase):
    ['waiting_final','complete'].includes(data.phase));
   const row=items.find(item=>sameSample(item,current));
   present(data,row,action==='import'?'已导入答卷，本轮答案已锁定。':'提交成功，本轮答案已锁定。');
  }
 });
}
for(const action of Object.keys(actions))$(action).onclick=()=>ask(action);
$('confirmForm').onsubmit=confirm;
$('cancel').onclick=closeDialog;
$('confirm').addEventListener('cancel',event=>{event.preventDefault();closeDialog()});
$('filter').onchange=renderQueue;
$('verdict').onchange=updateControls;
$('file').onchange=loadFile;
$('clearFile').onclick=discard;
$('refresh').onclick=refresh;
$('next').onclick=()=>choose(nextItem());
$('back').onclick=()=>{$('queue').scrollIntoView({block:'start'});$('queueTitle').focus({preventScroll:true})};
if('BroadcastChannel' in window){
 const channel=new BroadcastChannel('riskops-team');
 channel.onmessage=()=>stop('csrf');
}
window.addEventListener('pagehide',()=>{clear();notice('请重新加载。')});
window.addEventListener('pageshow',event=>{if(event.persisted)refresh()});
window.addEventListener('offline',()=>stop('unavailable'));
refresh();
})();
"""
