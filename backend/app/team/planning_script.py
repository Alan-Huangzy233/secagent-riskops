"""Personal planning is explicitly requested. Sessions, URLs and storage never retain it."""

PLANNING = r"""
let capacity=null,planTimeout=null,optionTimeout=null,helpTimeout=null;
const projectionStatus={expired:'已逾期',too_late:'即刻安排也将越限',at_risk:'预计等待中越限',
 in_time:'预计按时',unknown:'时限未知'};
const excludedReason={archived:'已归档',pending:'等待对方处理，仅可撤回',not_actionable:'当前无可用操作'};
function clearProjection(){
 clearTimeout(planTimeout);planTimeout=null;capacity=null;
 clearTimeout(optionTimeout);optionTimeout=null;
 clearTimeout(helpTimeout);helpTimeout=null;
 $('capacityForm').reset();$('estimateResult').replaceChildren();$('planDetail').replaceChildren();
 $('planPanel').hidden=$('openEstimate').hidden=true;
 $('openEstimate').setAttribute('aria-expanded','false');
 $('planPanel').querySelector('details').open=false;
}
function timestamp(second){
 const t=node('time',when(second));
 t.dateTime=new Date(second*1000).toISOString();return t;
}
function waitDuration(seconds){
 const days=Math.floor(seconds/86400),hours=Math.floor(seconds%86400/3600),minutes=Math.floor(seconds%3600/60);
 return [days?days+' 天':'',hours?hours+' 时':'',minutes?minutes+' 分':'',
  !days&&!hours&&!minutes?seconds+' 秒':''].filter(Boolean).join(' ');
}
function projectionLine(i){
 const e=i.estimate;
 const block=node('div',null,'estimateLine');
 if(e.excluded){
  block.classList.add('excluded');block.dataset.kind=e.excluded;
  block.textContent='未排入 · '+excludedReason[e.excluded];return block;
 }
 const risk=!['unknown','in_time'].includes(e.category);
 if(risk)block.classList.add('risk');
 if(e.category==='unknown')block.classList.add('unknown');
 block.dataset.kind=e.category;block.dataset.rank=String(e.rank);
 const head=node('div',null,'line');
 head.append(node('strong','第 '+e.rank+' 件'),node('span',projectionStatus[e.category],risk?'badge amber':'badge'));
 const interval=node('p','预计 ');
 interval.append(timestamp(e.start),node('span',' 至 '+when(e.finish).slice(11)));
 block.append(head,interval,node('p','开工时已等 '+waitDuration(e.wait_seconds)+' · '+(e.fixed_start>e.start?
  '比固定排班早 '+waitDuration(e.fixed_start-e.start):'与固定排班同一时刻')));
 return block;
}
function estimateNumber(label,n,css=''){
 const el=node('div');el.append(node('strong',String(n),css),node('span',label));return el;
}
async function jumpProjection(token,kind,rank=null){
 if(!capacity||active||saving||!token)return;
 const request=capacity;
 page=token;
 await refresh(null,null,true,null,request);
 if(!capacity||capacity!==request||!listing?.projection)return;
 if(kind==='today'){($('todayAgenda').querySelector('button')||$('heading')).focus();return}
 const line=Array.from($('list').querySelectorAll('.estimateLine')).find(
  x=>rank!==null?x.dataset.rank===String(rank):
     kind==='excluded'?x.classList.contains('excluded'):x.dataset.kind===kind);
 (line?.closest('article')?.querySelector('.open')||$('heading')).focus();
}
function shortageSummary(gap){
 const block=node('section');block.id='shortage';block.setAttribute('aria-label','个人名额缺口');
 if(!gap.considered){
  block.append(node('p','当前没有时限明确且最快开工可以赶上的待办，无法估算名额缺口。'));
 }else if(!gap.missing){
  block.append(node('p','按最早截止优先估算，'+gap.considered+' 件可赶上的待办暂不缺名额。按原顺序仍需逐件核对。'));
 }else{
  block.classList.add('deficit');
  const text=node('div');text.append(node('strong','个人名额至少缺 '+gap.missing+' 个'));
  const describe=(title,cut)=>{
   const line=node('p',title);
   line.append(timestamp(cut.due),node('span',' UTC 前须完成 '+cut.required+' 件，你最多可完成 '+cut.available+' 件。'));
   text.append(line);
  };
  describe('最早缺口 · ',gap.first);
  if(gap.peak.due!==gap.first.due)describe('最大缺口 · ',gap.peak);
  const link=btn('定位相关案件 · 第 '+gap.target_rank+' 件',
   ()=>jumpProjection(gap.target_page,'at_risk',gap.target_rank));
  link.id='locateShortage';
  block.append(text,link);
 }
 return block;
}
function todayAgenda(result){
 const agenda=node('section');agenda.id='todayAgenda';agenda.setAttribute('aria-label','今日预计时段');
 agenda.append(node('h3','今日预计时段 · 原顺序 · UTC'));
 if(!result.today){
  agenda.append(node('p',!result.eligible?'暂无待办。':!result.remaining_today?
   '今天没有剩余名额，待办从次日开始排入。':'已过当天最晚开工时刻，待办从次日开始排入。'));
 }else if(result.first_page){
  agenda.append(btn('返回今日时段',()=>jumpProjection(result.first_page,'today')));
 }else{
  for(const row of listing.items.slice(0,result.today)){
   const e=row.estimate,description=projectionStatus[e.category];
   const end=e.start%60===0?16:19;
   const interval=when(e.start).slice(11,end)+' – '+when(e.finish).slice(11,end);
   const b=btn('',()=>{if(capacity&&!active&&!saving)openCase(row.incident_id,row.version,true)});
   b.dataset.slot=String(e.rank);
   b.setAttribute('aria-label','打开第 '+e.rank+' 件，'+interval+'，'+description);
   b.append(node('strong',interval),node('small','第 '+e.rank+' 件 · '+description,
    ['in_time','unknown'].includes(e.category)?'':'warn'));
   agenda.append(b);
  }
 }
 return agenda;
}
function todayOption(result,request,started){
 const choice=result.today_option;
 if(!choice)return null;
 const until=started+choice.usable_seconds*1000;
 if(performance.now()>=until)return null;
 const block=node('details');block.id='todayOption';
 block.append(node('summary','比较今日顺序 · 预计可挽回 '+choice.saved+' 件，'+choice.delayed+' 件稍后处理'));
 const note=node('p','最晚于 ');
 note.append(timestamp(choice.start_by),node('span',' UTC 开始，连续处理，每件 15 分钟。稍后处理的案件仍可按时完成。'));
 const grid=node('div',null,'optionSlots');
 const expire=()=>{
  if(!block.isConnected)return;
  block.replaceChildren(node('summary','今日换序对照已失效，请重新计算。'));
  block.open=false;
 };
 for(const [slot,rank] of choice.order.entries()){
  const row=listing.items[rank-1],planned=listing.items[slot].estimate;
  const delta=planned.start-row.estimate.start;
  const effect=delta===0?'时段不变':delta<0?'提前 '+waitDuration(-delta)+'，可转按时':
   '推迟 '+waitDuration(delta)+'，仍按时';
  const b=btn('',()=>{
   if(performance.now()>=until){expire();return}
   if(capacity===request&&!active&&!saving&&block.isConnected)openCase(row.incident_id,row.version,true);
  });
  b.dataset.original=String(rank);
  b.append(node('strong',when(planned.start).slice(11)+' · 原第 '+rank+' 件'),node('small',effect));
  b.setAttribute('aria-label','查看原第 '+rank+' 件，'+effect);grid.append(b);
 }
 block.append(note,grid,node('p','仅作对照。列表及“下一件”仍按原顺序，名额不变。不会自动接班或变更案件。'));
 optionTimeout=setTimeout(expire,Math.max(0,until-performance.now()));
 return block;
}
function assistance(result,request,started){
 const valid=trial=>performance.now()<started+trial.usable_seconds*1000;
 if(!result.help_today?.some(valid))return null;
 const block=node('details');block.id='assistToday';
 const title=node('summary','试算同事今天协助的效果');
 const intro=node('p','假设一位同事有相同的来源权限，今天能帮忙处理你可认领的案件。');
 const select=node('select');select.id='assistCount';
 const label=node('label','额外名额');label.htmlFor='assistCount';
 const field=node('div',null,'line');field.append(label,select);
 const details=node('div');details.id='assistResult';details.setAttribute('aria-live','polite');
 block.append(title,intro,field,details,
  node('p','双方各按原顺序处理，无人延后开工。未查询同事的日程或权限，也未分派案件。'));
 function show(){
  clearTimeout(helpTimeout);
  const options=result.help_today.filter(valid);
  if(!options.length){
   block.replaceChildren(node('summary','协助试算已失效，请重新计算。'));
   block.open=false;return
  }
  const chosen=options.find(v=>v.extra===Number(select.value))||options.at(-1);
  select.replaceChildren(...options.map(v=>new Option(
   v.extra+' 件 · '+v.extra*15+' 分钟',String(v.extra),false,v===chosen)));
  title.textContent='同事协助试算'+(chosen.saved?' · 预计可挽回 '+chosen.saved+' 件':' · 预计可提前 '+chosen.earlier+' 件');
  const until=node('p','今天合计可处理 '+chosen.today+' 件。最晚于 ');
  const clock=timestamp(chosen.start_by);clock.textContent=when(chosen.start_by).slice(11);
  until.append(clock,node('span',' UTC 开始。'));
  const head=node('div',null,'helpNumbers');
  head.append(estimateNumber('新增按时',chosen.saved,'teal'),estimateNumber('提前开工',chosen.earlier),
    estimateNumber('今日新增',chosen.today-result.today));
  const slots=node('div',null,'helpSlots');
  for(const slot of chosen.slots){
   const link=btn('定位第 '+slot.rank+' 件 · '+when(slot.start).slice(11),()=>{
    if(capacity!==request||!block.isConnected||active||saving)return;
    if(!valid(chosen)){show();return}
    jumpProjection(slot.page,'at_risk',slot.rank);
   });
   link.dataset.helpRank=String(slot.rank);slots.append(link);
  }
  const end=node('p','这批待办预计于 ');
  end.append(timestamp(chosen.finish),node('span',' UTC 完成。'));
  const scope=node('p','提前开工按整批待办计，含后续日期。');
  details.replaceChildren(head,scope,until,slots,end);
  const seconds=Math.min(...options.map(v=>v.usable_seconds));
  helpTimeout=setTimeout(show,Math.max(1,started+seconds*1000-performance.now()));
 }
 select.onchange=show;
 show();return block;
}
function showProjection(result,request,started){
 if(!result||!Number.isSafeInteger(result.valid_seconds)||result.valid_seconds<=0||
    result.day_utc!==request.day_utc||result.remaining_today!==request.remaining_today)
   throw {code:'expired',status:409};
 const left=result.valid_seconds*1000-(performance.now()-started);
 if(left<=0)throw {code:'expired',status:409};
 capacity=request;
 planTimeout=setTimeout(()=>problem({code:'expired',status:409}),left);
 $('planPanel').hidden=false;$('openEstimate').hidden=true;
 $('openEstimate').setAttribute('aria-expanded','true');
 $('todaySlots').value=String(request.remaining_today);
 $('estimate').textContent='重新计算';
 const c=result.categories,blocked=result.visible-result.eligible;
 const group=node('div');group.id='estimateNumbers';
 group.append(estimateNumber('今日可排',result.today+' / '+result.remaining_today,'teal'),
  estimateNumber('当前可处理',result.eligible),estimateNumber('已逾期',c.expired,c.expired?'amber':''),
  estimateNumber('预计越限',c.too_late+c.at_risk,c.too_late+c.at_risk?'amber':''),
  estimateNumber('时限未知',c.unknown));
 const notes=node('div');notes.id='estimateNotes';
 if(result.eligible){
  const finish=node('p','按原顺序，当前待办预计在 ');finish.append(timestamp(result.finish),node('span',' 完成。'));
  notes.append(finish,node('p','与固定排班相比，'+result.earlier+' 件可提前开工，'+result.newly_in_time+' 件可从越限转为按时。'),
   node('p','预计按时 '+c.in_time+' 件，最早开工仍将越限 '+c.too_late+' 件，等待中可能越限 '+c.at_risk+' 件。'));
 }else notes.append(node('p','目前没有可由你处理的待办。'));
 if(blocked)notes.append(node('p','其余 '+blocked+' 件保留在列表末尾，不占名额。'));
 const links=node('div',null,'actions');links.id='estimateNav';
 if(result.first_at_risk)links.append(btn('定位等待中可能越限的案件',()=>jumpProjection(result.first_at_risk,'at_risk')));
 if(result.first_excluded)links.append(btn('查看未排入的案件',()=>jumpProjection(result.first_excluded,'excluded')));
 if(result.first_page&&!result.today)links.append(btn('返回排程首页',()=>jumpProjection(result.first_page,'today')));
 const info=node('div');info.id='projectionInfo';info.append(notes,todayAgenda(result));
 const option=todayOption(result,request,started);
 const help=assistance(result,request,started);
 $('estimateResult').replaceChildren(group,shortageSummary(result.shortfall),...(option?[option]:[]),...(help?[help]:[]),info,links);
 $('splitGroups').hidden=$('export').hidden=true;
 $('groupNote').hidden=false;
 $('groupNote').textContent='按排程逐件核对 · 共 '+result.visible+' 件'+
  (result.visible?'，本页第 '+(result.offset+1)+'–'+(result.offset+listing.items.length)+' 件':'');
}
function projectionNext(item){
 if(!listing?.projection)return false;
 remaining=[];
 const plan=listing.projection;
 const pos=listing.items.findIndex(row=>row.incident_id===item.incident_id);
 const left=plan.eligible-(plan.offset+pos+1);
 if(pos>=0&&left>0){
  $('left').textContent='排程后续 '+left+' 件 · 仅切换案件';
  $('continue').hidden=false;
 }
 return true;
}
async function followProjection(){
 if(!capacity||!current||active||saving)return;
 let next=listing.items.findIndex(r=>r.incident_id===current.incident_id)+1;
 if(!next||listing.projection.offset+next>=listing.projection.eligible)return;
 if(next===listing.items.length){
  const request=capacity;
  if(!listing.next)return;
  page=listing.next;
  await refresh(null,null,true,null,request);
  if(!capacity||capacity!==request||!listing?.projection||current)return;
  next=0;
 }
 const row=listing.items[next];
 if(row?.estimate?.rank)await openCase(row.incident_id,row.version,true);
}
$('openEstimate').onclick=()=>{
 if(!me?.review_planning||!listing||active||saving)return;
 $('estimate').textContent='计算排程';
 $('planPanel').hidden=false;$('openEstimate').setAttribute('aria-expanded','true');
 $('todaySlots').focus();
};
$('capacityForm').onsubmit=async event=>{
 event.preventDefault();
 if(!listing||!me?.review_planning||active||saving||!/^([0-4])$/.test($('todaySlots').value))return;
 const req={remaining_today:Number($('todaySlots').value),day_utc:Math.floor(listing.as_of/86400),session:me.csrf};
 await refresh(null,null,false,null,req);
 if(capacity===req)$('estimateResult').focus();
};
$('leaveEstimate').onclick=async()=>{
 if(active||saving)return;
 if(capacity)await refresh();else clearProjection();
 if(listing&&me?.review_planning&&!capacity){$('openEstimate').hidden=false;$('openEstimate').focus()}
};
"""
