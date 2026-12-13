"""Reversible within-page navigation. Decisions use the ordinary single-item dialog."""

READING = r"""
let separated=false;
let remaining=[];
const entries=()=>$('list').querySelectorAll('article[data-case]');
function clearReading(){
 $('reading').hidden=$('continue').hidden=true;
 delete $('reading').dataset.id;
 for(const key of ['readCount','readFoot','observations','readNav','left'])$(key).replaceChildren();
 delete $('nextTask').dataset.next;
}
function renderGroups(){
 const grouped=Array.isArray(listing.groups);
 $('splitGroups').hidden=$('groupNote').hidden=!grouped;
 $('groupNote').textContent='';
 if(!grouped){
  $('list').replaceChildren(...listing.items.map(itemRow));
  return;
 }
 const children=[],rows=new Map(listing.items.map(item=>[item.incident_id,item]));
 let count=0;
 for(const block of listing.groups){
  const multiple=block.ids.length>1;
  const card=multiple?node('section',null,'readSet'):null;
  if(multiple){
   ++count;
   card.append(node('h3','阅读组 '+count+' · '+block.total+' 件 · '+block.observations+' 条证据'));
  }
  for(const id of block.ids){
   const item=rows.get(id);if(!item)throw {code:'version_changed'};
   rows.delete(id);
   const row=itemRow(item);if(card)card.append(row);else children.push(row);
  }
  if(card)children.push(card);
 }
 if(rows.size)throw {code:'version_changed'};
 $('list').replaceChildren(...children);
 $('splitGroups').textContent=separated?'恢复阅读组':'拆开阅读';
 $('splitGroups').setAttribute('aria-pressed',String(separated));
 $('groupNote').textContent='本页 '+listing.items.length+' 件，'+count+' 个多案阅读组。'+
  (separated?'已拆开。':'节点、账号、对端和 UTC 班次均相同时相邻展示。')+'各案分别核对和提交。';
}
function stageNext(i,rest){
 if(projectionNext(i)||!listing.groups)return;
 const order=listing.groups.flatMap(g=>g.ids), idx=order.indexOf(i.incident_id);
 const pending=new Set(listing.items.filter(v=>v.actions.length&&v.status!=='archived').map(v=>v.incident_id));
 for(const id of listing.remaining||[])pending.add(id);
 const proposed=rest||(idx<0?[]:order.slice(idx+1).concat(order.slice(0,idx)));
 remaining=proposed.filter(id=>id!==i.incident_id&&pending.has(id));
 if(!remaining.length)return;
 $('nextTask').dataset.next=remaining[0];
 $('left').textContent='后续 '+remaining.length+' 件 · 仅切换案件';
 $('continue').hidden=false;
}
$('nextTask').onclick=()=>{
 if(listing?.projection){followProjection();return}
 if(active||saving||!current||!remaining.length)return;
 const id=remaining[0],target=listing.items.find(v=>v.incident_id===id);
 if(!target){
  // A committed action can move neighbors to another authorized page.
  // Locate again on the latest queue and reopen only on this explicit click.
  refresh(id);return;
 }
 openCase(id,target.version,true,remaining.slice(1));
};
$('splitGroups').onclick=()=>{
 if(active||saving||listing?.projection)return;
 separated=!separated;refresh(null,null,true);
};
async function evidencePage(i,item,page,version=null){
 const view=await api('case',{incident_id:i.incident_id,page,version},true),c=view.case;
 if(view.channel!=='ssh'||view.page!==page||c.incident_id!==i.incident_id||
    c.evidence_count!==i.observations||item.version!==i.version||item.evidence!==c.evidence_sha256||
    (c.support_version??null)!==item.support||(version&&version!==c.version)||
    view.events.length!==Math.min(40,c.evidence_count-40*(page-1)))throw {code:'version_changed'};
 return view;
}
function showReading(i,item,view){
 const c=view.case,total=Math.max(1,Math.ceil(c.evidence_count/40)),page=view.page;
 const kinds={auth_failure:'认证失败',auth_success:'认证成功',invalid_user:'账号无效',preauth_abort:'认证前断开',
  ssh_failure:'认证失败',ssh_success:'认证成功'};
 $('observations').replaceChildren();
 $('observations').start=(page-1)*40+1;
 for(const event of view.events){
  const row=node('li');row.dataset.kind='ssh';
  row.append(node('strong',kinds[event.event_type]||event.event_type),
   node('small',event.source_id+' · 发生 '+when(Date.parse(event.occurred)/1000)),
   node('small','接收 '+(event.received?when(Date.parse(event.received)/1000):'未记录')));
  const ref=node('details');
  ref.append(node('summary','查看证据引用'),node('code',event.event_id),node('code',event.record_hash||'未记录'));
  row.append(ref);$('observations').append(row);
 }
 $('readCount').textContent=c.evidence_count+' 条 · '+page+' / '+total+' 页';
 $('readFoot').textContent='仅用于本案独立判断。'+(total>1?'请逐页核对。':'')+
  (view.joint.items.length||view.joint.incomplete?'联合证据请在完整调查页核对。':'完整调查页可核对规则依据。');
 const nav=$('readNav');nav.replaceChildren();
 for(const delta of [-1,1]){
  const target=page+delta;if(target<1||target>total)continue;
  nav.append(btn(delta===1?'下一页证据':'上一页证据',async()=>{
   if(active||saving||current!==i)return;
   const seq=++serial;nav.inert=true;
   try{
    const next=await evidencePage(i,item,target,c.version);
    if(seq===serial&&current===i)showReading(i,item,next);
   }catch(e){if(seq===serial)problem(e)}
   finally{nav.inert=false}
  }));
 }
 $('reading').dataset.id=i.incident_id;$('reading').hidden=false;
}
"""
