"""Read-only, local traffic map for the authenticated console."""
from .traffic_land import LAND
from . import ai_monitor_dashboard

SECTION = r"""
<section id="traffic-section" aria-busy="false" aria-labelledby="traffic-title">
<div class="tm-head">
 <div><h2 id="traffic-title">流量地图</h2><div class="tm-sub">来源 IP 属地 → 目的服务器 · 仅统计确认入站的日志</div></div>
 <form id="traffic-filter">
  <label>时间范围<select id="traffic-minutes"><option value="15" selected>最近 15 分钟</option><option value="60">最近 1 小时</option><option value="360">最近 6 小时</option><option value="1440">最近 24 小时</option></select></label>
  <label>目的节点<select id="traffic-source"><option value="all">全部节点</option></select></label>
  <label>协议<select id="traffic-protocol"><option value="all">全部协议</option></select></label>
  <button id="traffic-submit" type="submit">更新地图</button>
 </form>
</div>
__MONITOR__
<div id="traffic-status" role="status" aria-live="polite"></div>
<div id="traffic-results" hidden>
 <div id="traffic-warnings" role="status" hidden></div>
 <div id="traffic-direction" class="tm-sub" hidden></div>
 <dl class="tm-counts">
  <div><dt>入站日志</dt><dd id="traffic-total"></dd></div>
  <div><dt>来源已定位</dt><dd id="traffic-located"></dd></div>
  <div><dt>来源未定位</dt><dd id="traffic-unknown"></dd></div>
  <div><dt>来源地点数</dt><dd id="traffic-places"></dd></div>
 </dl>
 <div class="tm-grid">
  <div class="tm-stage">
   <div class="tm-line"><h3>入站流向</h3>
    <span class="tm-key"><span>来源</span><span>目的节点</span></span>
   </div>
   <svg id="traffic-world" viewBox="-18 -18 1036 536" role="group" aria-label="来源地点到目的节点所在城市的入站流向，详细数据见下方表格">
    <defs>
     <pattern id="traffic-grid" width="83.3333" height="83.3333" patternUnits="userSpaceOnUse"><path d="M0 83.3333V0H83.3333" fill="none" stroke="#243d56" stroke-width="1.4"/></pattern>
     <clipPath id="traffic-bounds"><rect width="1000" height="500"/></clipPath>
    </defs>
    <rect width="1000" height="500" fill="url(#traffic-grid)"/>
    <path d="__LAND__" fill-rule="evenodd" fill="#22425b" stroke="#416480" stroke-width="1.1" stroke-linejoin="round"/>
    <path d="M0 250H1000M500 0V500" stroke="#547592" stroke-opacity=".45" stroke-dasharray="5 6"/>
    <g id="traffic-lines" clip-path="url(#traffic-bounds)" fill="none" pointer-events="none"></g>
    <g id="traffic-origins"></g>
    <g id="traffic-place-labels" pointer-events="none" aria-hidden="true"></g>
    <g id="traffic-targets" pointer-events="none"></g>
   </svg>
   <div id="traffic-focus" class="tm-line"><span id="traffic-selected" role="status"></span><button id="traffic-clear" type="button" hidden>显示全部地点</button></div>
   <div id="traffic-missing" class="tm-sub"></div>
   <div id="traffic-legend" class="tm-sub"></div>
  </div>
  <div class="tm-rail">
   <h3>目的节点</h3>
   <div id="traffic-nodes"></div>
   <h3>主要来源地点</h3>
   <div id="traffic-ranking"></div>
   <button id="traffic-unlocated" type="button" aria-pressed="false" hidden></button>
  </div>
 </div>
 <div class="tm-line"><h3>流向明细</h3><span id="traffic-filtered"></span></div>
 <div class="table-wrap"><table aria-label="分组日志明细"><thead><tr><th>来源地点</th><th>目的节点及城市</th><th>日志来源</th><th>协议</th><th>日志数</th><th>最近一条（本地时间）</th></tr></thead><tbody id="traffic-rows"></tbody></table></div>
 <h3>采集覆盖</h3>
 <div class="table-wrap"><table aria-label="已登记节点采集覆盖"><thead><tr><th>监控节点</th><th>SSH</th><th>防火墙</th></tr></thead><tbody id="traffic-coverage"></tbody></table></div>
 <p id="traffic-limit" class="tm-sub"></p>
</div>
<p class="tm-note">每条连线从来源 IP 的估计属地指向目的节点的登记城市。同一地点的节点共用标记，跨太平洋连线在地图两侧衔接。箭头表示入站方向，实际网络路径未知。同一次活动可能产生多条 SSH 或防火墙日志，日志数不能换算为带宽、连接数或攻击次数。</p>
<div class="tm-sub">离线属地库 · <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">DB-IP Lite</a>（CC BY 4.0）<span id="traffic-geoip"></span> · 底图 Natural Earth</div>
</section>
""".replace("__LAND__", LAND).replace("__MONITOR__", ai_monitor_dashboard.PANEL)

STYLE = ai_monitor_dashboard.STYLE + r"""
#workspace-traffic{padding-top:22px}
#traffic-section{font-size:13px;font-variant-numeric:tabular-nums}
#traffic-title{font-size:23px;margin:0 0 5px}
#traffic-section h3{font-size:15px;margin:18px 0 0;color:#e3efff}
#traffic-section .tm-line h3,.tm-rail h3:first-child{margin:0}
.tm-sub,.tm-line,.tm-note,#traffic-status{font-size:12px;color:#a8bed6;line-height:1.65;overflow-wrap:anywhere}
#traffic-section .tm-note{font-size:12px;margin:14px 0 4px}
.tm-head,.tm-line,#traffic-filter{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px}
#traffic-filter{align-items:end;justify-content:start}
#traffic-filter label{display:grid;gap:5px;color:#aac1dc;font-size:12px}
#traffic-filter select{min-width:112px;max-width:208px;width:100%}
#traffic-filter select,#traffic-filter button{height:36px}
#traffic-submit{background:#9cf4e5;color:#0a3133;border-color:#9cf4e5;font-weight:600}
#traffic-status{margin:12px 0 4px}
#traffic-status.error{color:#ffd0a0}
#traffic-warnings{color:#ffdc9a;background:#342b21;border-left:3px solid #eab765;padding:8px 12px;margin:8px 0;line-height:1.6}
.tm-counts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:12px 0 16px;gap:8px}
.tm-counts>div{padding:12px 14px;background:#16293f;border-radius:7px}
.tm-counts dt{color:#a8bed6;font-size:12px}
.tm-counts dd{margin:4px 0 0;font-size:23px;font-weight:650;line-height:1.2;overflow-wrap:anywhere}
#traffic-located{color:#85eed8}
#traffic-unknown{color:#f6cd8a}
.tm-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(216px,23%);gap:12px;margin-bottom:18px}
.tm-stage,.tm-rail{border-radius:9px;border:1px solid #2b435d;padding:14px;min-width:0}
.tm-stage{display:flex;flex-direction:column;background:radial-gradient(ellipse at center,#102d43,#0a192c 80%)}
.tm-stage .tm-line{gap:4px}
#traffic-world{width:100%;margin:auto 0;display:block;max-height:56vh;overflow:visible}
#traffic-origins g{cursor:pointer}
#traffic-origins g:hover .tm-dot,#traffic-origins g:focus-visible .tm-dot,#traffic-origins g[aria-pressed=true] .tm-dot{fill:#ffe199;stroke:#fff}
#traffic-origins g:focus-visible{outline:2px solid #97defd;outline-offset:3px}
#traffic-origins g[aria-pressed=false] .tm-dot{fill:#6ef3dd;stroke:#cafff7}
.tm-key,.tm-key span{display:inline-flex;align-items:center;gap:6px}
.tm-key{gap:16px;color:#c9d9eb;font-size:12px}
.tm-key span::before,#traffic-nodes button::before{content:'';display:inline-block;width:9px;height:9px;background:#6ef3dd;border-radius:50%;flex:none}
.tm-key span+span::before,#traffic-nodes button::before{background:#ffc668;transform:rotate(45deg);border-radius:2px}
#traffic-nodes button.tm-unknown::before{background:transparent;border:1px dashed #a6b7cf}
#traffic-targets text{fill:#ffda94;font-size:18px;font-weight:700;text-anchor:middle;paint-order:stroke;stroke:#0a192c;stroke-width:6px;stroke-linejoin:round}
#traffic-place-labels text{fill:#c4f9f2;text-anchor:middle;font-size:16px;font-weight:600;paint-order:stroke;stroke:#0a192c;stroke-width:5px;stroke-linejoin:round}
#traffic-direction{margin-top:6px;color:#fdcc82}
#traffic-nodes small{display:block;margin-top:3px;font-size:12px;color:#acc1d8}
#traffic-focus{min-height:35px;color:#93efe1;font-size:13px;gap:8px}
#traffic-selected{overflow-wrap:anywhere}
#traffic-clear{padding:5px 9px;font-size:12px}
.tm-rail{background:#0d1a2c}
#traffic-section .tm-rail h3:first-child{margin-top:0}
.tm-rail button{width:100%;display:flex;align-items:center;gap:9px;text-align:left;font-size:13px;margin-top:6px;background:transparent;padding:7px;border-color:transparent}
.tm-rail button:hover,.tm-rail button[aria-pressed=true]{background:#172e43;border-color:#3d687f}
.tm-rail button[aria-pressed=true]{color:#ffe199}
.tm-rail button span{flex:1;overflow-wrap:anywhere}
.tm-rail button strong{flex:none;color:#98e6db}
#traffic-unlocated strong{color:#f6cd8a}
#traffic-nodes:empty::after,#traffic-ranking:empty::after{content:'暂无可展示的分组';display:block;margin-top:8px;color:#9fb9cf;font-size:12px}
#traffic-section .table-wrap{max-height:330px;min-height:0;margin-top:8px}
#traffic-section table{min-width:600px}
#traffic-rows td:nth-child(5),#traffic-rows td:nth-child(6){white-space:nowrap}
#traffic-rows .ip-link[aria-pressed=true]{color:#ffe199}
#traffic-coverage small{display:block;margin-top:4px}
@media(max-width:1120px){
 .tm-grid{grid-template-columns:minmax(0,1fr)}
 .tm-rail{display:grid;grid-template-columns:1fr 1fr;gap:10px 24px}
 #traffic-section .tm-rail h3{margin:0;grid-row:1}
 #traffic-nodes,#traffic-ranking{grid-row:2}
 #traffic-unlocated{grid-column:2}
}
@media(max-width:850px){#workspace-traffic{padding-top:12px}}
@media(max-width:620px){
 #traffic-filter{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));width:100%}
 #traffic-filter label{min-width:0}
 #traffic-filter select{min-width:0;max-width:none;padding:6px}
 .tm-counts{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
 .tm-counts>div{padding:9px 10px}
 .tm-counts dd{font-size:20px}
 .tm-stage,.tm-rail{padding:10px}
 #traffic-world{margin:7px 0}
 #traffic-targets text{font-size:33px;stroke-width:9px}
 #traffic-place-labels text{font-size:30px;stroke-width:8px}
 #traffic-place-labels text:nth-child(n+3){display:none}
 #traffic-targets .tm-pin{transform:scale(1.3)}
 .tm-rail{display:block}
 #traffic-section .tm-rail h3:not(:first-child){margin-top:12px}
 .tm-rail button{padding:7px 4px;margin-top:2px}
}
"""

SCRIPT = ai_monitor_dashboard.SCRIPT + r"""
const trafficMap=(()=>{
 const warnings=new Map(Object.entries({
  coverage_gap:'近期有日志缺口，或观测起点晚于所选时段',coverage_unknown:'所选时段的历史回执无法完整核实',
  collection_degraded:'部分采集异常或有延迟，请核对下方采集覆盖',database_unavailable:'部分日志库暂不可用',
  source_quiet:'部分日志超过 6 小时没有新内容（见下方采集覆盖），请核对服务器的日志规则和日志服务',
  sample_limit:'已达到日志读取上限',geoip_unavailable:'离线属地库不可用',geoip_stale:'属地库可能已过期',
  geoip_limit:'部分来源超出定位上限',group_limit:'已达到分组上限',malformed_event:'部分记录无法解析',
  query_timeout:'查询超时，结果可能不全'
 }));
 const states=new Map(Object.entries({current:'正常',degraded:'异常',delayed:'延迟',stale:'长时间未更新',
  never_seen:'尚未收到',unavailable:'暂不可用',profile_drift:'规则与登记配置不一致',
  delivery_delay:'接收延迟',collector_error:'采集器异常',missing_coverage:'覆盖情况未知',
  profile_boundary:'已达配置有效时间边界',coverage_start:'开始采集',collection_report:'采集报告有提示',
  catching_up:'正在追赶',journal_cursor_unavailable:'日志可能有缺口'}));
 const number=value=>value.toLocaleString('zh-CN');
 const time=us=>us?when(us/1000):'尚未收到';
 const protocol=id=>id==='unknown'?'未识别':id;
 const located=f=>Number.isFinite(f?.lat)&&Number.isFinite(f.lon)&&Math.abs(f.lat)<=90&&Math.abs(f.lon)<=180;
 // Use the same equirectangular projection as the embedded land outline.
 const project=f=>({x:(180+f.lon)*1000/360,y:(90-f.lat)*500/180});
 const key=f=>located(f)?f.lat+','+f.lon:'unknown';
 const label=f=>[f.country_name||f.country,f.city].filter(Boolean).join(' · ')||'属地未知';
 const sum=rows=>rows.reduce((total,item)=>total+item.count,0);
 const byCount=(a,b)=>b.count-a.count;
 const unread=data=>data.scanned===0&&data.warnings.some(code=>code==='query_timeout'||code==='database_unavailable');
 let request=null,deadline=null,packet=null,focus=null,places=[],destinations=new Map();
 const destination=id=>destinations.get(id);
 const cityName=id=>located(destination(id))?label(destination(id)):'目的地未定位';
 function element(tag,content){
  const node=document.createElement(tag);node.textContent=content;return node;
 }
 function svg(parent,tag,attrs={},content){
  const node=document.createElementNS('http://www.w3.org/2000/svg',tag);
  for(const [name,value] of Object.entries(attrs))node.setAttribute(name,String(value));
  if(content!==undefined)node.textContent=content;
  parent.append(node);return node;
 }
 function options(id,all,items){
  const select=$(id),selected=select.value||'all';
  select.replaceChildren(...[['all',all],...items].map(([value,caption])=>{
   const option=element('option',caption);option.value=value;return option;
  }));
  select.value=selected;
 }
 function group(rows,getKey){
  const buckets=new Map();
  for(const row of rows){
   const id=getKey(row);
   if(!buckets.has(id))buckets.set(id,{id,rows:[],count:0});
   const item=buckets.get(id);item.rows.push(row);item.count+=row.count;
  }
  return [...buckets.values()].sort(byCount);
 }
 function coverage(source){
  const row=document.createElement('tr');cell(row,source.id+' · '+cityName(source.id));
  for(const item of [source.ssh,source.network]){
   if(!item){cell(row,'未配置');continue;}
   const quiet=item.quiet_since_us?'超过 6 小时没有新日志（'+time(item.quiet_since_us)+' 起）':'';
   const status=quiet&&item.status==='current'?'':states.get(item.status)||'未知',reason=states.get(item.reason)||item.reason;
   const td=cell(row,[quiet,status,reason,item.recent_gap?'近期存在覆盖缺口':item.coverage==='unknown'?'覆盖未知':''].filter(Boolean).join(' · '));
   if(quiet||item.status!=='current'||item.recent_gap)td.className='error';
   td.append(element('small',item.id+(quiet?' · 最近应答 ':' · 最近接收 ')+time(item.last_us)));
  }
  $('traffic-coverage').append(row);
 }
 function route(layer,start,end,weight){
  // Take the shorter longitude span. For a date-line crossing draw a
  // translated copy through the opposite edge of the same clipping box.
  const dx=end.x-start.x;
  const wrap=dx>500?-1000:dx< -500?1000:0;
  const x=end.x+wrap,y=end.y;
  const distance=Math.hypot(x-start.x,y-start.y);
  const mid=(start.y+y)/2,bend=Math.min(mid,96,distance*.32);
  const cx=(start.x+x)/2,cy=mid-bend;
  const segment=shift=>'M'+(start.x+shift)+' '+start.y+' Q'+(cx+shift)+' '+cy+' '+(end.x+(wrap+shift))+' '+y;
  svg(layer,'path',{d:segment(0)+(wrap?' '+segment(-wrap):''),stroke:'#66dece',
   'stroke-width':1.4+2.6*weight,opacity:focus ? .98 : .45+.4*weight});
  // Put the arrow on the curve and align it to its tangent. Leave nearby
  // cities unobscured by arrowheads when the markers are almost touching.
  if(distance<40)return;
  const t=distance<90 ? .5 : .65;
  const ax=(start.x+(x-start.x)*t+1000)%1000;
  const ay=start.y+(y-start.y)*t-2*t*(1-t)*bend;
  const angle=Math.atan2(y-start.y+2*bend*(2*t-1),x-start.x)*180/Math.PI;
  const arrow='M-8 -6 L7 0 L-8 6 L-5 0Z';
  svg(layer,'path',{d:arrow,transform:'translate('+ax+' '+ay+') rotate('+angle+')',
   class:'tm-arrow',fill:'#b1fff1',stroke:'#153e50','stroke-width':1});
 }
 function lines(rows){
  const layer=$('traffic-lines');layer.replaceChildren();
  const paths=[];
  let missing=0,local=0;
  for(const p of places){
   if(focus&&focus!==p.id)continue;
   for(const dst of group(p.rows,f=>key(destination(f.source_id)))){
    const pos=destination(dst.rows[0].source_id);
    if(!located(pos))continue;
    if(dst.id===p.id){local+=dst.count;continue;}
    paths.push({place:p,end:project(pos),count:dst.count});
   }
  }
  for(const f of rows)if(!located(f)||!located(destination(f.source_id)))missing+=f.count;
  // Bound visual density. All returned records remain in the table.
  const top=paths.sort(byCount).slice(0,24);
  for(const path of [...top].reverse())route(layer,path.place,path.end,Math.sqrt(path.count/top[0].count));
  const cap=top.length<paths.length?top.length+' / '+paths.length:top.length;
  const notes=[];
  if(paths.length)notes.push('按日志量展示 '+cap+' 条城市流向，来源圆点越大，日志越多');
  if(local)notes.push(number(local)+' 条起止坐标相同');
  if(missing)notes.push(number(missing)+' 条缺少来源或目的地坐标，仅在明细中列出');
  text('traffic-legend',notes.join('。'));
 }
 function point(p){
  const r=2.6+8*Math.sqrt(p.count/places[0].count);
  const title=p.name+' → '+[...new Set(p.rows.map(f=>cityName(f.source_id)))].join('、')+' · '+number(p.count)+' 条日志';
  const node=svg($('traffic-origins'),'g',{transform:'translate('+p.x+' '+p.y+')',role:'button',tabindex:0,'aria-label':title});
  svg(node,'title',{},title);
  svg(node,'circle',{r:r+5,fill:'#55dfd4',opacity:.17});
  svg(node,'circle',{r,class:'tm-dot','stroke-width':1.3});
  node.addEventListener('click',()=>select(p.id));
  node.addEventListener('keydown',event=>{
   if(event.key==='Enter'||event.key===' '){event.preventDefault();select(p.id);}
  });
  p.marker=node;
 }
 function row(f){
  const tr=document.createElement('tr');
  const place=element('button',located(f)?label(f):label(f)+'（无坐标）');
  place.type='button';place.className='ip-link';place.setAttribute('aria-pressed',String(focus===key(f)));
  place.addEventListener('click',()=>{
   select(key(f));
   ($('traffic-clear').hidden?$('traffic-submit'):$('traffic-clear')).focus();
  });
  cell(tr,'').append(place);cell(tr,f.source_id+' · '+cityName(f.source_id));cell(tr,f.channel==='ssh'?'SSH':'防火墙');
  cell(tr,protocol(f.protocol));cell(tr,number(f.count));cell(tr,time(f.last_us));return tr;
 }
 function select(id){
  focus=focus===id?null:id;
  for(const p of places){
   p.marker.setAttribute('aria-pressed',String(focus===p.id));
   p.marker.setAttribute('opacity',!focus||focus===p.id?'1':'.3');
   p.button?.setAttribute('aria-pressed',String(focus===p.id));
  }
  $('traffic-unlocated').setAttribute('aria-pressed',String(focus==='unknown'));
  $('traffic-clear').hidden=!focus;
  const rows=focus?packet.flows.filter(f=>key(f)===focus):packet.flows;
  renderTargets(rows);lines(rows);
  if(unread(packet)){
   text('traffic-selected','查询未完成，无法判断匹配数量。');
   text('traffic-filtered','');
   $('traffic-rows').replaceChildren();
   empty($('traffic-rows'),6,'本次未能读取日志，请稍后重试。');
   return;
  }
  const title=focus==='unknown'?'无法定位':places.find(p=>p.id===focus)?.name;
  const subtitle=title?title+' → '+[...new Set(rows.map(f=>cityName(f.source_id)))].join('、')+' · '+number(sum(rows))+' 条日志':
   !packet.total?'未找到匹配日志，无法据此判断没有活动。':
   places.length?'点选来源地点，查看对应的节点和协议。':'当前分组没有可用的定位坐标。';
  text('traffic-selected',subtitle);
  text('traffic-filtered',(title?title+' · ':'')+rows.length+' 组 · '+number(sum(rows))+' 条日志');
  $('traffic-rows').replaceChildren(...rows.map(row));
  if(!rows.length)empty($('traffic-rows'),6,'本次查询无可展示的分组。');
 }
 function railButton(container,name,count,activate,city){
  const button=document.createElement('button');button.type='button';
  const caption=element('span',name);
  if(city)caption.append(element('small',city));
  button.append(caption,element('strong',number(count)));
  button.addEventListener('click',activate);$(container).append(button);return button;
 }
 function placeLabels(targets,labels){
  const layer=$('traffic-place-labels');layer.replaceChildren();
  const compact=typeof matchMedia==='function'&&matchMedia('(max-width:620px)').matches;
  for(const p of focus?places.filter(p=>p.id===focus):places.slice(0,5)){
   if(new Set(p.rows.map(label)).size>1)continue;
   const name=p.rows[0].city||p.rows[0].country;
   if(!name||name.length>24)continue;
   // Reserve room for the true endpoint markers and previously placed city names.
   const half=Array.from(name).reduce((w,c)=>w+(c.charCodeAt(0)>255?1:.6),0)*(compact?16:9)+5;
   const x=Math.max(half,Math.min(1000-half,p.x)),gap=compact?45:30;
   const y=[p.y-gap,p.y+gap].find(v=>v>=22&&v<=478
    &&!labels.some(l=>Math.abs(l.x-x)<half+l.half&&Math.abs(l.y-v)<gap)
    &&!targets.some(l=>Math.abs(l.x-x)<half+15&&Math.abs(l.y-v)<gap)
    &&!places.some(l=>l!==p&&Math.abs(l.x-x)<half+6&&Math.abs(l.y-v)<gap*.7));
   if(y===undefined)continue;
   svg(layer,'text',{x,y,'dominant-baseline':'central'},name);
   labels.push({x,y,half});
  }
 }
 function renderTargets(rows){
  $('traffic-targets').replaceChildren();$('traffic-nodes').replaceChildren();
  const targets=group(rows,f=>f.source_id);
  for(const item of targets.slice(0,6)){
   const chosen=$('traffic-source').value===item.id;
   const btn=railButton('traffic-nodes',item.id,item.count,()=>{
    $('traffic-source').value=chosen?'all':item.id;$('traffic-source').focus();refresh();
   },cityName(item.id));
   if(!located(destination(item.id)))btn.className='tm-unknown';
   btn.setAttribute('aria-pressed',String(chosen));btn.title=chosen?'显示全部节点':'仅查看此节点';
  }
  const labels=[],pins=[];
  for(const city of group(rows.filter(f=>located(destination(f.source_id))),f=>key(destination(f.source_id)))){
   const pos=destination(city.rows[0].source_id),{x,y}=project(pos);
   pins.push({x,y});
   const ids=[...new Set(city.rows.map(f=>f.source_id))];
   const target=svg($('traffic-targets'),'g',{transform:'translate('+x+' '+y+')'});
   svg(target,'title',{},label(pos)+' · '+ids.join('、')+' · '+number(city.count)+' 条日志');
   const pin=svg(target,'g',{class:'tm-pin'});
   svg(pin,'circle',{r:16,fill:'#ffba51',opacity:.22});
   svg(pin,'path',{d:'M0 -12L12 0 0 12 -12 0Z',fill:'#ffbd58',stroke:'#fff0bf','stroke-width':2});
   svg(pin,'circle',{r:4,fill:'#482e13'});
   // Suppress overlapping labels on dense maps. Node details stay in the table.
   const name=pos.city||pos.country||'';
   if(!name||name.length>20||labels.length>=6)continue;
   const half=Math.max(62,Math.min(180,name.length*13));
   const lx=Math.max(half,Math.min(1000-half,x));
   const ly=[y+47,y-32].find(v=>v>=32&&v<=488&&!labels.some(l=>Math.abs(l.x-lx)<half+l.half&&Math.abs(l.y-v)<44));
   if(ly===undefined)continue;
   labels.push({x:lx,y:ly,half});
   svg(target,'text',{x:lx-x,y:ly-y},name);
  }
  placeLabels(pins,labels);
 }
 function plot(){
  $('traffic-origins').replaceChildren();$('traffic-ranking').replaceChildren();
  places=group(packet.flows.filter(located),key);
  for(const [i,p] of places.entries()){
   const first=p.rows[0];
   p.name=new Set(p.rows.map(label)).size>1?'同一坐标的多个属地':label(first);
   Object.assign(p,project(first));
   if(i<5)p.button=railButton('traffic-ranking',p.name,p.count,()=>select(p.id));
  }
  // Smaller markers remain reachable in dense regions, with an equivalent table action.
  for(const p of places)point(p);
  const missing=packet.flows.filter(f=>!located(f)),unknown=sum(missing);
  const reasons=packet.unknown_reasons;
  const breakdown=[['not_public','非公网地址'],['not_found','无可用坐标'],['limited','定位受限'],['unavailable','属地库不可用']]
   .filter(([reason])=>reasons[reason]>0).map(([reason,caption])=>caption+' '+number(reasons[reason])+' 条');
  text('traffic-missing',breakdown.join(' · '));
  $('traffic-unlocated').hidden=!unknown;
  $('traffic-unlocated').replaceChildren(element('span','无法定位'),element('strong',number(unknown)));
  text('traffic-places',unread(packet)?'—':number(places.length));select(null);
 }
 function render(data){
  packet=data;
  destinations=new Map(data.sources.map(s=>[s.id,s.destination]));
  options('traffic-source','全部节点',data.sources.map(s=>[s.id,s.id+' · '+cityName(s.id)]));
  const count=value=>unread(data)?'—':number(value);
  options('traffic-protocol','全部协议',data.protocols.map(p=>[p.id,protocol(p.id)+' · '+count(p.count)]));
  text('traffic-status',time(data.from_us)+' 至 '+time(data.to_us)+'（本地时间）');
  const ambiguous=data.direction_unknown||0;
  $('traffic-direction').hidden=!ambiguous;
  text('traffic-direction',ambiguous?'已排除 '+number(ambiguous)+' 条防火墙日志，入站方向未核实。':'');
  const notes=data.warnings.map(code=>warnings.get(code)||'部分数据暂不可用');
  if(data.truncated)notes.unshift('结果受限');
  else if(data.partial)notes.unshift('覆盖不完整');
  if(data.omitted)notes.push(number(data.omitted)+' 条日志计入总数，未列入地图和分组明细');
  text('traffic-warnings',notes.join('。'));$('traffic-warnings').hidden=!notes.length;
  for(const name of ['total','located','unknown'])text('traffic-'+name,count(data[name]));
  text('traffic-geoip',data.geoip_release?' · '+data.geoip_release:'');
  text('traffic-limit','本次读取 '+number(data.scanned)+' 条记录，其中 '+number(data.excluded)+' 条无可用对端或无法确认流向。采集覆盖列出全部登记节点，地点与节点排名仅统计已展示分组。');
  $('traffic-coverage').replaceChildren();data.sources.forEach(coverage);
  if(!data.sources.length)empty($('traffic-coverage'),3,'尚未登记可用的采集节点。');
  plot();$('traffic-results').hidden=false;
 }
 function cancel(){
  monitorAI.reset();
  if(deadline!==null)clearTimeout(deadline);
  deadline=null;
  request?.abort();request=null;
  $('traffic-section').setAttribute('aria-busy','false');$('traffic-submit').disabled=false;
 }
 function reset(){
  cancel();packet=null;focus=null;
  $('traffic-results').hidden=true;$('traffic-status').className='';text('traffic-geoip','');
  text('traffic-status','筛选条件已变更，点击“更新地图”查询。');
 }
 async function refresh(){
  if(workspaceView!=='traffic'||request)return;
  reset();
  const current=new AbortController();request=current;
  const query=new URLSearchParams({minutes:$('traffic-minutes').value||'15',source_id:$('traffic-source').value||'all',protocol:$('traffic-protocol').value||'all'});
  $('traffic-section').setAttribute('aria-busy','true');$('traffic-submit').disabled=true;
  text('traffic-status','正在汇总所选范围内的日志…');
  deadline=setTimeout(()=>{
   if(request!==current)return;
   cancel();
   $('traffic-status').className='error';
   text('traffic-status','等待地图响应超时，未展示本次结果，请重试。');
  },15000);
  try{
   const data=await get('/api/traffic-map?'+query,current.signal);
   if(request===current)render(data);
  }catch(error){
   if(request!==current)return;
   $('traffic-status').className='error';
   text('traffic-status',error?.message?.includes('登录已失效')?'登录已失效，请重新登录。':'暂时无法读取地图，请缩短时间范围或稍后重试。');
  }finally{if(request===current)cancel();}
 }
 function initialize(){
  $('traffic-filter').addEventListener('submit',event=>{event.preventDefault();return refresh();});
  for(const name of ['source','protocol','minutes'])$('traffic-'+name).addEventListener('change',reset);
  $('traffic-clear').addEventListener('click',()=>select(null));
  $('traffic-unlocated').addEventListener('click',()=>select('unknown'));
 }
 return {initialize,refresh,cancel};
})();
"""
