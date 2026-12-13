"""Optional controls for an explicitly enabled, isolated collaboration desk."""

STYLE = """
#openEstimate{border-color:#367878;color:var(--signal)}
#planPanel{background:linear-gradient(110deg,#113039,#142337 60%);border:1px solid #366067;
 border-radius:13px;padding:18px 20px;margin-top:14px}
#planPanel h2{font-size:19px}#planPanel p{color:#bfd0df;font-size:14px}
#planIntro{max-width:48rem}#capacityForm{display:flex;align-items:end;gap:10px;flex-wrap:wrap}
#capacityForm select{min-width:9rem;font-variant-numeric:tabular-nums}
#capacityForm button{min-height:44px}#planHelp{color:#b4c5d8}
#estimateResult:empty{display:none}#estimateResult{margin-top:14px}
#estimateNumbers{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}
#estimateNumbers div{padding:10px 13px;background:#0c1e2c;border:1px solid #2b4c61;border-radius:9px}
#estimateNumbers strong{display:block;font-size:24px;line-height:1.3;font-variant-numeric:tabular-nums}
#estimateNumbers span{font-size:13px;color:#bdd2e4}#estimateNotes{margin:12px 0 8px}
#shortage{margin-top:12px;display:flex;align-items:center;justify-content:space-between;
 gap:10px;flex-wrap:wrap;border-radius:8px;background:#0d2131;padding:11px 13px}
#shortage.deficit{background:#29251d;border-left:3px solid #efb869}
#shortage strong{color:var(--amber);font-size:16px}
#shortage p{margin:2px 0;line-height:1.6}
#shortage time{font-variant-numeric:tabular-nums}
#locateShortage{min-height:44px;color:#ffe2a7;background:#383022;border-color:#b79757}
#locateShortage:hover{background:#473c2a;border-color:#ffd489}
#estimateNav:empty{display:none}#estimateNav{margin-top:12px}
#planPanel details{margin-bottom:0;padding:9px 12px}#planPanel summary{font-size:14px}
#planPanel time{color:#d1e0ee}
#estimateResult:focus-visible{outline:2px solid #8fccc6;border-radius:9px;outline-offset:5px}
#projectionInfo{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px;margin-top:14px}
#projectionInfo #estimateNotes{margin:0}
#todayAgenda{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;align-content:start}
#todayAgenda h3{font-size:14px;color:var(--muted);grid-column:1/-1}
#todayOption{margin-top:12px;background:#102c30;border:1px solid #2c6768;border-radius:9px}
#todayOption summary{line-height:1.7;cursor:pointer;color:var(--signal)}
#todayOption .optionSlots{display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(min(100%,184px),1fr))}
#todayAgenda button,#todayOption button{text-align:left;font-size:14px;padding:7px 11px;background:#112d37;border-color:#366069}
#todayAgenda button:hover,#todayOption button:hover{background:#18414b;border-color:var(--signal)}
#todayAgenda button strong,#todayOption button strong{font-variant-numeric:tabular-nums}
#todayAgenda button small,#todayOption button small{display:block;color:#b9cfe3}
#todayAgenda button small.warn{color:var(--amber)}
#todayAgenda p{grid-column:1/-1}
.estimateLine{border-left:3px solid #5ed7bf;margin:4px 0 13px;padding:8px 11px;
 background:#0b2632;border-radius:0 8px 8px 0;font-size:14px}
.estimateLine .line{gap:5px}.estimateLine .badge{line-height:1.4}
.estimateLine p{font-size:13px;color:#c4d5e4;margin:4px 0 0}
.estimateLine.risk{background:#29251d;border-color:#efb869}
.estimateLine.unknown{background:#172738;border-color:#93c9ff}
.estimateLine.excluded{background:#101a29;border-color:#6c819c;color:#c4d5e4}
.estimateLine time{font-variant-numeric:tabular-nums;letter-spacing:0}
#planDetail:empty{display:none}
@media(max-width:800px){
 #estimateNumbers{grid-template-columns:repeat(3,minmax(0,1fr))}
 #projectionInfo{grid-template-columns:minmax(0,1fr);gap:9px}
 #planPanel{padding:15px}#planPanel .line{align-items:flex-start}
 #estimateNumbers div{padding:8px 10px}
}
@media(max-width:470px){
 #estimateNumbers{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
 #estimateNumbers strong{font-size:21px}
 #estimateNumbers div:last-child{grid-column:1/-1;display:flex;gap:12px;align-items:center}
 #capacityForm{width:100%}#capacityForm label{width:100%}
 #planPanel{padding:12px}#planPanel .actions{gap:7px}
 #capacityForm button{flex-grow:1}
 #todayAgenda button{padding:7px 8px;font-size:13px}
 #shortage{padding:8px 10px;gap:6px}#locateShortage{width:100%}
}
"""

PANEL = """
<section id="planPanel" aria-labelledby="planTitle" hidden>
<div class="line"><div id="planIntro"><h2 id="planTitle" tabindex="-1">我的班内排程</h2>
<p>只估算当前筛选范围内的工作，按本轮等待起点排序。每件 15 分钟，未用名额当天失效。</p>
</div><form id="capacityForm">
<label>今天还可处理几件<select id="todaySlots" required aria-describedby="planHelp">
<option value="" disabled selected>请选择</option>
<option value="0">0 件</option><option value="1">1 件</option><option value="2">2 件</option>
<option value="3">3 件</option><option value="4">4 件</option></select></label>
<button type="submit" id="estimate" class="primary">计算排程</button>
<button type="button" id="leaveEstimate">返回原队列</button></form></div>
<div id="estimateResult" role="region" tabindex="-1" aria-label="个人排程结果"></div>
<details><summary>时间与名额如何计算</summary>
<p id="planHelp">以 UTC 日期为准，06:00 可开始，最晚 18:15 完成。从明天起每天最多 4 件。
固定排班在 06、10、14、18 时开工，机动排班在同一时段内尽早开工。两者均采用你填报的剩余名额。</p>
<p>名额缺口按最早截止优先估算，列表仍按等待起点排序。只计算有明确时限、最快开工还能赶上的待办。
对每个截止时刻，用此前应办件数减去你能完成的件数，取最大差额。每个名额为 15 分钟。
接班或借调仍需人工核实权限和可用时间，页面不会通知其他人。</p>
<p>若今日完整时段都在这一页，另试算能否通过换序减少超时。仅允许把仍能按时完成的案件推迟一个时段，
让原来预计越限的案件赶在截止前完成。时限未知或最快开工仍无法赶上的案件不移动。有改善且仍来得及开工时才显示对照。</p>
<p>到达截止时刻即提示风险。时限未知的案件仍逐项排入。此处只估算当前待办，未计新到案件、休息或其他工作。
不会认领案件、修改实际班表或替你作出决定。完成操作后请按实际余量重新估算。</p>
</details></section>
"""
