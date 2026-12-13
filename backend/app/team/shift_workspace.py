"""Private handoff desk. The script renders authorized fields as plain text."""

from ..investigation.workspace_style import STYLE as BASE
from ..telemetry.dashboard import _csp_hash
from . import planning_workspace
from .shift_script import SCRIPT

STYLE = (
    BASE
    + planning_workspace.STYLE
    + """
body{background:radial-gradient(58rem 31rem at 75% -16%,#183353,transparent),#091321;min-height:100vh}
.wrap{max-width:1440px}.intro{margin:24px 0 18px}.intro h1{font-size:28px}
.top .actions{gap:14px}.wordmark a{text-decoration:none;color:#e5edff}.wordmark span{color:#69839e}
#identity{font-size:14px}.kicker{font-size:12px;font-weight:700;letter-spacing:1.8px;color:var(--signal)}
#notice{font-size:14px;min-height:30px;margin:6px 0}#tabs{display:grid;gap:8px;grid-template-columns:repeat(8,minmax(0,1fr));margin-bottom:14px}
#tabs button{border:1px solid var(--line);background:#111f31;padding:12px 15px;color:#b3c9df;text-align:left}
#tabs button:hover{border-color:#75aedc}#tabs button[aria-pressed=true]{border-color:#499e97;background:#123639;color:var(--signal)}
#tabs strong{display:block;font-size:24px;line-height:1.4;font-variant-numeric:tabular-nums}
#tabs button span{font-size:14px}#tabs button[data-tab=overdue] strong{color:var(--amber)}
#filters{display:grid;gap:13px;grid-template-columns:1.3fr 1fr 1fr auto;align-items:end;padding:16px;margin-bottom:0}
#filters button{min-height:44px}.desk{display:grid;grid-template-columns:minmax(320px,.9fr) minmax(0,1.35fr);gap:20px;align-items:start}
#list{display:grid;gap:12px}
#groupNote{font-size:14px;margin:0 0 12px;color:#b7cade}
.readSet{display:grid;gap:8px;min-width:0;border:1px solid #315265;border-radius:12px;padding:10px;background:#0d2230}
.readSet h3{font-size:14px;margin:2px 4px 4px;color:var(--signal)}.readSet .entry{padding:12px}
#reading{margin-top:16px;padding:14px;background:var(--sub);border:1px solid #285062;border-radius:10px}
#reading h3{font-size:16px;margin:0}#observations{padding-left:22px;margin:10px 0}
#observations li{padding:8px 0;border-bottom:1px solid var(--line);font-size:14px}
#observations small{display:block;font-variant-numeric:tabular-nums}#observations details{padding:7px;margin-bottom:0}
#observations code{display:block;overflow-wrap:anywhere}#readNav:empty{display:none}
#nextTask{color:var(--signal)}#readFoot{font-size:14px}
.entry{background:var(--layer);border:1px solid var(--line);border-radius:12px;padding:16px}
.entry[aria-current=true]{background:#132e3a;border-color:#56b6ae;box-shadow:inset 3px 0 #5de0c3}
.entry strong{font-size:16px}.entry .line{gap:9px}.entry code{display:block;margin:8px 0}
.entry p{font-size:14px}.entry .open{padding:6px 15px;color:var(--sky)}
.listHead{margin:0 0 14px}.foot{margin:16px 0}#record{padding:0}
#overview{background:linear-gradient(135deg,#12323b,#14263a);padding:22px;border-bottom:1px solid #345067;border-radius:12px 12px 0 0}
#caseName{font-size:19px;margin:14px 0 6px}#overview p{color:#c0d2df}
#overview .actions{margin-top:14px}#operations{gap:10px}#operations:empty{display:none}
#recordBody{padding:20px}#recordBody h3{margin:16px 0 10px}
#recordBody h3:first-child{margin-top:0}.block{background:#0c1929;padding:14px;border:1px solid #253d54;border-radius:10px;margin:9px 0}
#delta{background:#25291f;border-color:#58462c}#delta:empty,#candidates:empty{display:none}
#delta strong{color:var(--amber)}#delta p{color:#e4d2ae}
details{margin:9px 0;border:1px solid var(--line);border-radius:8px;background:var(--sub);padding:11px 14px}
summary{cursor:pointer;color:var(--sky);font-size:15px}summary::marker{color:#81b9cf}
.ref code{display:block;margin-top:8px}.ref button{margin-top:8px}
#timeline{border-left:1px solid #3c5673;margin:8px 8px 0;padding:0;list-style:none}
#timeline li{position:relative;padding:0 0 15px 18px}#timeline li:before{content:'';position:absolute;left:-5px;top:7px;width:9px;height:9px;background:var(--signal);border-radius:50%}
#timeline time{display:block;color:var(--muted);font-size:12px}#timeline p{font-size:14px;margin:2px 0}
#empty h2{font-size:19px;margin:10px 0}#empty ol{padding-left:22px;margin:16px 0}#empty li{padding:5px 0;color:#b9cde0}
dialog{color:var(--ink);background:#101e2f;max-height:92vh;width:min(460px,94vw);padding:clamp(14px,3vw,25px);overflow:auto;border:1px solid #42627f;border-radius:14px}
dialog::backdrop{background:#030912d6}dialog label{margin-top:14px}dialog .actions{justify-content:flex-end;margin-top:18px}
#err{min-height:1.2em}#pageNav{margin:14px 0}#proof{letter-spacing:2px}
@media(max-width:970px){#tabs{grid-template-columns:repeat(4,minmax(0,1fr))}#tabs button{padding:8px 14px}
 .desk{grid-template-columns:minmax(0,1fr)}.desk.selected #queue,#empty{display:none}
 #filters{grid-template-columns:repeat(2,minmax(0,1fr))}#filters .actions{align-self:end}}
@media(max-width:570px){.intro{margin:14px 0}.intro h1{font-size:24px}.top .actions{gap:12px}.top{padding:10px 0}
 #filters{gap:10px;padding:12px}#tabs{gap:5px}#tabs button{padding:7px 4px;text-align:center}
 #tabs strong{font-size:20px}#tabs button span{font-size:13px}
 .entry,#recordBody,#overview{padding:14px}#caseName{font-size:16px}details{padding:10px}
 #filters .actions{justify-content:start}#filters button{padding:6px 9px}button{font-size:14px}
 .listHead{gap:8px}.intro p{font-size:14px}}
"""
)
HTML = (
    """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>值班队列 · RiskOps</title>
<style>"""
    + STYLE
    + """</style></head><body>
<header class="top"><div class="wrap line"><div class="wordmark">
<svg width="25" height="29" viewBox="0 0 28 32" fill="none" aria-hidden="true">
<path d="M14 2 26 7v8c0 6-4 11-12 15C6 26 2 21 2 15V7L14 2Z" stroke="currentColor" stroke-width="2"/>
<path d="M5 16h5l3-6 3 11 2-5h5" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
<a href="/">RiskOps</a><span>/</span><strong>值班队列</strong></div>
<nav class="actions"><a href="/">协作台</a><a href="/investigate">统一调查</a>
<span id="identity" class="teal"></span></nav></div></header>
<main class="wrap"><div class="line intro"><div>
<h1>案件交接</h1><p>接班人确认前，原负责人继续负责。所有时间均为 UTC。</p></div>
<div class="actions"><span class="badge teal">隔离演练</span>
<button id="openEstimate" aria-expanded="false" aria-controls="planPanel" type="button" hidden>预估排班</button>
<button id="refresh" type="button">刷新队列</button></div></div>
<nav id="tabs" aria-label="队列视图"></nav>
<form id="filters" class="panel" hidden>
<label>来源<select id="source"><option value="">全部有权来源</option></select></label>
<label>优先级<select id="priority"><option value="">全部优先级</option>
<option>P1</option><option>P2</option><option>P3</option><option value="unranked">未分级</option></select></label>
<label>负责人<input id="owner" autocomplete="off" placeholder="输入账号" maxlength="48"></label>
<div class="actions"><button class="primary" type="submit">筛选</button><button type="button" id="clear">清除</button></div></form>"""
    + planning_workspace.PANEL
    + """
<p id="notice" role="status" aria-live="polite">正在验证身份…</p>
<div id="desk" class="desk" hidden>
<section id="queue"><div class="line listHead"><h2 id="heading" tabindex="-1">当前队列</h2>
<div class="actions" id="tools"><button id="splitGroups" type="button" hidden>拆开阅读</button><button id="export" type="button" hidden>脱敏导出</button></div></div>
<p id="groupNote" hidden></p><div id="list"></div><div class="actions" id="pageNav"></div></section>
<aside id="empty" class="panel"><span class="kicker">交接提示</span><h2>从左侧选择一个案件</h2>
<ol><li>先核对来源、发生时段和证据缺口。缺少时限时，逾期状态显示未知。</li>
<li>认领后可引用已登记的案件、观察或修订。地址相同不能确认身份。</li>
<li>提交归档后须由另一位有权成员独立复核。新证据可能触发重审。</li></ol>
<p>处置审批另行办理。此页面不会发送通知、调用模型或执行外部处置。</p></aside>
<section id="record" hidden class="panel">
<div id="overview"><div class="line"><button id="back" type="button">返回列表</button><span id="revision" class="badge"></span></div>
<h2 id="caseName" tabindex="-1"></h2><div id="planDetail"></div><div id="facts"></div>
<section id="reading" hidden><div class="line"><h3>本案 SSH 证据</h3><span class="badge" id="readCount"></span></div>
<p id="readFoot"></p><ol id="observations"></ol><div id="readNav" class="actions"></div></section>
<div id="operations" class="actions"></div>
<div class="actions" id="continue" hidden><button id="nextTask" type="button">下一条待办 →</button><span id="left"></span></div></div>
<div id="recordBody"><div class="block" id="delta"></div>
<div class="line"><h3>支持证据</h3><a id="investigate">查看 SSH 详情 ↗</a></div>
<p>HTTP 地址可能来自代理。网络记录只说明观测事实。关联不代表同一人。</p>
<div id="links"></div><div id="candidates"></div>
<h3>交接记录</h3><ol id="timeline"></ol><button id="older" type="button" hidden>查看更早记录</button></div>
</section></div></main>
<dialog id="dialog" aria-labelledby="question"><form id="confirm">
<h2 id="question"></h2><p id="summary"></p>
<label id="targetLabel">接班人账号<input id="target" autocomplete="off" maxlength="48"></label>
<label id="reasonLabel">依据或交接说明<textarea id="reason" maxlength="300" rows="3" placeholder="简述核对结果，请勿写入个人信息和敏感内容"></textarea></label>
<label>当前账号密码<input id="proof" type="password" required maxlength="256" autocomplete="current-password"></label>
<p class="warn" role="alert" id="err"></p>
<div class="actions"><button type="button" id="cancel">取消</button><button type="submit" id="confirmAction" class="primary">确认</button></div></form>
</dialog><script>"""
    + SCRIPT
    + """</script></body></html>"""
)
CSP = (
    "default-src 'none'; script-src "
    + _csp_hash(SCRIPT)
    + "; style-src "
    + _csp_hash(STYLE)
    + "; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
)
