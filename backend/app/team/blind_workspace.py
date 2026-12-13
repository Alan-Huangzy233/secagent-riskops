"""Explicitly enabled independent review workspace, served on the team origin."""

from ..investigation.workspace_style import STYLE as BASE
from ..telemetry.dashboard import _csp_hash
from .blind_script import SCRIPT

STYLE = (
    BASE
    + """
.wrap{width:min(1330px,100%)}.top{padding:12px 0}.top .actions{gap:16px}
.intro{margin:20px 0 12px}.intro h1{font-size:26px}
.wordmark svg{width:26px;height:30px}.wordmark strong{font-weight:600}
button{min-height:44px}.bar{gap:8px}.hint,.caption{font-size:14px}
.caption{color:var(--sky)}.number{font-variant-numeric:tabular-nums}
#notice{min-height:28px;margin:0 0 12px;scroll-margin-block:16px}
#notice.warn{margin-top:16px;padding:10px 14px;border-left:3px solid var(--amber);background:#241f1d}
#desk{display:grid;grid-template-columns:minmax(250px,24%) minmax(0,1fr);align-items:start;gap:20px}
#queue{position:sticky;top:12px;scroll-margin-block:12px;padding:16px}
#queue h2{font-size:17px}#filter{margin:12px 0;font-size:14px}#queue label{display:block}
#samples{display:grid;align-content:start;gap:8px;max-height:min(60vh,670px);overflow:auto;padding:4px;margin:0 -4px}
#samples button{display:grid;gap:4px;text-align:left;background:var(--sub);padding:10px 12px;border-color:var(--line)}
#samples button:hover{background:#142942;border-color:var(--sky)}
#samples button[aria-current=true]{background:#112f35;border-color:var(--signal)}
#samples .badge{font-size:12px;padding:1px 7px}#samples .number{font-weight:650}
#samples .mono{font-size:13px;color:var(--muted)}#samples .line{gap:5px}
#summary{margin:2px 0 0}#summary:empty{margin:0}
#start{padding:clamp(20px,4vw,48px);background:linear-gradient(130deg,#122b39,#101e2f)}
#start ol{padding-left:22px;margin-top:18px}#start li{padding:6px 0}
#start p{margin-top:10px}#detail{scroll-margin-block:12px}
#headline{background:linear-gradient(125deg,#132b3d,#101e2f);border-top:3px solid var(--signal)}
#headline h2{font-size:21px}#stage{font-size:14px}#keys{margin-bottom:0}
#keys dl{grid-template-columns:auto minmax(0,1fr);margin:6px 0 0}#keys .mono{font-size:13px}
#flow{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:5px;padding:0;margin:15px 0 7px;list-style:none}
#flow li{border-top:3px solid var(--line);padding-top:8px;font-size:14px;color:var(--muted)}
#flow .passed{border-color:#357677;color:#a2d8d3}
#flow [aria-current=step]{color:var(--signal);border-color:var(--signal);font-weight:700}
#flow b{margin-right:6px;font-weight:500}#guide{font-size:14px;color:#bdcfe4}
#detail .panel{margin-bottom:14px}#back{display:none}.groupTitle{margin-bottom:12px}
#evidence{margin-top:12px}.point{display:grid;gap:12px;align-items:center;border-top:1px solid var(--line);
 padding:12px 0;grid-template-columns:minmax(116px,.86fr) minmax(135px,1fr) minmax(0,1.95fr);color:var(--ink);font-size:14px}
label.point{cursor:pointer}label.point:hover{background:#14273b}label.point:has(input:checked){background:#102e32}
.point .index,.point .detail{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center}.point .detail{color:#c2d2e3}
.point .when{font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}
.point .event{display:grid;gap:2px}.point .index{font-weight:600}
.point input{margin:0;padding:0;min-height:20px;height:20px;width:20px;accent-color:var(--signal)}
#refs{margin:4px 0 0;font-size:14px}#refs code{padding:6px 0;border-top:1px solid var(--line)}
#decision{border-color:#2f535b}.decide{display:flex;gap:16px;align-items:end;flex-wrap:wrap}
.decide label{flex:1 1 240px}#submit{min-width:150px}
#file{padding:6px;width:100%;font-size:14px}#file::file-selector-button{background:#203955;border:0;
 border-radius:5px;color:var(--ink);font:inherit;cursor:pointer;min-height:36px;margin-right:10px;padding:4px 10px}
#fileStatus{margin:9px 0 12px;color:var(--sky);font-size:14px}#fileHelp{margin:4px 0 12px}
#files .actions{margin-top:10px}.fileLabel{gap:8px}
.pairs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:12px}
.box{border:1px solid var(--line);border-radius:9px;padding:14px;background:var(--sub)}
.box h3{font-weight:600;font-size:15px}.box p{font-size:14px}.box strong{font-size:18px}
.round{padding-top:9px;margin-top:8px;border-top:1px solid var(--line)}
.round h4{margin:0 0 5px}.round p{margin:3px 0}.round .badge{font-size:14px}
#comparison .actions{margin-top:12px}#advice h3{color:#c5d5e9}
dialog{width:min(448px,93vw);max-height:92vh;overflow:auto;color:var(--ink);background:var(--layer);
 border:1px solid #496789;border-radius:13px;padding:clamp(14px,3vw,24px)}
dialog::backdrop{background:#030b15df}dialog p{margin-top:9px}dialog label{margin-top:18px}
dialog .actions{margin-top:18px;justify-content:flex-end}dialog .actions button{min-width:85px}
@media(max-width:965px){
 #desk{gap:12px;grid-template-columns:minmax(230px,29%) minmax(0,1fr)}
 #queue{padding:12px}.point{grid-template-columns:112px minmax(0,1fr);gap:7px}
 .point .detail{grid-column:1/-1}.decide{gap:10px}}
@media(max-width:765px){
 #desk{grid-template-columns:minmax(0,1fr);gap:0}#queue{position:static;margin-bottom:12px}
 #samples{max-height:clamp(172px,32vh,268px)}#back{display:inline-block}
 #headline h2{font-size:19px}.top .actions{gap:12px}.intro{margin:14px 0 8px}
 #queue label{display:flex;align-items:center;justify-content:space-between;gap:8px}
 #filter{margin:7px 0;font-size:16px;width:auto}
 #queue .line,#samples .line{gap:7px}.point{padding:11px 2px}.point .index{gap:8px}}
@media(max-width:520px){
 .intro h1{font-size:23px}.top .actions{font-size:14px}.top{padding:8px 0}
 .top .line{gap:6px}.wordmark{gap:8px}.wordmark svg{width:22px;height:26px}
 #refresh{padding:6px 10px}#keys dl,.pairs{grid-template-columns:minmax(0,1fr)}
 #keys dl{row-gap:1px}#keys dt{margin-top:6px}.pairs{gap:8px}
 #submit{width:100%}.fileButtons button{flex:1 1 110px;padding-inline:8px}
 .bar{gap:5px}#flow li{font-size:13px}.box{padding:11px}
 #notice{font-size:14px}#advice .pairs{grid-template-columns:repeat(2,minmax(0,1fr))}
 #advice .box strong{font-size:16px}.point .detail{font-size:13px}}
"""
)

HTML = (
    """<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>双人盲审 · RiskOps</title><style>"""
    + STYLE
    + """</style></head><body>
<a class="skip" href="#main">跳到盲审工作区</a>
<header class="top"><div class="wrap line">
<div class="wordmark"><svg viewBox="0 0 28 32" fill="none" aria-hidden="true">
<path d="M14 2 26 7v8c0 6-4 11-12 15C6 26 2 21 2 15V7L14 2Z" stroke="currentColor" stroke-width="2"/>
<path d="M5 16h5l3-6 3 11 2-5h5" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
RiskOps <span class="muted">/</span> <strong>独立复核</strong></div>
<div class="actions"><a id="home" href="/">返回协作台</a>
<button type="button" id="refresh">重新加载</button></div>
</div></header>
<main class="wrap" id="main" tabindex="-1">
<div class="line intro"><h1>双人盲审</h1><span class="badge teal" id="mode" hidden></span></div>
<p id="notice" role="status" aria-live="polite" aria-atomic="true" tabindex="-1">正在核对团队会话…</p>
<div id="desk" hidden>
<nav class="panel" id="queue" aria-labelledby="queueTitle">
<div class="line"><h2 id="queueTitle" tabindex="-1">样本列表</h2><span class="badge" id="count"></span></div>
<p id="summary" class="hint"></p>
<label>筛选进度<select id="filter">
<option value="all">全部样本</option><option value="mine">待我判读</option>
<option value="waiting">等待另一位</option><option value="complete">已完成</option>
</select></label><div id="samples"></div></nav>
<div>
<section class="panel" id="start">
<h2>选择样本，独立判读</h2>
<p>首次打开本轮样本时开始计时。其他样本的计时不受影响。</p>
<ol><li>对照相对时间和代号，勾选支持结论的证据。</li>
<li>选择结论并确认提交。每人每轮只接受一份答案。</li>
<li>两人都完成初判后，各自复判。完成两轮后可比对结果。</li></ol>
<p class="hint">本页只记录判断，不触发处置。</p>
</section>
<section id="detail" hidden aria-labelledby="title">
<div id="headline" class="panel">
<div class="line"><h2 id="title" tabindex="-1"></h2><span id="stage" class="badge"></span></div>
<ol id="flow" aria-label="当前进度"><li><b>01</b>初判</li><li><b>02</b>复判</li><li><b>03</b>比对</li></ol>
<p id="guide"></p>
<details id="keys"><summary id="shortVersion"></summary><dl>
<dt>样本代号</dt><dd class="mono" id="sampleId"></dd>
<dt>完整版本</dt><dd class="mono" id="version"></dd></dl></details>
<div class="line bar"><button id="back" type="button" class="subtle">返回列表</button>
<button id="next" type="button" class="subtle">下一份待判读 →</button></div>
</div>
<section class="panel" id="advice" hidden></section>
<section class="panel" id="comparison" hidden></section>
<section class="panel" aria-labelledby="evidenceTitle">
<div class="line"><h2 id="evidenceTitle">事件证据</h2><span id="selected" class="badge" aria-live="polite"></span></div>
<p class="hint">秒数从最早事件起算。来源、对端和账号编号仅在本版内有效。</p>
<div id="evidence"></div>
<details id="refs"><summary>查看证据代号</summary><div id="refList"></div></details>
</section>
<section id="decision" class="panel" hidden aria-labelledby="roundTitle">
<h2 class="groupTitle" id="roundTitle"></h2>
<div class="decide"><label>我的结论<select id="verdict">
<option value="">请选择结论</option><option value="escalate">升级复核</option>
<option value="review">继续复核</option><option value="dismiss">排除</option>
</select></label>
<button type="button" class="primary" id="submit" disabled>确认提交</button></div>
<p id="actionHint" class="hint"></p></section>
<section class="panel" id="files" aria-labelledby="filesTitle">
<h2 id="filesTitle">脱敏文件</h2>
<p class="hint" id="fileHelp"></p>
<label class="fileLabel">载入本版文件
<input type="file" id="file" accept=".json,application/json" aria-describedby="fileHelp"></label>
<p id="fileStatus" aria-live="polite"></p>
<div class="actions fileButtons">
<button type="button" id="export">导出样本</button>
<button type="button" id="seal" disabled>签署答卷</button>
<button type="button" id="import" disabled>导入答卷</button>
<button type="button" id="clearFile" hidden>清除文件</button>
</div></section>
</section>
</div></div></main>
<dialog id="confirm" aria-labelledby="confirmTitle" aria-describedby="confirmInfo">
<form id="confirmForm">
<h2 id="confirmTitle"></h2><p id="confirmSample" class="caption"></p>
<p id="confirmInfo"></p>
<label>当前账号密码<input id="proof" type="password" required maxlength="256" autocomplete="current-password"></label>
<div class="actions"><button type="button" id="cancel">取消</button>
<button type="submit" id="accept" class="primary">确认</button></div>
</form></dialog>
<script>"""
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
