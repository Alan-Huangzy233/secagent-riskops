"""Offline collaboration console. Static HTML and hash-pinned script, no dynamic HTML."""

from ..investigation.workspace_style import STYLE as BASE
from ..telemetry.dashboard import _csp_hash
from .workspace_script import SCRIPT

STYLE = (
    BASE
    + """
:root{--card:#14263a}
body{min-height:100vh;background:radial-gradient(45rem 26rem at 20% -10%,#122943,transparent),#091321}
.wrap{max-width:1250px}#auth{max-width:430px;margin:clamp(25px,11vh,145px) auto 0;padding:clamp(18px,4vw,34px)}
.brand{color:var(--signal);display:flex;align-items:center;gap:10px;font-size:21px}
#auth h1{margin:16px 0 8px}#auth label,#auth button{margin-top:18px}#auth button{width:100%}
.crumb{font-size:13px;color:var(--muted)}.teamGrid{display:grid;gap:22px;grid-template-columns:minmax(0,1fr) minmax(265px,30%);align-items:start}
.heading{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin:4px 0 18px}
.heading h2{font-size:20px}.kicker{margin-top:16px;font-size:13px;color:var(--signal)}
h1{font-size:28px}dl{margin:12px 0 14px}
.links{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
#banner{padding-bottom:10px}.identity{font-size:14px}
.entry{padding:15px 0;border-top:1px solid var(--line)}
.entry:last-child{padding-bottom:0}
.row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:14px 0}
.box{padding:15px;margin-top:12px;border-radius:9px;background:var(--sub);border:1px solid var(--line)}
.box em{font-size:13px;font-style:normal;color:var(--muted)}.entry summary{color:var(--sky);font-size:14px}
.approval{padding:19px 20px}.approval h3{font-size:17px}.approval .actions{margin-top:16px}
.approval.active{border-left:3px solid var(--signal)}.approval .summary{font-size:14px;display:flex;gap:6px 14px;flex-wrap:wrap}
#caseBanner{background:linear-gradient(125deg,#122c39,#101e2f);border-color:#285360}
#caseBanner .primary{margin-top:8px}
#members select,#members input{width:100%}.timeline{margin:8px 0;padding:0;list-style:none}
#members .selectScope{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
#members .selectScope input{width:20px;height:20px;min-height:20px;accent-color:var(--signal)}
.timeline li{position:relative;padding:4px 0 15px 20px;border-left:1px solid #47637f;margin-left:6px}
.timeline li:before{content:'';position:absolute;top:12px;left:-5px;border-radius:50%;width:9px;height:9px;background:var(--signal)}
.timeline time{color:var(--muted)}.timeline p{font-size:14px;margin:1px 0}.timeline strong{display:block}
.loop{font-size:14px;padding-left:20px;color:#b7cbe1}.loop li{padding:4px}
dialog{color:var(--ink);background:#101e2f;max-height:90vh;width:min(480px,94vw);padding:clamp(15px,3vw,25px);
 border:1px solid #3f5b78;border-radius:14px;overflow:auto;overflow-wrap:anywhere}
dialog::backdrop{background:#040a13d6}dialog .actions{margin-top:20px;justify-content:flex-end}
dialog label{margin-top:12px}.empty{padding:26px 10px;text-align:center;color:var(--muted)}
.heading button{font-size:14px}.mark{display:inline-flex;align-items:center;gap:7px}.mark:before{
 content:'';width:7px;height:7px;border-radius:50%;background:currentColor}summary{cursor:pointer}
@media(max-width:845px){.teamGrid{grid-template-columns:1fr;gap:0}.top .actions{gap:10px}}
@media(max-width:575px){.row{grid-template-columns:1fr}.top{padding:10px 0}.intro h1{font-size:24px}.approval{padding:14px}.links{gap:10px}dl{grid-template-columns:minmax(0,1fr);gap:2px}dd{margin-bottom:7px}.teamGrid .panel{margin-bottom:13px}}
"""
)
HTML = (
    """<!doctype html><html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>协作台 · SecAgent RiskOps</title><style>"""
    + STYLE
    + """</style></head><body>
<header class="top"><div class="wrap line">
<div class="wordmark"><svg width="27" height="30" viewBox="0 0 28 32" fill="none" aria-hidden="true">
<path d="M14 2 26 7v8c0 6-4 11-12 15C6 26 2 21 2 15V7L14 2Z" stroke="currentColor" stroke-width="2"/>
<path d="M5 16h5l3-6 3 11 2-5h5" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
RiskOps <span class="muted">/</span> <strong>协作台</strong></div>
<div class="actions" id="nav" hidden><a id="go" href="/investigate">统一调查</a>
<a id="shifts" hidden href="/shifts">值班队列</a>
<a id="blind" hidden href="/blind">双人盲审</a>
<a id="brief" hidden href="/brief">交班摘要</a>
<span id="identity" class="identity"></span><button id="exit" class="subtle" type="button">退出登录</button></div>
</div></header>
<main class="wrap">
<div id="banner" role="status" aria-live="polite">正在检查会话…</div>
<form id="auth" class="panel" hidden>
<span class="badge teal mark">隔离演练</span>
<h1>登录协作台</h1><p>使用个人账号查看分配给你的案件与申请。</p>
<label>账号<input id="user" autocomplete="username" required maxlength="48" autocapitalize="none" spellcheck="false"></label>
<label>密码<input id="pass" type="password" autocomplete="current-password" maxlength="256" required></label>
<button type="submit" class="primary" id="login">登录</button>
<p id="authError" class="warn" role="alert"></p>
</form>
<div id="desk" hidden>
<div class="line intro">
<div><h1 id="heading" tabindex="-1">审批与复核</h1><p>批准仅记录决定。模拟操作只会更改本副本中的标签。</p></div>
<span class="badge teal mark">隔离副本 · 禁止外发</span></div>
<div class="teamGrid">
<div>
<section id="caseBanner" class="panel" hidden></section>
<section id="members" class="panel" hidden></section>
<section id="board" hidden>
<div class="heading"><h2>审批记录 <span class="badge" id="count"></span></h2>
<div class="actions"><button id="refresh" type="button">刷新状态</button></div></div>
<div id="cards"></div>
<div class="actions"><button id="prev" type="button" hidden>上一页</button><button id="next" type="button" hidden>下一页</button></div>
</section>
<section class="panel" id="welcome" hidden><h2>只读调查</h2><p>从授权来源检索告警、审阅证据或查看研判历史。</p><a href="/investigate">前往统一调查 →</a></section>
</div>
<aside>
<section class="panel" id="tools" hidden></section>
<section class="panel"><h2>操作范围</h2><p id="about"></p>
<div class="actions" id="sources"></div>
<ol class="loop"><li>分析员核对证据后提交申请。</li><li>审批员独立核对计划及有效期。</li><li>申请人手动模拟，结果留存供审计。</li></ol></section>
<section class="panel"><h2>登录与会话</h2>
<p>空闲 15 分钟或累计 8 小时需重新登录。</p>
<div id="sessions"></div>
<button type="button" id="changePassword">修改密码</button></section>
</aside>
</div></div>
</main>
<dialog id="confirm" aria-labelledby="confirmTitle">
<form id="confirmForm"><h2 id="confirmTitle"></h2>
<div id="confirmInfo"></div>
<label>当前账号密码<input type="password" id="proof" autocomplete="current-password" required maxlength="256"></label>
<label id="newLabel" hidden>新密码（至少 15 个字符）<input type="password" id="replacement" autocomplete="new-password" minlength="15" maxlength="256"></label>
<p id="confirmError" class="warn" role="alert"></p>
<div class="actions"><button id="cancel" type="button">取消</button><button id="accept" class="primary" type="submit">确认</button></div></form>
</dialog>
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
