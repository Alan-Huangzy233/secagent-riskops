"""Authenticated local handoff summary. A data-free shell with CSP-pinned assets."""

from ..telemetry.dashboard import _csp_hash
from .brief_script import SCRIPT

STYLE = """
:root{color-scheme:dark;--muted:#a1b5c9;--edge:#2b4056;--accent:#67e2ca;--warn:#ffd48c;--ink:#edf5ff}
*{box-sizing:border-box}body{margin:0;background:#0b1420;color:var(--ink);font:16px/1.6 system-ui,"Noto Sans CJK SC",sans-serif}
[hidden]{display:none!important}button,input,a{font:inherit;max-width:100%;min-width:0}
a{color:#83caff;text-underline-offset:4px}a:hover{color:#fff}
button,a{touch-action:manipulation;cursor:pointer}input,button{border:1px solid #425b77;border-radius:8px;padding:9px 12px;background:#0d1927;color:inherit}
button{min-height:44px;font-weight:650;background:#1e3348}button.primary{background:var(--accent);border-color:transparent;color:#09211f}
button:disabled{opacity:.6;cursor:progress}button:hover{border-color:var(--accent)}:focus-visible{outline:3px solid #ffe59e;outline-offset:3px}
header{border-bottom:1px solid var(--edge);background:#101e2d}.frame{max-width:1170px;margin:auto;padding:0 28px}
header .frame,.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header .frame{min-height:62px}header a{font-size:15px}.logo{display:flex;align-items:center;gap:9px;font-weight:700}
.logo svg{color:var(--accent)}.sep{color:#69829b;font-weight:400}
h1,h2,h3,p,dl,dd{margin:0}h1{font-size:28px;line-height:1.4}h2{font-size:20px}h3{font-size:16px}p,small,dt{color:var(--muted)}
.intro{margin:28px 0 19px}.scope{color:var(--accent);font-size:14px;font-weight:600;letter-spacing:1px}
.intro p{margin-top:4px}.layout{display:grid;grid-template-columns:minmax(264px,310px) minmax(0,1fr);gap:24px;align-items:start;margin-bottom:42px}
.panel,article{border:1px solid var(--edge);border-radius:12px;background:#112133;min-width:0;padding:19px}
label{display:block;margin:10px 0 2px;font-size:14px;color:#c8dbee;font-weight:540}
input{display:block;margin-top:4px;width:100%;font-variant-numeric:tabular-nums}input[type=file]{font-size:14px;overflow:hidden}
form p,article p,.hint,summary{font-size:14px}form button{width:100%;margin-top:12px}
details{margin-top:19px;padding:13px 0 0;border-top:1px solid var(--edge)}summary{cursor:pointer;color:#a6d5ff;font-weight:600}
details p{margin-top:7px}.muted{color:var(--muted)}.hint{margin-top:14px}
#result{min-width:0;overflow-wrap:anywhere}#notice{margin:0 0 13px;font-size:15px;color:#b8eee4}#notice[role=alert],.warn{color:var(--warn)}
#stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(100px,1fr));gap:9px;margin:14px 0}
#stats div{background:#13273b;padding:12px 14px;border-radius:9px;border:1px solid var(--edge)}
dt{font-size:14px}dd{font-size:22px;line-height:1.4;font-weight:650;font-variant-numeric:tabular-nums}
article{margin-bottom:12px}article h3{font-weight:650;letter-spacing:.02em}article a{font-weight:600;font-size:15px}
article p{margin-top:5px}article .next{color:#ddf4ff;font-size:16px;margin-top:11px}
.tag{display:inline-block;color:var(--accent);background:#123a3d;border-radius:6px;padding:3px 8px;font-size:13px}
.late{color:var(--warn);background:#443321}#cards{margin:13px 0}
#detail{border-left:3px solid var(--accent);margin-bottom:14px}#detail p{margin:6px 0}
.empty{border:1px dashed #40566f;border-radius:10px;color:var(--muted);padding:22px}
@media(max-width:780px){.frame{padding:0 16px}.layout{grid-template-columns:minmax(0,1fr);gap:18px}
.intro{margin:18px 0 15px}h1{font-size:24px}header .frame{min-height:54px;gap:6px}.intro p{font-size:14px}
.panel,article{padding:14px}header a,.logo{font-size:14px}#stats{grid-template-columns:repeat(2,minmax(0,1fr))}
#stats div{padding:9px 12px}.row{gap:8px}.logo{gap:7px}h2{font-size:18px}}
@media(max-width:349px){.frame{padding:0 12px}.logo svg{display:none}}
@media print{header,form{display:none}.layout{display:block}article{break-inside:avoid}}
"""

HTML = (
    """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>交班摘要 · RiskOps</title>
<style>"""
    + STYLE
    + """</style></head><body>
<header><div class="frame">
<div class="logo"><svg width="23" height="26" viewBox="0 0 28 32" fill="none" aria-hidden="true"><path d="M14 2 26 7v8c0 6-4 11-12 15C6 26 2 21 2 15V7L14 2Z" stroke="currentColor" stroke-width="2"/><path d="M5 16h5l3-6 3 11 2-5h5" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
RiskOps<span class="sep">/</span>交班摘要</div><a href="/">返回协作台</a></div></header>
<main class="frame">
<section class="intro"><div class="scope" id="scope">隔离演练 · 本地文件</div>
<h1>核对本班次的交接事项</h1><p id="explain">请先登录协作台。每次打开都会重新检查当前权限。</p></section>
<div class="layout">
<form class="panel" id="briefForm" hidden autocomplete="off">
<h2>班次时间 · UTC</h2><p>包含开始时刻，截止时刻不计入。最长 24 小时。</p>
<label>开始<input id="start" type="text" placeholder="YYYY-MM-DD HH:mm:ss" maxlength="19" spellcheck="false" required></label>
<label>截止<input id="end" type="text" placeholder="YYYY-MM-DD HH:mm:ss" maxlength="19" spellcheck="false" required></label>
<label>再次输入口令<input type="password" id="proof" maxlength="256" autocomplete="off" required></label>
<button class="primary" type="submit" id="make">核对并保存本地摘要</button>
<details id="openLocal"><summary>复验本地文件</summary><p>选择此前保存的 JSON 并输入口令，只提交原时间和核对标记。不会上传本地文件。</p>
<label>选择摘要<input type="file" id="local" accept=".json,application/json"></label>
<button id="check" type="submit" formnovalidate>按当前权限复验</button></details>
<p class="hint">仅保存在本机，不主动发送。已保存的文件无法远程收回，请妥善保管。</p></form>
<div id="result">
<p id="notice" role="status" aria-live="polite">正在验证权限…</p>
<section class="panel" id="detail" hidden tabindex="-1" aria-label="核对记录"></section>
<section id="overview" hidden aria-label="交班汇总">
<div class="row"><h2 id="total" tabindex="-1"></h2><span class="tag" id="verified"></span></div>
<p id="range" class="hint"></p><dl id="stats"></dl><p class="hint" id="metric"></p><div id="cards"></div></section>
<p class="empty" id="empty" hidden>核对后可逐项查看当前有权访问的版本。</p>
</div></div></main><script>"""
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
