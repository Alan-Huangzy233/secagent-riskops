"""Self-contained Chinese SOC workspace. All runtime values are text nodes."""

from ..telemetry.dashboard import _csp_hash
from .workspace_script import SCRIPT
from .workspace_style import STYLE

HTML = (
    """<!doctype html><html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>统一调查台 · SecAgent RiskOps</title><style>"""
    + STYLE
    + """</style></head>
<body>
<a class="skip" href="#peer">跳至查询</a>
<header class="top"><div class="wrap line">
<div class="wordmark"><svg width="27" height="30" viewBox="0 0 28 32" fill="none" aria-hidden="true">
<path d="M14 2 26 7v8c0 6-4 11-12 15C6 26 2 21 2 15V7L14 2Z" stroke="currentColor" stroke-width="2"/>
<path d="M5 16h5l3-6 3 11 2-5h5" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
RiskOps <span class="muted">/</span> <strong>调查台</strong></div>
<div class="actions"><span class="muted" id="operator"></span><a id="home" href="/">返回控制台</a></div>
</div></header>
<main class="wrap">
<div id="banner" role="status" aria-live="polite">正在核实可见来源…</div>
<div id="retry"></div>
<div id="explore" hidden>
<div class="line intro"><div><h1 id="heading" tabindex="-1">统一调查</h1>
<p>输入完整 IP 跨来源核对，留空浏览告警和 HTTP 案件。相同地址只提供检索线索。</p></div>
<span class="badge teal" id="scope"></span></div>
<form id="lookup" class="panel filters">
<div class="fields">
<label class="peer">来源 IP<input id="peer" placeholder="完整 IPv4 或 IPv6" maxlength="45" autocomplete="off" spellcheck="false"></label>
<label>开始时间（本地）<input type="datetime-local" id="start" step="1" required></label>
<label>结束时间（本地）<input type="datetime-local" id="end" step="1" required></label>
<button type="submit" class="primary" id="run"><svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true"><circle cx="8" cy="8" r="6"/><path d="m12 12 6 6"/></svg>查询</button>
</div>
<details id="advanced" open><summary>更多筛选</summary><div class="more">
<label>数据类型<select id="channel"><option value="all">全部类型</option><option value="ssh">SSH 告警</option>
<option value="events">SSH 日志</option><option value="http">HTTP 案件</option><option value="network">网络观察</option></select></label>
<label>节点<select id="node"><option value="">全部节点</option></select></label>
<label>来源<select id="source"><option value="">全部可见</option></select></label>
<label>HTTP 服务<select id="service"><option value="">全部服务</option></select></label>
<label>网络协议<select id="protocol"><option value="">全部协议</option></select></label>
<label>SSH 复核<select id="triage"><option value="">全部状态</option>
<option value="pending">待复核</option><option value="acknowledged">已知晓</option><option value="resolved">已解决</option></select></label>
</div></details>
<div class="line sub"><div class="actions"><button class="subtle" type="button" data-hours="1">近 1 小时</button>
<button class="subtle" type="button" data-hours="24">近 24 小时</button><button class="subtle" type="button" data-hours="168">近 7 天</button>
<button type="button" id="resetFilters" class="subtle">重置</button></div><small>最多 7 天 · 只读查询 · 不调用模型</small></div>
</form>
<div class="split">
<div><div class="line"><h2 id="resultsTitle" tabindex="-1">查询结果</h2><small id="asof"></small></div>
<div id="querySummary"></div>
<div id="results" aria-labelledby="resultsTitle"></div></div>
<aside><section class="panel"><h2>最近 SSH 分析</h2><p>打开任务对应的告警和依据。</p><div id="recent"></div></section>
<section class="panel"><h2>分析状态</h2><div id="aiStatus"></div></section>
<section class="panel muted"><h2>覆盖范围</h2><p>仅查询保留数据。缺口、过期或延迟会限制结果，无匹配不能排除活动。</p>
<p id="coverageNote">HTTP 显示已分析案件。网络地址与端口不能单独证明访问成功。</p></section></aside>
</div></div>
<div id="inspection" hidden>
<div class="line trail"><button id="back" type="button">← 返回列表</button><small>可按 Esc 返回</small></div>
<div id="record"></div></div>
</main><script>"""
    + SCRIPT
    + """</script></body></html>"""
)

CSP = (
    "default-src 'none'; script-src "
    + _csp_hash(SCRIPT)
    + "; style-src "
    + _csp_hash(STYLE)
    + "; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)
