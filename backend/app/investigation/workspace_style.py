STYLE = """
:root{color-scheme:dark;--ink:#edf4fc;--muted:#9fb2c9;--layer:#101e2f;--line:#283b52;--signal:#5de0c3;
--sky:#93c9ff;--amber:#ffc57e;--sub:#0c1827;--r:13px}
*{box-sizing:border-box;min-width:0}body{margin:0;background:#091321;color:var(--ink);font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;overflow-wrap:anywhere}
[hidden]{display:none!important}a{color:var(--sky);text-underline-offset:4px}a:hover{color:#fff}
.skip{position:absolute;left:-999px}.skip:focus{left:12px;top:8px;background:var(--sub);padding:6px}
h1,h2,h3,h4,p,ol,dl{margin:0}h1{font-size:30px;line-height:1.3;letter-spacing:.025em}h2{font-size:18px}
h3{font-size:16px}h4{font-size:14px;color:var(--muted);margin:12px 0 4px}p{margin:5px 0}
p,small,.muted{color:var(--muted)}small{font-size:13px}.teal{color:var(--signal)}.amber,.warn{color:var(--amber)}
.mono,code,time{font-family:ui-monospace,"Cascadia Mono",monospace;font-variant-numeric:tabular-nums}
code{font-size:.88em;color:var(--sky);white-space:pre-wrap}time{font-size:13px}
:focus-visible{outline:3px solid #f6c55f;outline-offset:3px}button,input,select,textarea{font:inherit;color:inherit;border:1px solid #38506c;border-radius:8px;max-width:100%}
input,select,textarea{display:block;width:100%;background:#0a1625;min-height:44px;padding:8px 10px}
input::placeholder{color:#92a7bf}input[type=datetime-local]{font-size:14px}
label{display:grid;gap:5px;font-size:14px;color:#bbccdf}label :is(input,select,textarea){color:var(--ink)}
button{padding:8px 14px;cursor:pointer;background:#172b42;line-height:1.5;min-height:42px;transition:background .15s,border-color .15s;overflow-wrap:anywhere}
button:hover{background:#203955;border-color:#79a6d4}button:disabled{opacity:.62;cursor:default}
button.primary{display:inline-flex;align-items:center;justify-content:center;gap:7px;background:var(--signal);color:#052721;font-weight:700;border-color:transparent;min-height:44px}
button.primary:hover{background:#8aecd6}button svg{stroke:currentColor;stroke-width:2;fill:none}
button.subtle{font-size:14px;padding:3px 8px;color:var(--sky);background:transparent;border-color:transparent;min-height:34px}
button.subtle:hover{background:#1c3047}textarea{resize:vertical;min-height:100px}
.wrap{width:min(1350px,100%);margin:auto;padding:0 clamp(12px,3.2vw,48px)}
main.wrap{padding-bottom:68px}.top{background:#0d1929;border-bottom:1px solid var(--line);padding:15px 0}
.line,.actions,.wordmark,.stack{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.line{justify-content:space-between}
.wordmark{font-size:19px;font-weight:700;gap:10px}.wordmark svg{color:var(--signal)}.wordmark strong{font-weight:500;font-size:16px}
.actions{gap:8px}.top .actions{font-size:14px;gap:18px}#banner{font-size:14px;padding-top:13px;min-height:34px}
.intro{margin:14px 0 20px}.intro p{margin-top:8px}.intro .badge{font-size:14px}
.badge{display:inline-flex;border-radius:6px;font-size:13px;line-height:1.65;padding:2px 9px;background:#1c3249;color:#bedaff;align-items:center}
.badge.teal{background:#103835;color:#78eed0}.badge.amber{background:#40301e;color:#ffd29a}
.panel{padding:20px;border:1px solid var(--line);border-radius:var(--r);background:var(--layer);margin:0 0 18px}
.fields,.more,.split,.detailGrid{display:grid;gap:14px;grid-template-columns:1.35fr 1fr 1fr minmax(100px,.48fr);align-items:end}
.filters{background:linear-gradient(120deg,#13253a,#101e30);margin-bottom:24px;padding-bottom:12px}
.peer input{font-family:ui-monospace,monospace;font-size:15px}.more{grid-template-columns:repeat(6,minmax(0,1fr));margin-top:15px}
#advanced{margin:9px 0 0}#advanced .more{margin-top:4px}#advanced summary{font-size:14px}
.sub{margin-top:12px}.split{grid-template-columns:minmax(0,1fr) minmax(265px,28%);gap:22px;align-items:start}
#querySummary,.group p,aside p,.explain{font-size:14px;color:var(--muted)}#querySummary{margin:6px 0 16px}
.group{padding:17px 18px 6px}.group p{margin-bottom:11px}.result{display:grid;align-items:center;grid-template-columns:minmax(0,1.7fr) minmax(0,1.1fr) minmax(0,.8fr) auto;gap:12px;padding:16px 0;border-top:1px solid var(--line)}
.result>div{display:grid;gap:3px;justify-items:start}.result .mono{font-size:14px;color:var(--sky)}
.result button{color:#bcdfff;font-weight:600}.group .pager{margin:9px 0}.empty{border-top:1px dashed #36516e;padding:15px 0}
aside .panel{font-size:14px}aside h2{font-size:16px}.recentBtn{width:100%;text-align:left;margin:8px 0 0;display:grid;gap:3px}
dl{display:grid;grid-template-columns:minmax(70px,auto) minmax(0,1fr);gap:6px 12px;font-size:14px;margin:12px 0}
dt{color:var(--muted)}dd{margin:0;white-space:pre-wrap}.stack{align-items:stretch;flex-direction:column}
.trail{margin:12px 0 20px}.detailGrid{align-items:start;grid-template-columns:minmax(0,1.5fr) minmax(300px,1fr);gap:22px}
.caseHero{border-top:3px solid var(--signal)}.caseHero h1{font-size:24px}.caseHero .mono{font-size:19px}
.rule{padding:8px 0;border-bottom:1px solid var(--line)}.rule:last-child{border-bottom:0}
details{margin:10px 0}summary{cursor:pointer;color:var(--sky);padding:5px 0}details code{display:block}
.trailList{list-style:none;padding:0;margin:10px 0}.trailList li{position:relative;margin-left:6px;padding:11px 0 16px 19px;border-left:1px solid #405a72}
.trailList li:before{content:"";position:absolute;top:17px;left:-5px;width:9px;height:9px;border-radius:100%;background:var(--signal);box-shadow:0 0 0 4px #142f38}
.trailList li[data-kind=network]:before{background:#e6b46c}.trailList .gap{border-left-style:dashed}.trailList .gap:before{background:#405a72;box-shadow:none}.trailList .gap button{margin-left:9px}.trailList li:last-child{border-color:transparent}.trailList small{display:block;margin:5px 0}
.note{border-left:2px solid var(--sky);background:var(--sub);padding:10px 12px;margin:10px 0;white-space:pre-wrap;font-size:14px}
.notice{border-left-color:var(--amber);color:#ffd6a4}.review{border-top:1px solid var(--line);margin-top:12px;padding:14px 0 2px}
#review{display:grid;gap:10px}#review button{justify-self:start}#jobList{display:grid;gap:6px;margin:15px 0}
pre{font-size:12px;max-height:22rem;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:var(--sub);padding:12px}
@media(max-width:1030px){.fields{grid-template-columns:1fr 1fr}.more{grid-template-columns:repeat(3,minmax(0,1fr))}
.result{grid-template-columns:1fr 1fr}.split{gap:14px}.result button{justify-self:end}.panel{padding:15px}}
@media(max-width:800px){.split,.detailGrid{grid-template-columns:1fr;gap:0}.more{grid-template-columns:1fr 1fr}
aside{display:grid;grid-template-columns:1fr 1fr;gap:14px;align-items:start}aside .panel{margin:0}.wordmark{font-size:17px}h1{font-size:25px}.top .actions{gap:10px}}
@media(max-width:600px){input,select,textarea,input[type=datetime-local],.peer input{font-size:16px}
.fields,aside{grid-template-columns:minmax(0,1fr)}.more,.fields{gap:10px}.top .actions{font-size:13px}.group,.panel{padding:13px}
.result{gap:10px;grid-template-columns:minmax(0,1fr) minmax(0,.8fr)}.result>div:first-child{grid-column:1/-1}
.result>div:nth-child(2){grid-column:1/-1}.result button{width:100%;padding-inline:7px}
.actions{gap:6px}.filters .actions{gap:0}.sub{gap:4px}.sub small{font-size:12px}button.subtle{font-size:13px;padding:5px 6px}
dl{grid-template-columns:84px minmax(0,1fr);gap:6px 9px}.intro{margin:10px 0 14px}.caseHero h1{font-size:20px}.intro p{font-size:14px}}
@media(max-width:355px){.more,.result{grid-template-columns:minmax(0,1fr)}.panel{padding:12px}button{font-size:14px}.wordmark{gap:7px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
.result .reference{grid-column:1/-1;min-width:0}
.result .reference:empty{display:none}
"""
