"""Local styles for the operator console. No external fonts, images or scripts."""

STYLE = r"""
:root {
  --bg-shell: #0c0f14;
  --bg-panel: #111824;
  --bg-elev: #172133;
  --bg-hover: #1d2a40;
  --line: #293851;
  --line-strong: #506582;
  --text: #e6edf7;
  --text-muted: #a6b7cf;
  --mint: #54e1bc;
  --mint-dim: #163b34;
  --mint-ink: #071914;
  --font-mono: ui-monospace, "SFMono-Regular", "Cascadia Mono", Consolas, monospace;
  color-scheme: dark;
  background: var(--bg-shell);
  color: var(--text);
  font: 14px/1.5 system-ui, "PingFang SC", "Microsoft YaHei UI", "Noto Sans CJK SC", sans-serif;
}
[hidden] {display:none!important}
body {margin:0;padding:0;max-width:none;height:100dvh;overflow:hidden}
.workspace-shell {display:flex;height:100dvh;min-height:0}
.workspace-main {flex:1;min-width:0;min-height:0;display:flex;flex-direction:column;overflow-y:auto}
.workspace-nav, .workspace-main, .workspace-panel, .table-wrap {
  scrollbar-width:thin;scrollbar-color:#59708e var(--bg-shell);scroll-padding:6px;
}
.workspace-nav {
  width:184px;flex:none;display:flex;flex-direction:column;gap:4px;padding:18px 10px 12px;
  border-right:1px solid var(--line);overflow-y:auto;
}
.workspace-brand {
  display:grid;grid-template-columns:25px 1fr;column-gap:10px;align-items:center;
  padding:0 10px 18px;margin-bottom:10px;border-bottom:1px solid var(--line);
  font-weight:700;font-size:19px;letter-spacing:.025em;
}
.workspace-brand::before {
  content:"";width:24px;height:28px;grid-row:span 2;
  clip-path:polygon(50% 0,100% 19%,100% 60%,84% 81%,50% 100%,16% 81%,0 60%,0 19%);
  background:linear-gradient(90deg,var(--mint) 50%,#249786 50%);
}
.workspace-brand small {grid-column:2;font-size:12px;color:var(--text-muted);font-weight:400}
.workspace-nav button {
  position:relative;display:flex;align-items:center;gap:11px;flex:none;min-height:42px;
  padding:7px 10px 7px 15px;border:1px solid transparent;background:transparent;color:var(--text-muted);
  text-align:left;white-space:nowrap;font-size:14px;scroll-margin:4px;
}
.workspace-nav button:hover {background:var(--bg-elev);color:var(--text)}
.workspace-nav button[aria-selected=true] {
  background:var(--mint-dim);color:#adf9e5;font-weight:600;border-color:#246859;
}
.workspace-nav button[aria-selected=true]::before {
  content:"";position:absolute;left:3px;top:8px;bottom:8px;width:3px;border-radius:2px;background:var(--mint);
}
.workspace-nav svg {width:18px;height:18px;flex:none}
.nav-badge {
  flex:none;box-sizing:border-box;margin:0 -4px 0 auto;min-width:20px;padding:0 5px;border:1px solid transparent;border-radius:10px;
  background:#c0392f;color:#fff;font-size:11px;font-weight:600;line-height:18px;text-align:center;
}
.nav-badge[data-scans=true] {background:transparent;color:inherit;border-color:var(--line-strong);font-weight:400}
#workspace-tab-ai-settings svg {color:var(--mint)}
.workspace-nav .nav-note {
  margin-top:auto;padding:14px 8px 0;border-top:1px solid var(--line);
  color:var(--text-muted);font-size:12px;text-align:center;
}

/* Status and controls remain in the document flow when a long label wraps. */
.workspace-header {
  display:flex;flex:none;align-items:center;flex-wrap:wrap;gap:10px 16px;
  padding:16px 20px 12px;
}
.workspace-header h1 {font-size:20px;margin:0;line-height:1.3}
.workspace-header .toolbar {gap:8px;font-size:13px;margin:0 0 0 auto}
.workspace-header .toolbar label[for=refresh-interval] {margin-left:8px}
.workspace-header #error:empty, .workspace-panel .list-status:empty {display:none}
.workspace-header .cards, .sync-line, .workspace-header #error, .workspace-help[open] {flex-basis:100%;min-width:0}
.workspace-help {color:var(--text-muted);font-size:12px}
#workspace-metrics-toggle {display:none}
.workspace-help p {margin:4px 0}
.workspace-header .cards {grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.workspace-header .card {
  display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:2px 4px;
  padding:11px 14px;margin:0;font-size:13px;color:#c0cfe2;min-width:0;
  background:var(--bg-panel);border-color:var(--line);border-radius:8px;overflow-wrap:anywhere;
}
.workspace-header .number {
  min-width:0;margin:0;text-align:right;color:var(--text);
  font:600 22px/1.25 var(--font-mono);font-variant-numeric:tabular-nums;
}
.workspace-header .card small {grid-column:1/-1;margin:0;color:var(--text-muted);font-size:12px}
.workspace-header .card small:empty {display:none}
.sync-line {display:flex;gap:4px 8px;align-items:center;flex-wrap:wrap;font-size:12px;color:var(--text-muted)}
.sync-line #updated {margin-left:auto;font-size:inherit}
.sync-dot {width:7px;height:7px;background:var(--mint);border-radius:50%;flex:none}
.sync-line[data-stale=true] .sync-dot {background:#f0b44b}

/* A single scroll surface for the page, with bounded scroll regions for long tables. */
.workspace-panel {flex:1 0 auto;min-height:0;max-width:100%;padding:0 20px 20px}
.workspace-panel>section {min-width:0;min-height:100%;margin:0;padding:16px;background:var(--bg-panel);border-color:var(--line)}
.workspace-panel h2 {font-size:17px;margin:0 0 10px}
.workspace-panel p {margin:7px 0;font-size:13px;line-height:1.55}
.workspace-panel .table-wrap {max-height:62dvh;overflow:auto;border:1px solid var(--line);border-radius:7px;margin-top:10px}
.table-wrap table {margin:0;border-collapse:separate;border-spacing:0;font-variant-numeric:tabular-nums}
.table-wrap :is(td,th) {padding:8px 10px;border-color:var(--line)}
.table-wrap thead {position:sticky;top:0;z-index:1;background:var(--bg-elev)}
.table-wrap th {color:#c2d1e5;font-weight:600}
.table-wrap tr:last-child td {border-bottom:0}
.table-wrap tr.selectable:hover, .table-wrap tr.selectable:focus-within {background:var(--bg-hover)}
.table-wrap tr.selectable {scroll-margin-block:50px 6px}
.table-wrap tr.selectable:focus-visible {outline-offset:-3px}
.table-wrap tbody tr[aria-selected=true] {background:var(--mint-dim)}
.workspace-panel .pager {gap:10px;font-size:13px;position:static}
.workspace-panel .help-note, .search-options {font-size:13px;margin:6px 12px 6px 0}
:is(.help-note,.search-options):not([open]) {display:inline-block}
summary {cursor:pointer;color:#b4cae5}
:is(.help-note,.search-options,.workspace-help)>summary {padding:5px 0}
summary:hover {color:var(--mint)}
.workspace-panel .local-ip-search {display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px;margin:10px 0 8px}
.local-ip-search .ip-form {flex:1 1 460px;min-width:0;gap:8px}
.local-ip-search .ip-form input {min-width:150px}
.local-ip-search .actions {gap:8px;margin:0}
.local-ip-search .search-fields {flex-basis:100%;grid-template-columns:repeat(2,minmax(0,1fr))}
.workspace-panel .search-scope {white-space:pre-line;overflow-wrap:anywhere;margin:3px 0;color:#adc1dc;font-size:12px}
.workspace-panel .search-scope:empty {display:none}
.ip-search-link {display:flex;flex-wrap:wrap;gap:6px;margin-top:7px}
.ip-search-link button {font-size:12px;padding:4px 7px}
#incident-control-open, #event-latest {margin:4px 12px 4px 0;font-size:13px}
#incident-score-counts, #incident-section p:has(>#incident-updated) {display:inline-block;margin:3px 12px 3px 0}
#incident-score-counts:empty {display:none}

button, input, select, textarea, fieldset {max-width:100%;min-width:0;font-family:inherit}
button, input:not([type=checkbox],[type=radio]), select, textarea {
  background:var(--bg-elev);border-color:var(--line-strong);color:var(--text);padding:7px 10px;
}
input:not([type=checkbox],[type=radio]), select, textarea {background:var(--bg-shell)}
input::placeholder, textarea::placeholder {color:#91a3bd}
input[type=checkbox], input[type=radio] {accent-color:var(--mint)}
button:disabled {opacity:.58;cursor:not-allowed}
button:enabled:hover {background:var(--bg-hover);border-color:var(--text-muted)}
button.danger {background:#321f22;color:#ffcfb9;border-color:#c78569}
button.danger:enabled:hover {background:#492824}
button.ip-link {padding:0;background:transparent;color:#96daff}
button.ip-link:enabled:hover {background:transparent;color:#c2ebff}
#refresh, .local-ip-search button[type=submit], #network-log-submit {
  background:var(--mint);color:var(--mint-ink);border-color:var(--mint);font-weight:650;
}
#refresh:enabled:hover, .local-ip-search button[type=submit]:enabled:hover,
#network-log-submit:enabled:hover {background:#82f2d1}
:is(button,input,select,textarea,summary,a,[tabindex]):focus-visible {outline:2px solid var(--mint);outline-offset:2px}
.detail-tabs {flex-wrap:wrap}
#detail-dialog #detail-section {background:var(--bg-panel)}
#detail-dialog .detail-tabs button[aria-selected=true] {border-color:var(--mint);background:var(--mint-dim)}
#detail-dialog::backdrop {background:rgba(6,9,14,.68)}

@media (max-width:1100px) {
  .workspace-header .toolbar {margin-left:0}
  .workspace-header .card {display:flex;flex-direction:column;align-items:flex-start;gap:4px;padding:9px 11px}
  .workspace-header .number {text-align:right;align-self:stretch}
}
@media (max-width:850px) {
  .workspace-shell {flex-direction:column}
  .workspace-nav {
    width:100%;flex-direction:row;align-items:center;gap:4px;padding:6px 8px;
    border-right:0;border-bottom:1px solid var(--line);overflow-x:auto;overflow-y:hidden;
  }
  .workspace-brand, .workspace-nav .nav-note {display:none}
  .workspace-nav {scroll-padding-inline-start:110px}
  #workspace-tab-ai-settings {position:sticky;left:0;z-index:1;box-shadow:0 0 0 4px var(--bg-shell)}
  #workspace-tab-ai-settings:not([aria-selected=true]) {background:var(--bg-panel);border-color:var(--line-strong)}
  #workspace-tab-notifications:has(.nav-badge:not([hidden])):not([aria-selected=true]) {position:sticky;right:0;z-index:1;font-size:0;background:var(--bg-panel);box-shadow:0 0 0 4px var(--bg-shell)}
  .workspace-nav:has(.nav-badge:not([hidden])) {scroll-padding-inline-end:92px}
  .workspace-nav button {min-height:40px;padding:6px 10px;gap:6px}
  .workspace-nav button[aria-selected=true]::before {left:8px;right:8px;top:auto;bottom:2px;width:auto;height:3px}
  .workspace-header {padding:12px;gap:8px}
  .workspace-header h1 {font-size:18px}
  .workspace-header .toolbar {font-size:12px}
  .workspace-header .card {font-size:12px}
  .workspace-header .number {font-size:20px}
  .workspace-header .cards {gap:6px}
  .workspace-panel {padding:0 12px 12px}
  .workspace-panel>section {padding:12px}
  .workspace-panel .table-wrap {max-height:58dvh}
  .workspace-panel .pager {gap:8px;font-size:12px}
  :is(.workspace-shell,dialog) :is(button:not(.ip-link),input:not([type=checkbox],[type=radio]),select) {min-height:40px}
  .detail-fields {grid-template-columns:82px minmax(0,1fr);font-size:13px}
  #detail-section {padding:14px}
}
@media (max-width:640px) {
  #workspace-metrics-toggle {display:block;margin-left:auto;font-size:12px}
  #workspace-metrics-toggle[aria-expanded=false]~.cards {display:none}
  .workspace-header .toolbar {
    display:grid;grid-template-columns:auto minmax(0,1fr) auto;width:100%;gap:6px;
  }
  .workspace-header .toolbar select {width:100%}
  .workspace-header .toolbar label[for=refresh-interval] {margin-left:0}
  .workspace-header #refresh {grid-column:3;grid-row:1}
  .workspace-header #refresh-interval {grid-column:2/4}
  .workspace-header .cards {grid-template-columns:repeat(2,minmax(0,1fr))}
  .workspace-header .card {padding:8px}
  .workspace-header .card small {font-size:11px}
  .workspace-header .sync-line #updated {margin:0;flex-basis:100%}
  .local-ip-search .ip-form input {flex:1 1 155px}
  .local-ip-search .actions select {flex:1;min-width:125px}
  .workspace-panel :is(.actions,.ip-form) {font-size:13px}
  .workspace-panel .help-note, .search-options {margin:4px 8px 4px 0}
  .workspace-panel #incident-control-open {margin-right:0}
  .workspace-panel .table-wrap table {min-width:620px}
  .workspace-panel .table-wrap #incidents .row-actions {margin:0}
  .workspace-panel .table-wrap #incidents .row-actions button {padding:4px 8px}
  #incident-section .table-wrap {max-height:none;border:none}
  #incident-section .table-wrap table {min-width:0;display:block}
  #incident-section thead {position:absolute;width:1px;height:1px;clip-path:inset(50%);overflow:hidden}
  #incidents {display:block}
  #incidents tr {
    display:grid;grid-template-columns:repeat(2,minmax(0,1fr));align-items:start;gap:8px;
    border:1px solid var(--line-strong);border-radius:8px;padding:10px;margin-bottom:8px;
  }
  #incidents td {padding:0;border:0;max-width:none}
  #incidents td:first-child {grid-column:1/-1;font:12px/1.6 var(--font-mono);color:var(--text-muted)}
  #incidents td:nth-child(3) {text-align:right}
  #incidents td:nth-child(6) {
    grid-column:1/-1;display:flex;align-items:center;gap:8px;flex-wrap:wrap;
    padding-top:8px;border-top:1px solid var(--line);
  }
}
@media (max-width:480px) {
  .local-ip-search .search-fields {grid-template-columns:1fr}
  .workspace-header .toolbar select, .workspace-header .toolbar button {font-size:12px;padding:6px}
  .workspace-panel>section {padding:10px}
}
@media (forced-colors:active) {
  .workspace-nav button[aria-selected=true] {outline:2px solid SelectedItem;outline-offset:-2px}
  .workspace-nav button[aria-selected=true]::before {background:SelectedItem}
}
"""
