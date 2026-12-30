"""Read-only network findings, source quality and immutable evidence revisions."""

from .network_classify import PROTOCOL_FILTERS


_PROTOCOL_OPTIONS = "".join(
    f'<option value="{name}">{"未识别" if name == "unknown" else name}</option>'
    for name in PROTOCOL_FILTERS
)

SECTION = f"""<section id="network-section" aria-busy="false"><h2>网络检测</h2>
<p id="network-boundary">目前检测已核验本机入站日志中的 TCP 多端口探测模式。命中不代表入侵成功；来源 IP 不等于人员身份，日志条数不等于独立连接数。没有事件也不代表安全或完整覆盖。</p>
<p id="network-health" role="status" aria-live="polite">切换到此页后读取网络检测状态。</p>
<details id="network-capacity" hidden><summary id="network-capacity-summary">防火墙日志容量</summary>
<ul id="network-capacity-rows"></ul>
<p id="network-capacity-prediction"></p>
<div class="table-wrap"><table aria-label="容量变化和可用天数"><thead><tr><th>统计项</th><th>当前</th><th>每日净变化</th><th>预计剩余天数</th></tr></thead><tbody id="network-growth"></tbody></table></div>
<p>每 15 分钟采样，至少需要连续一小时。仅估算稳定增长的项目，未知项可能更早耗尽。空心跳指已追平、没有记录或报告的批次。磁盘可用空间也受其他文件影响。</p>
<p>用量达到 70% 时预警，各项均低于 65% 后解除。数据库页和文件总量分别限额，数据库页不含可重复使用的空页。日志过期一天后，对应的去重凭据与批次回执分批清理，累计数不变。达到上限可能中断采集，请核对存储与配额，保留游标和待发批次。</p></details>
<details id="network-source-quality"><summary id="network-quality-summary">采集来源与覆盖限制</summary><p>采集问题与检测结果分开显示。采集心跳正常不代表覆盖完整；来源未接入或日志缺失时不能据此判断没有异常。</p><div class="table-wrap"><table><thead><tr><th>来源</th><th>最近采集</th><th>累计接收 / 拒收</th><th>历史覆盖限制</th></tr></thead><tbody id="network-sources"></tbody></table></div><p id="network-coverage"></p></details>
<div class="detail-tabs" role="tablist" aria-label="网络内容"><button id="network-view-scans" type="button" role="tab" aria-controls="network-scans" aria-selected="true">扫描</button><button id="network-view-findings" type="button" role="tab" aria-controls="network-findings" aria-selected="false" tabindex="-1">检测事件</button><button id="network-view-logs" type="button" role="tab" aria-controls="network-logs" aria-selected="false" tabindex="-1">原始日志</button></div>
<div id="network-scans" role="tabpanel" aria-labelledby="network-view-scans" aria-busy="false">
<p id="network-scan-boundary">一次扫描一行，最近开始的在最前面：同一地址停顿不到 6 小时都算同一次，不论扫了几台服务器。端口数是下限，只统计写进防火墙日志的连接。名单为空不代表没有人扫描；被扫描不等于被入侵；来源地址可以伪造。没有写明机构不代表可疑：很多做普查的机构不公布地址。</p>
<ul id="network-sight" aria-label="各服务器能看到什么"></ul>
<form id="network-scan-form" class="actions" novalidate><label for="network-scan-ip">来源 IP</label><input id="network-scan-ip" type="text" maxlength="64" autocomplete="off" placeholder="完整 IPv4 / IPv6，留空则不限来源"><button type="submit">查询</button><label for="network-scan-surveys"><input id="network-scan-surveys" type="checkbox"> 也列出公开普查</label></form>
<p id="network-scan-known" hidden></p>
<div class="table-wrap"><table aria-describedby="network-scan-boundary"><thead><tr><th>时间</th><th>来源</th><th>服务器</th><th>判断</th><th>问过的端口（至少）</th><th>查证</th></tr></thead><tbody id="network-scan-rows"></tbody></table></div>
<div class="pager"><button id="network-scan-prev" type="button" disabled>上一页</button><span id="network-scan-page"></span><button id="network-scan-next" type="button" disabled>下一页</button></div><p id="network-scan-status" class="list-status" role="status" aria-live="polite"></p></div>
<div id="network-findings" role="tabpanel" aria-labelledby="network-view-findings" hidden><div class="actions"><label for="network-source">网络来源</label><select id="network-source"><option value="">全部</option></select><label for="network-focus">事件筛选</label><select id="network-focus"><option value="all">全部事件</option><option value="attention">优先核查</option><option value="low">低分事件</option><option value="stale">待重新核验</option><option value="retracted">已撤回</option></select><button id="network-refresh" type="button">刷新网络检测</button></div>
<div class="table-wrap"><table aria-describedby="network-boundary"><thead><tr><th>最近证据</th><th>来源</th><th>源 IP → 目的 IP</th><th>检测模式</th><th>评分 / 状态</th><th>详情</th></tr></thead><tbody id="network-rows"></tbody></table></div>
<div class="pager"><button id="network-prev" type="button" disabled>上一页</button><span id="network-page"></span><button id="network-next" type="button" disabled>下一页</button></div><p id="network-status" class="list-status" role="status" aria-live="polite"></p></div>
<div id="network-logs" role="tabpanel" aria-labelledby="network-view-logs" aria-busy="false" hidden>
<p id="network-log-boundary">查询已保留的规范化网络日志，按完整源 IP 精确匹配（IPv4 / IPv6）。无匹配不代表没有活动；相同 IP 不代表已确认关联。按日志协议名称或编号识别，端口仅提供服务线索，无法确认实际应用。</p>
<form id="network-log-form" novalidate><div class="search-fields">
<label for="network-log-source">网络来源（必选）<select id="network-log-source" required><option value="">请先读取已登记来源</option></select></label>
<label for="network-log-ip">源 IP（必填）<input id="network-log-ip" type="text" required maxlength="128" autocomplete="off" placeholder="完整 IPv4 / IPv6，不支持网段" aria-describedby="network-log-boundary"></label>
<label for="network-log-protocol">IP 协议<select id="network-log-protocol"><option value="">全部协议</option>{_PROTOCOL_OPTIONS}</select></label>
<label for="network-log-window">日志时间范围<select id="network-log-window"><option value="24h">最近 24 小时</option><option value="1h">最近 1 小时</option><option value="7d">最近 7 天</option><option value="custom">自定义（最多 7 天）</option></select></label></div>
<div id="network-log-dates" class="search-fields" hidden><label for="network-log-start">开始时间（本地，含）<input id="network-log-start" type="datetime-local" step="1"></label><label for="network-log-end">结束时间（本地，含）<input id="network-log-end" type="datetime-local" step="1"></label></div>
<p id="network-log-timezone" class="muted"></p><div class="actions"><button id="network-log-submit" type="submit" disabled>查询网络日志</button><button id="network-log-refresh" type="button" disabled>刷新此查询</button></div></form>
<p id="network-log-scope" aria-live="polite">选择来源并输入源 IP 后提交查询。</p><p id="network-log-coverage">仅查询当前保留的日志；采集缺口、日志限速与过期记录可能限制覆盖。</p>
<div class="table-wrap"><table aria-describedby="network-log-boundary network-log-coverage"><thead><tr><th>日志时间 / 来源</th><th>源 IP / 端口</th><th>目的 IP / 端口</th><th>协议 / 服务线索</th><th>采集位置 / 限制</th></tr></thead><tbody id="network-log-rows"></tbody></table></div>
<div class="pager"><button id="network-log-prev" type="button" disabled>上一页</button><span id="network-log-page"></span><button id="network-log-next" type="button" disabled>下一页</button></div><p id="network-log-status" class="list-status" role="status" aria-live="polite"></p></div></section>"""

DIALOG = """<dialog id="network-dialog" aria-labelledby="network-detail-title"><div class="network-detail-body"><div class="drawer-heading"><h2 id="network-detail-title">网络事件详情</h2><button id="network-close" type="button" aria-label="关闭网络详情">关闭 ✕</button></div>
<p id="network-detail-status" role="status" aria-live="polite"></p><div class="actions"><button id="network-revision-prev" type="button" disabled>上一版本</button><span id="network-revision"></span><button id="network-revision-next" type="button" disabled>下一版本</button><button id="network-current" type="button" disabled>读取当前版本</button></div>
<div class="detail-tabs" role="tablist" aria-label="网络详情内容"><button id="network-tab-overview" type="button" role="tab" aria-controls="network-pane-overview" aria-selected="true">概览</button><button id="network-tab-evidence" type="button" role="tab" aria-controls="network-pane-evidence" aria-selected="false" tabindex="-1">证据</button></div>
<div id="network-pane-overview" class="network-detail-scroll" role="tabpanel" aria-labelledby="network-tab-overview"><div id="network-ssh-search"></div><div id="network-log-search"></div><p>查证入口查询全部 SSH 来源及处置状态，默认网络证据前后各 30 分钟，可在搜索页调整；命中相同 IP 不代表已确认关联。</p><dl id="network-fields" class="detail-fields"></dl><details><summary>版本与关联标识</summary><dl id="network-provenance" class="detail-fields"></dl></details></div>
<div id="network-pane-evidence" class="network-detail-scroll" role="tabpanel" aria-labelledby="network-tab-evidence" hidden><p>只显示该版本保存的规范化证据。协议按当前规则解读，端口线索无法确认实际应用。时间来自来源主机日志，可能发生时钟跳变；关联使用同一次启动内的单调时钟。拒绝相关日志标签不证明最终防火墙处置结果。</p><div class="table-wrap"><table><thead><tr><th>日志时间</th><th>源 IP / 端口</th><th>目的 IP / 端口</th><th>协议 / 服务线索</th><th>采集位置 / 限制</th></tr></thead><tbody id="network-evidence"></tbody></table></div><div class="pager"><button id="network-evidence-prev" type="button" disabled>上一页</button><span id="network-evidence-page"></span><button id="network-evidence-next" type="button" disabled>下一页</button><button id="network-evidence-retry" type="button" disabled>重试证据</button></div><p id="network-evidence-status" role="status" aria-live="polite"></p></div></div></dialog>"""

STYLE = """
#network-health,#network-coverage{white-space:pre-line}#network-coverage{max-height:160px;overflow:auto}#network-source-quality{margin:10px 0;color:#a9bacd;font-size:13px}#network-source-quality summary{cursor:pointer;padding:8px 0}#network-findings>.table-wrap table{min-width:820px}#network-source-quality .table-wrap{max-height:300px}#network-source-quality table{min-width:560px}#network-section .actions select{max-width:100%}
#network-capacity{margin:10px 0;color:#a9bacd;font-size:13px}
#network-capacity summary{cursor:pointer;padding:8px 0;overflow-wrap:anywhere}
#network-capacity ul{list-style:none;margin:4px 0;padding:0}
#network-capacity li{display:grid;grid-template-columns:8em minmax(100px,1fr) minmax(12em,1fr) minmax(9em,.75fr);gap:10px;padding:6px 0;align-items:center;font-variant-numeric:tabular-nums;border-bottom:1px solid #2c3e54}
#network-capacity li>*{overflow-wrap:anywhere}#network-capacity meter{width:100%;min-width:0}
#network-capacity [data-level="near"]{color:#f6c66d}#network-capacity [data-level="full"]{color:#ffa9a5}
@media(max-width:780px){#network-capacity li{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:4px 8px}}
#network-evidence td:nth-child(4),#network-log-rows td:nth-child(4){white-space:pre-line;min-width:154px}
#network-sources td:nth-child(2){white-space:pre-line}
@media(min-width:801px){#network-log-form>.search-fields:first-child{grid-template-columns:repeat(4,minmax(0,1fr))}}
#network-scans table{min-width:860px}#network-scan-rows td{white-space:pre-line}#network-scan-rows td:nth-child(3){white-space:pre}#notification-rows p{white-space:pre-line}#network-scan-ip{min-width:min(25em,100%)}#network-sight{list-style:none;margin:8px 0;padding:0;color:#a9bacd;font-size:13px}#network-sight li{padding:3px 0;overflow-wrap:anywhere}#network-scans[hidden]{display:none!important}#network-logs table{min-width:760px}#network-log-dates{margin-top:12px;grid-template-columns:repeat(2,minmax(0,1fr))}#network-log-scope,#network-log-coverage,#network-log-timezone{font-size:13px;overflow-wrap:anywhere}#network-log-scope{white-space:pre-line}#network-logs [hidden],#network-findings[hidden],#network-logs[hidden]{display:none!important}#network-log-rows td{white-space:pre-line}#network-log-search{margin-top:8px}
#network-dialog{position:fixed;inset:0 0 0 auto;margin:0;width:min(920px,100vw);max-width:100vw;height:100dvh;max-height:100dvh;border:0;border-left:1px solid #385475;background:#101d2e;color:#e7edf5;padding:22px}#network-dialog::backdrop{background:#030b17a6}.network-detail-body{height:100%;display:flex;flex-direction:column;gap:12px;min-width:0}.network-detail-scroll{min-height:0;overflow:auto;flex:1}#network-dialog .actions{margin:0;flex-shrink:0}#network-dialog .detail-tabs{margin:0;padding:0 0 10px;flex-shrink:0}#network-pane-evidence{display:flex;flex-direction:column;overflow:hidden}.network-detail-scroll .table-wrap{overflow:auto;min-height:0;flex:1}.network-detail-scroll .table-wrap table{min-width:720px}.network-detail-scroll .pager{flex-shrink:0}.network-detail-scroll p{font-size:13px}.network-detail-scroll details>summary{cursor:pointer;margin:12px 0}#network-detail-status:empty,#network-evidence-status:empty{display:none}#network-detail-status,#network-evidence-status{font-size:13px;margin:0}#network-provenance{margin-top:16px}
@media(max-width:480px){#network-log-dates{grid-template-columns:1fr}#network-logs .pager{gap:8px}}
@media(max-width:850px){#network-dialog{padding:16px}#network-dialog .drawer-heading h2{font-size:17px}#network-dialog .actions,#network-dialog .pager{gap:6px;font-size:12px}#network-dialog button{font-size:12px;padding:7px 9px}#network-section .actions{gap:8px}#network-source-quality .table-wrap{max-height:180px}}
"""

SCRIPT = r"""
let networkPage=1,networkPages=1,networkRequest=0,networkLoading=false,networkAvailable=false;
let networkDetail=null,networkLatest=0,networkDetailRequest=0,networkEvidenceRequest=0;
let networkEvidencePage=1,networkEvidencePages=1,networkEvidenceLoading=false,networkEvidenceAvailable=false,networkReturnFocus=null;
const networkCollection={never_seen:'尚未收到日志',stale:'采集心跳过期',delayed:'采集延迟',degraded:'采集有缺口、拒收或尚未追平',current:'近期采集正常'};
const networkCoverage={
 offline_context_only:'仅依据已保存的日志上下文',observations_are_lower_bounds:'记录仅为可见流量的下限',apparent_source_not_identity:'来源地址不能确认人员身份',
 dynamic_terminal_filtering:'前置规则或动态封禁可能提前过滤部分流量',
 logging_rate_limited:'日志有限速，可能缺少记录',logging_limits_unknown:'日志限速范围未知',journal_retention_unknown:'来源日志保留范围未知',
 unverified_local_input:'未核验本机入站路径',incomplete_interfaces:'接口覆盖不完整',missing_transport_ports:'缺少传输层端口',tcp_flags_unavailable:'缺少 TCP 标志',
 truncated_transport_header:'传输层头部不完整',fragmented_packet:'分片报文',unsupported_protocol:'采集端未按 TCP 或 UDP 解析',ipv6_extension_headers:'IPv6 扩展头影响可见范围',
 journal_clock_discontinuity:'来源主机时钟发生跳变',context_limit:'关联上下文超过处理上限',expired_context:'关联上下文已过期',
 coverage_start:'仅从登记的覆盖起点开始',journal_cursor_unavailable:'来源日志游标缺失，历史可能有缺口',profile_drift:'来源规则配置发生变化',
 no_recent_records:'超过 6 小时没有新的防火墙日志（请核对服务器的日志规则和日志服务）',
 catching_up:'尚有待采集日志',profile_boundary:'来源配置版本边界',invalid_record:'部分记录未通过校验',rejected_records:'部分记录被拒收',profile_context_unavailable:'无法核验来源配置',
 event_history_expired:'历史原始事件已按保留策略过期',event_retention_incomplete:'保留范围不完整',missing_raw_records:'部分记录在分析前已过期',
 raw_history_expired_before_analysis:'原始记录在分析前已过期',collection_backlog_observed:'曾观测到采集积压',monotonic_hour_review_bucket:'按同次启动的单调时钟小时归并核查'
};
const networkFailures={
 firewall_guard_snapshot_failed:'服务器上读取防火墙规则失败',firewall_guard_tool_unavailable:'服务器上缺少读取防火墙规则的程序',
 invalid_nft_rules_snapshot:'服务器上的防火墙规则无法识别',invalid_rules_snapshot:'服务器上的防火墙规则无法识别',
 unsafe_dynamic_terminal_set:'服务器上的动态封禁集合或其他核对过的规则缺失，或与登记不符',unsupported_profile_guard:'服务器上的采集程序不支持登记的防火墙核对方式',
 profile_not_yet_valid:'登记的来源配置尚未生效',invalid_export_request:'服务器上登记的来源与请求的不一致',
 invalid_export_config:'服务器上的采集配置缺失、无效或权限不安全',
 run_deadline:'采集超过限定时间',subprocess_deadline:'服务器上的命令超过限定时间',subprocess_failed:'服务器上的命令执行失败',
 ssh_host_key_unknown:'服务器的主机密钥未登记，或与登记的不同',ssh_key_unusable:'控制台主机上采集用的 SSH 密钥文件无法使用',ssh_key_refused:'服务器拒绝了采集用的 SSH 密钥',ssh_name_unknown:'无法解析服务器名称',
 ssh_port_refused:'服务器的 SSH 端口拒绝连接',ssh_unreachable:'连接不到服务器',ssh_broken:'SSH 连接中断',
 ssh_timeout:'服务器没有在限定时间内回答',ssh_output_limit:'服务器返回的数据过大',ssh_export_failed:'从服务器读取日志失败',
 invalid_network_export:'服务器返回的数据未通过校验',http_rejected:'控制台没有接收这批日志，下次运行会重发',invalid_ack:'控制台的回执无效',invalid_network_ack:'控制台的回执无效',
 unsafe_network_ssh_config:'控制台主机上的采集 SSH 配置无效或权限不安全',network_ssh_mapping_changed:'控制台主机上的采集 SSH 配置在采集期间改变',
 invalid_network_spool:'控制台主机上的待发文件无效',network_spool_capacity:'控制台主机上的待发目录已满',invalid_network_state:'控制台主机上的采集状态文件无效',
 network_state_identity_mismatch:'控制台主机上的采集状态与登记不符',local_network_storage_failed:'控制台主机上的采集目录无法读写'
};
function networkFailure(word){return `${networkFailures[word]||'采集程序报错'}（${word}）`;}
function networkQuality(codes){return (codes||[]).map(code=>networkCoverage[code]||networkCollection[code]||`覆盖限制：${code}`).join('；');}
function networkDate(value){return Number.isSafeInteger(value)?when(value/1000):'时间超出精确显示范围';}
function networkProtocolLabel(event,page){
 const value=page.protocols?.[event.event_id];
 const token=event.observed_protocol??event.protocol;
 const name=value?.transport??(event.protocol==='OTHER'?'unknown':event.protocol);
 const parts=[name==='unknown'?'未识别':name];
 if(token&&token!==name)parts.push('PROTO='+token);
 if(value?.reason==='family_mismatch')parts.push('与 IP 版本冲突');
 if(name==='TCP'){
  const flags=event.tcp_flags;
  if(value?.tcp_signal==='unavailable'||!Array.isArray(flags))parts.push('标志未知');
  else parts.push(flags.length?flags.join(' / '):'无标志');
  if(value?.tcp_signal==='conflicting')parts.push('控制标志冲突');
 }
 if(value?.service_hint)parts.push('目的端口推测 '+value.service_hint);
 return parts.join('\n');
}
function networkSourceState(source){
 const report=source.last_report,failure=source.last_failure;
 const labels=[...(source.quiet_since?[networkCoverage.no_recent_records]:[]),networkCollection[source.status]||source.status];
 // One failed run of a source that delivers otherwise is over with the next one, so it is left out.
 if(failure&&(source.status!=='current'||failure.last>failure.since))labels.push('最近一次采集失败 '+when(failure.last*1000)+'：'+networkFailure(failure.detail||failure.code));
 if(report){
  const codes=[...new Set(report.reports||[])];
  if(report.caught_up===false&&!codes.length)codes.push('catching_up');
  const rejected=(report.results||[]).filter(r=>r.code).length;
  if(rejected)labels.push('本批拒收 '+rejected+' 条');
  if(codes.length)labels.push('本批：'+networkQuality(codes));
  if(source.received_at_us)labels.push('接收 '+networkDate(source.received_at_us));
  if('last_event_at_us' in source)labels.push('最近一条日志 '+(source.last_event_at_us?networkDate(source.last_event_at_us):'（保留期内没有）'));
 }
 return labels.join('\n');
}
function networkFields(target,values){const fields=$(target);fields.replaceChildren();for(const [label,value] of values){const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=label;dd.textContent=String(value??'—');fields.append(dt,dd);}}
function networkPageValid(data,requested){return data&&Array.isArray(data.items)&&Number.isSafeInteger(data.page)&&data.page>=1&&Number.isSafeInteger(data.total_pages)&&data.total_pages>=1&&Number.isSafeInteger(data.total)&&data.total>=0&&data.page===Math.min(requested,data.total_pages);}
function networkItemValid(item){return item&&typeof item.incident_id==='string'&&Number.isSafeInteger(item.revision)&&item.revision>=1&&typeof item.source_id==='string'&&typeof item.src_ip==='string'&&typeof item.dst_ip==='string'&&Array.isArray(item.rules)&&Array.isArray(item.coverage)&&item.assessment&&Number.isFinite(item.assessment.score)&&Array.isArray(item.assessment.reasons);}
function networkPager(){
 $('network-prev').disabled=networkLoading||!networkAvailable||networkPage<=1;$('network-next').disabled=networkLoading||!networkAvailable||networkPage>=networkPages;
 $('network-section').setAttribute('aria-busy',String(networkLoading));
}
function networkForecast(status){
 const list=$('network-growth'),heading=$('network-capacity-prediction');
 list.replaceChildren();heading.textContent='';
 if(!status.enabled)return;
 const view=status.forecast||{},counts=status.counts||{};
 const fields={events:['保留事件',counts.events],receipts:['持久回执',counts.receipts],batches:['采集批次',counts.batches],
  empty_heartbeats:['空心跳批次',status.empty_heartbeat_batches],pages:['数据库页',status.page_count],
  database_bytes:['主库文件',status.database_bytes],wal_bytes:['WAL 文件',status.wal_bytes],
  storage_bytes:['总文件',status.storage_bytes],disk_free_bytes:['磁盘可用',status.disk_free_bytes]};
 const reasons={missing:'缺少数据',stale:'样本过期或中断',insufficient:'样本不足',unstable:'增长不稳定',no_stable_growth:'无稳定增长'};
 const date=n=>Number.isSafeInteger(n)&&n>=0&&n<253402300800?new Date(n*1000).toLocaleString('zh-CN'):'未知';
 const estimated=fields[view.earliest]?.[0];
 const days=n=>Number.isFinite(n)&&n>=0?(n===0?'0':n<0.001?'<0.001':String(n)):'未知';
 const summary=estimated&&Number.isFinite(view.days)?'可估算项中最早耗尽 '+estimated+' · 剩余 '+days(view.days)+' 天':'最早耗尽项未知（'+(reasons[view.state]||'暂无数据')+'）';
 heading.textContent=summary+' · 采样时间 '+date(view.sampled_at)+' · 数据更新 '+date(view.as_of);
 for(const [key,[name,value]] of Object.entries(fields)){
  const m=view.metrics?.[key]||{},row=document.createElement('tr');
  const fmt=n=>key.endsWith('_bytes')?n.toLocaleString('zh-CN')+' B':n.toLocaleString('zh-CN',{maximumFractionDigits:4});
  const rate=Number.isFinite(m.per_day)?fmt(m.per_day):'未知（'+(reasons[m.state]||'暂无数据')+'）';
  for(const content of [name,Number.isSafeInteger(value)&&value>=0?fmt(value):'未知',rate,
   ['empty_heartbeats','database_bytes','wal_bytes'].includes(key)?'无独立配额':days(m.days)]){
   const cell=document.createElement('td');cell.textContent=content;row.append(cell);
  }
  list.append(row);
 }
}
function networkCapacity(status){
 networkForecast(status);
 const panel=$('network-capacity'),summary=$('network-capacity-summary'),list=$('network-capacity-rows');
 list.replaceChildren();panel.hidden=!status.enabled;
 if(!status.enabled){panel.open=false;summary.textContent='防火墙日志容量';summary.dataset.level='';return;}
 const counts=status.counts||{},limits=status.limits||{};
 const metrics=[
  ['去重凭据',counts.receipts,limits.receipts,'条'],
  ['采集批次',counts.batches,limits.batches,'批'],
  ['保留事件',counts.events,limits.events,'条'],
  ['数据库页',status.page_count,status.page_limit,'页'],
  ['存储总量',status.storage_bytes,limits.storage_bytes,'MiB']
 ];
 const near=[],full=[],missing=[];
 const label=value=>{const span=document.createElement('span');span.textContent=value;return span;};
 for(const [name,used,limit,unit] of metrics){
  const row=document.createElement('li');row.append(label(name));list.append(row);
  if(!Number.isSafeInteger(used)||used<0||!Number.isSafeInteger(limit)||limit<1){
   missing.push(name);row.append(label('暂无数据'));continue;
  }
  const ratio=used/limit,remaining=Math.max(0,limit-used);
  const format=n=>unit==='MiB'?(n>0&&n/1048576<.1?'<0.1':(n/1048576).toFixed(1)):n.toLocaleString('zh-CN');
  const percent=Math.floor(used*1000/limit)/10;
  const left='剩余 '+format(remaining)+' '+unit;
  const meter=document.createElement('meter');meter.min=0;meter.max=limit;meter.high=limit*.7;meter.optimum=0;meter.value=Math.min(used,limit);
  meter.setAttribute('aria-label',name+'用量');
  row.append(meter,label(format(used)+' / '+format(limit)+' '+unit+' · '+percent+'%'),label(left));
  if(ratio>=1){row.dataset.level='full';full.push(name);}
  else if(ratio>=.7){row.dataset.level='near';near.push(name+' '+percent+'%（'+left+'）');}
 }
 const notes=['防火墙日志容量'];
 if(full.length)notes.push('已达上限 '+full.join('、'));
 if(near.length)notes.push('接近上限 '+near.join('、'));
 if(missing.length)notes.push(missing.length+' 项暂无数据');
 if(!full.length&&!near.length&&!missing.length)notes.push('各项用量均低于 70%');
 summary.textContent=notes.join(' · ');summary.dataset.level=full.length?'full':near.length?'near':'';
}
function networkHealth(status){
 networkCapacity(status);
 networkLogSources(status);
 if(!status.enabled){text('network-health','网络来源尚未配置，当前没有在线网络检测覆盖。');$('network-sources').replaceChildren();empty($('network-sources'),4,'尚未接入网络来源。');text('network-coverage','');text('network-quality-summary','采集来源与覆盖限制 · 尚未配置');return;}
 const analysis=status.analysis||{},sources=status.sources||[],select=$('network-source'),previous=select.value;
 select.replaceChildren();for(const item of [{source_id:'',hostname:'全部'},...sources]){const option=document.createElement('option');option.value=item.source_id;option.textContent=item.source_id?`${item.hostname||item.source_id} · ${item.source_id}`:'全部';select.append(option);}select.value=sources.some(s=>s.source_id===previous)?previous:'';
 const notes=[status.analysis_enabled===false?'持续检测尚未启用。':`最近检测：${analysis.last_run?when(analysis.last_run):'尚未运行'} · ${analysis.pending?'有待分析记录':analysis.scans_pending?'扫描名单还在补充':'已处理当前收到的记录'} · 累计读取 ${analysis.analyzed_input_records??0} 条`];
 if(status.analysis_enabled!==false&&(!analysis.last_run||Date.now()-Date.parse(analysis.last_run)>120000))notes.push('检测任务尚未更新，请检查后台服务。');
 const unhealthy=sources.filter(row=>row.status!=='current'||row.quiet_since);
 if(unhealthy.length)notes.push(`防火墙日志覆盖可能不完整，${unhealthy.length} 个来源需核对最近采集记录。`);
 if(analysis.last_error)notes.push((analysis.last_error.startsWith('网络检测')?'检测暂不可用：':'')+analysis.last_error);
 if(analysis.missing_raw_records)notes.push(`有 ${analysis.missing_raw_records} 条原始记录在分析前已过期，检测覆盖不完整。`);
 if((status.coverage||[]).length)notes.push(`${networkQuality(status.coverage)}；已过期 ${status.expired_events??0} 条原始事件。`);
 if(Number.isFinite(status.storage_bytes)&&Number.isFinite(status.limits?.storage_bytes))notes.push(`网络存储 ${(status.storage_bytes/1048576).toFixed(1)} / ${(status.limits.storage_bytes/1048576).toFixed(1)} MiB。`);
 if(status.capacity_available===false){const names={events:'原始事件数',receipts:'去重凭据数',batches:'采集批次数',storage:'存储空间'};notes.push('容量已耗尽：'+(status.exhausted||[]).map(key=>names[key]||key).join('、')+'。新批次可能无法写入，请核查采集缺口并保留待发数据。');}
 text('network-health',notes.join('\n'));
 const quality=new Map((analysis.source_coverage||[]).map(row=>[row.source_id,row.coverage]));
 const rows=[];for(const source of sources){const tr=document.createElement('tr');cell(tr,`${source.hostname||source.source_id} · ${source.source_id}`);cell(tr,networkSourceState(source));cell(tr,`${source.accepted_total??0} / ${source.rejected_total??0}`);cell(tr,networkQuality(quality.get(source.source_id))||'未记录额外限制；请核对来源登记范围。');rows.push(tr);}
 $('network-sources').replaceChildren(...rows);if(!rows.length)empty($('network-sources'),4,'没有已登记的网络来源。');
 const issues=analysis.coverage_issues||[];
 text('network-coverage',issues.length?`近期 ${issues.length>=50?'至少 ':''}${issues.length} 个关联窗口覆盖不完整，相关结果需要重新核验。\n`+issues.slice(0,5).map(row=>`${row.source_id}：${networkQuality(row.coverage)}`).join('\n')+(issues.length>5?'\n仅展示前 5 个窗口；状态接口最多返回最近 50 个窗口。':''):'当前未记录关联窗口缺口；这不代表完整流量覆盖。');
 text('network-quality-summary',`采集来源与覆盖限制 · ${sources.length} 个来源 · ${unhealthy.length} 个采集异常 · ${(analysis.source_coverage||[]).filter(row=>row.coverage?.length).length} 个来源有覆盖限制 · ${issues.length>=50?'至少 ':''}${issues.length} 个不完整窗口`);
}
async function loadNetwork(page=networkPage){
 const request=++networkRequest;let statusLoaded=false;networkLoading=true;networkPager();text('network-status','正在读取网络检测…');
 try{
  const status=await get('/api/network/status');if(request!==networkRequest)return;networkHealth(status);statusLoaded=true;
  if(!status.enabled){networkPage=networkPages=1;networkAvailable=false;$('network-rows').replaceChildren();empty($('network-rows'),6,'网络来源尚未配置，暂无检测结果。');text('network-page','');text('network-status','');return;}
  const query=new URLSearchParams({page:String(page),limit:'50',focus:$('network-focus').value||'all'});if($('network-source').value)query.set('source_id',$('network-source').value);
  const data=await get('/api/network/incidents?'+query);if(request!==networkRequest)return;
  if(!networkPageValid(data,page)||!data.items.every(networkItemValid))throw new Error('网络事件返回异常，请刷新重试。');
  const rows=[];for(const item of data.items){const tr=document.createElement('tr');cell(tr,when(item.last_seen));cell(tr,item.source_id);const peers=cell(tr,`${item.src_ip} → ${item.dst_ip}`);peers.append(networkSSHSearchActions(item),networkLogAction(item));cell(tr,item.rules.map(rule=>rule.label).join('、')||'模式已撤回');cell(tr,`${item.assessment.score} 分 · ${item.stale?'待重新核验':item.active?(item.assessment.priority||'低分'):'已撤回'}`);const button=document.createElement('button');button.type='button';button.textContent='查看详情';button.addEventListener('click',()=>showNetworkIncident(item.incident_id,item.revision));cell(tr,'').append(button);rows.push(tr);}
  $('network-rows').replaceChildren(...rows);if(!rows.length)empty($('network-rows'),6,'暂无符合条件的事件；没有命中不代表安全或完整覆盖。');
  networkPage=data.page;networkPages=data.total_pages;networkAvailable=data.total>0;text('network-page',`第 ${data.page} / ${data.total_pages} 页 · 共 ${data.total} 个事件`);text('network-status','');
 }catch(error){
  if(request===networkRequest&&!statusLoaded){
   networkCapacity({enabled:false});
   text('network-health','采集状态和容量读取失败，当前日志覆盖情况未知。');
  }
  if(request===networkRequest)text('network-status',error.message+' 已保留上次读取的网络事件与页码；可能不符合新筛选条件。');}
 finally{if(request===networkRequest){networkLoading=false;networkPager();}}
}
function renderNetworkDetail(item){
 networkDetail=item;
 $('network-ssh-search').replaceChildren(networkSSHSearchActions(item));$('network-log-search').replaceChildren(networkLogAction(item));
 networkFields('network-fields',[
  ['标题',item.title],['来源',item.source_id],['源 IP → 目的 IP',`${item.src_ip} → ${item.dst_ip}`],
  ['日志显示时段',`${when(item.first_seen)} — ${when(item.last_seen)}`],['版本',`${item.revision} · ${when(item.updated_at)}`],
  ['评分',`${item.assessment.score} 分 · ${item.assessment.priority||'低分'}；规则核查优先级，不是攻击概率。`],
  ['检测状态',item.stale?'待重新核验，保留上次可核验结果':item.active?'命中探测模式，需人工核查':'原模式已撤回'],
  ['覆盖限制',networkQuality(item.coverage)||'未记录额外限制；仍受登记来源范围约束。'],
  ['规则',item.rules.map(rule=>`${rule.label} · v${rule.rule_version} · ${rule.window_seconds} 秒内 ${rule.evidence_count} 条证据；目的端口 ${(rule.distinct_dst_ports||[]).join('、')}`).join('\n')||'当前无命中'],
  ['计分依据',item.assessment.reasons.map(reason=>`${reason.reason} +${reason.points}：${reason.criteria}`).join('；')||'当前无命中'],
  ['证据数量',item.evidence_count],['判断边界',item.assessment.note]
 ]);
 networkFields('network-provenance',[['事件 ID',item.incident_id],['关联版本',item.correlation_version],['评分版本',item.assessment.version],['启动 ID',item.boot_id],['来源配置版本',item.source_profile_revision],['单调时钟区间（微秒）',`${item.window_start_monotonic_us} — ${item.window_end_monotonic_us}（不是日历时间）`],['证据摘要',item.evidence_sha256]]);
 text('network-revision',`版本 ${item.revision} / ${networkLatest}${item.revision<networkLatest?' · 历史快照':''}`);$('network-revision-prev').disabled=item.revision<=1;$('network-revision-next').disabled=item.revision>=networkLatest;
}
function networkEvidencePager(){
 $('network-evidence-prev').disabled=networkEvidenceLoading||!networkEvidenceAvailable||networkEvidencePage<=1;$('network-evidence-next').disabled=networkEvidenceLoading||!networkEvidenceAvailable||networkEvidencePage>=networkEvidencePages;
 $('network-evidence-retry').disabled=networkEvidenceLoading||!networkDetail;
}
async function loadNetworkEvidence(page=1){
 if(!networkDetail)return;const request=++networkEvidenceRequest,identity=networkDetail.incident_id,revision=networkDetail.revision;
 networkEvidenceLoading=true;networkEvidencePager();text('network-evidence-status','正在读取此版本的证据…');
 try{
  const data=await get('/api/network/incidents/'+encodeURIComponent(identity)+'/evidence?'+new URLSearchParams({revision:String(revision),page:String(page),limit:'25'}));
  if(request!==networkEvidenceRequest||!networkDetail||networkDetail.incident_id!==identity||networkDetail.revision!==revision)return;
  if(data.incident_id!==identity||data.revision!==revision||!networkPageValid(data,page))throw new Error('网络证据身份、版本或页码不匹配。');
  const rows=[];for(const item of data.items){
   if(item.source_id!==networkDetail.source_id||item.src_ip!==networkDetail.src_ip||item.dst_ip!==networkDetail.dst_ip||item.boot_id!==networkDetail.boot_id||item.source_profile_revision!==networkDetail.source_profile_revision||!Number.isFinite(item.journal_realtime_us)||!Array.isArray(item.coverage))throw new Error('网络证据与事件来源不匹配。');
   const tr=document.createElement('tr');cell(tr,networkDate(item.journal_realtime_us));cell(tr,`${item.src_ip} / ${item.src_port??'未知'}`);cell(tr,`${item.dst_ip} / ${item.dst_port??'未知'}`);cell(tr,networkProtocolLabel(item,data));cell(tr,`${item.direction==='inbound'?'入站':item.direction==='local_input'?'本机入站':item.direction} · ${item.observation_point==='local_input'?'本机入站位置':'采集位置未知'} · ${item.ingress_interface||'未知接口'}\n${networkQuality(item.coverage)||'无额外记录限制'}；最终处置${item.final_outcome==='unknown'?'未知':item.final_outcome}`);rows.push(tr);
  }
  $('network-evidence').replaceChildren(...rows);if(!rows.length)empty($('network-evidence'),5,'此版本没有命中证据。');
  networkEvidencePage=data.page;networkEvidencePages=data.total_pages;networkEvidenceAvailable=data.total>0;text('network-evidence-page',`第 ${data.page} / ${data.total_pages} 页 · ${data.total} 条证据`);text('network-evidence-status','');
 }catch(error){if(request===networkEvidenceRequest)text('network-evidence-status',error.message+' 证据读取失败；已保留此版本上次读取的证据页。');}
 finally{if(request===networkEvidenceRequest){networkEvidenceLoading=false;networkEvidencePager();}}
}
async function showNetworkIncident(identity,revision=null){
 const dialog=$('network-dialog');if(!dialog.open){networkReturnFocus=document.activeElement;setNetworkDetailTab('overview');if(typeof dialog.showModal==='function')dialog.showModal();else dialog.setAttribute('open','');}
 const request=++networkDetailRequest;++networkEvidenceRequest;networkDetail=null;networkEvidencePage=networkEvidencePages=1;networkEvidenceLoading=false;networkEvidenceAvailable=false;
 for(const id of ['network-fields','network-provenance','network-evidence','network-ssh-search','network-log-search'])$(id).replaceChildren();for(const id of ['network-revision','network-evidence-page','network-evidence-status'])text(id,'');
 for(const id of ['network-revision-prev','network-revision-next','network-current'])$(id).disabled=true;networkEvidencePager();text('network-detail-status','正在读取网络事件版本…');
 try{
  const path='/api/network/incidents/'+encodeURIComponent(identity),latest=await get(path);if(request!==networkDetailRequest)return;
  if(!networkItemValid(latest)||latest.incident_id!==identity)throw new Error('网络事件身份或版本不匹配。');
  networkLatest=latest.revision;const item=revision===null||revision===latest.revision?latest:await get(path+'?revision='+encodeURIComponent(revision));if(request!==networkDetailRequest)return;
  if(!networkItemValid(item)||item.incident_id!==identity||revision!==null&&item.revision!==revision||item.revision>networkLatest)throw new Error('网络事件身份或版本不匹配。');
  renderNetworkDetail(item);$('network-current').disabled=false;text('network-detail-status','');await loadNetworkEvidence();
 }catch(error){if(request===networkDetailRequest)text('network-detail-status',error.message+' 请关闭后重新打开事件。');}
}
function clearNetworkDetail(){++networkDetailRequest;++networkEvidenceRequest;networkDetail=null;networkEvidenceLoading=false;networkEvidenceAvailable=false;networkEvidencePager();if(networkReturnFocus?.isConnected&&typeof networkReturnFocus.focus==='function')networkReturnFocus.focus();}
function setNetworkDetailTab(name){if(!['overview','evidence'].includes(name))return;for(const key of ['overview','evidence']){$('network-pane-'+key).hidden=key!==name;$('network-tab-'+key).setAttribute('aria-selected',String(key===name));$('network-tab-'+key).tabIndex=key===name?0:-1;}}

let networkLogSourceList=[],networkLogEnabled=false,networkLogQuery=null,networkLogPages=[],networkLogIndex=-1,networkLogRequest=0,networkLogController=null,networkLogLoading=false;
const networkViews=['scans','findings','logs'];
const networkLogRetention='仅查询当前保留的日志；采集缺口、日志限速与过期记录可能限制覆盖。';
const networkLogLimitations={retained_observations_only:'仅包括已保留的观测记录',history_may_be_incomplete:'历史记录可能不完整',logging_coverage_limited:'采集与日志覆盖有限',observed_source_ip_only:'仅匹配观测到的源 IP，不能确认人员身份',late_receipts_excluded:'翻页沿用首次查询范围，之后收到的日志需刷新查询'};
function setNetworkView(name){
 if(!networkViews.includes(name))return;
 for(const key of networkViews){$('network-'+key).hidden=key!==name;$('network-view-'+key).setAttribute('aria-selected',String(key===name));$('network-view-'+key).tabIndex=key===name?0:-1;}
}
const scanSigns={inside:'来自内部网络',os:'nmap 的系统探测',nmap:'方式与 nmap 一致',odd:'发来正常程序不会发的数据包',fast:'短时间内试了多个端口',wide:'一天内试了多个端口'};
const scanSight={
 never:()=>'没有在看：还没有收到过防火墙日志。',
 stopped:since=>`没有在看：自 ${when(since)} 起没有收到防火墙日志，这段时间有没有扫描无法判断。`,
 sensor:()=>'能看到普通的端口扫描。看不到：只试开放端口或很少几个端口的来访、很慢的扫描、UDP 和 ACK 扫描。',
 limited:()=>'只能看到一部分：防火墙日志有总量限制，扫描越短，越可能看不到。',
 open:()=>'能看到被拦下的 TCP 连接。看不到：只试开放端口的来访、UDP 和 ACK 扫描。',
 none:()=>'看不到扫描：登记的日志不包含被拦下的连接。'
};
function scanWhy(signs){return Object.keys(scanSigns).filter(sign=>signs.includes(sign)&&!(sign==='wide'&&signs.includes('fast'))).map(sign=>scanSigns[sign]);}
let scanPage=1,scanPages=1,scanRequest=0,scanAddress='';
function scanSpan(first,last){const from=when(first/1000),to=when(last/1000);return from===to?from:`${from}\n至 ${to}`;}
function scanAgain(earlier){return `现有记录里第 ${earlier.scans+1} 次来扫描，最早 ${when(earlier.first/1000)}`;}
function scanTogether(count){return `与另外至少 ${count-1} 个地址几乎同时、以同样的方式扫描`;}
function scanPorts(server){const some=(server.some||server.ports||[]).slice(0,12);return some.length?`至少 ${server.asked}${server.more?'+':''} 个端口：${some.join('、')}${server.asked>some.length?'…':''}`:`${server.odd} 个异常数据包`;}
function scanValid(data,page){return networkPageValid(data,page)&&Array.isArray(data.sight)&&Number.isSafeInteger(data.surveys)&&Array.isArray(data.surveyors)&&data.items.every(scan=>scan&&typeof scan.ip==='string'&&Number.isSafeInteger(scan.first)&&Number.isSafeInteger(scan.last)&&Array.isArray(scan.signs)&&(!scan.earlier||Number.isSafeInteger(scan.earlier.scans)&&Number.isSafeInteger(scan.earlier.first))&&scan.servers&&typeof scan.servers==='object'&&Object.values(scan.servers).every(server=>Array.isArray(server.ports)));}
async function loadScans(page=scanPage,address=scanAddress){
 const request=++scanRequest;$('network-scan-prev').disabled=$('network-scan-next').disabled=true;$('network-scans').setAttribute('aria-busy','true');text('network-scan-status','正在读取扫描名单…');
 try{
  const all=address||$('network-scan-surveys').checked;
  const data=await get('/api/network/scans?'+new URLSearchParams({page:String(page),limit:'50',...(address?{ip:address}:{}),...(all?{}:{surveys:'false'})}));if(request!==scanRequest)return;
  if(data?.enabled===false){$('network-sight').replaceChildren();$('network-scan-rows').replaceChildren();empty($('network-scan-rows'),6,'网络来源尚未配置，看不到扫描。');text('network-scan-page','');text('network-scan-status','');return;}
  if(!scanValid(data,page))throw new Error('扫描名单返回异常，请刷新重试。');
  scanAddress=address;
  $('network-sight').replaceChildren(...data.sight.map(item=>{const line=document.createElement('li');line.textContent=`${item.hostname||item.source_id}：${(scanSight[item.state]||scanSight.none)(item.since)}`;return line;}));
  const names=new Map(data.sight.map(item=>[item.source_id,item.hostname||item.source_id])),rows=[];
  for(const scan of data.items){
   const tr=document.createElement('tr'),servers=Object.entries(scan.servers);cell(tr,scanSpan(scan.first,scan.last)+(scan.earlier?'\n'+scanAgain(scan.earlier):''));
   cell(tr,`${scan.ip}${scan.management_protected?'\n管理白名单':''}${scan.survey?`\n${scan.survey} 公布的扫描地址`:''}${scan.place?'\n'+scan.place:''}`);cell(tr,servers.map(([id])=>names.get(id)||id).join('\n'));
   cell(tr,[...scanWhy(scan.signs),...(scan.together?[scanTogether(scan.together)+'，来源可能是伪造的']:[])].join('\n'));
   cell(tr,servers.map(([id,server])=>(servers.length>1?(names.get(id)||id)+' ':'')+scanPorts(server)).join('\n'));
   const action=cell(tr,'');for(const [id,server] of servers){
    // The search takes seven days at most, half an hour before and after included. Of a longer scan it shows the end.
    const last=server.last/1000,first=Math.max(server.first/1000,last-597600000),name=names.get(id)||id;
    const button=networkLogAction({source_id:id,src_ip:scan.ip,first_seen:new Date(first).toISOString(),last_seen:new Date(last).toISOString()});
    button.textContent=`查${servers.length>1?` ${name} `:''}${first>server.first/1000?'最后 7 天的':servers.length>1?'':'网络'}日志`;button.setAttribute('aria-label',`${button.textContent}：${scan.ip} → ${name}`);
    action.append(button);
   }
   rows.push(tr);
  }
  $('network-scan-rows').replaceChildren(...rows);
  const hidden=!all&&data.surveys>0,known=$('network-scan-known');known.hidden=!hidden;
  known.textContent=hidden?`另有 ${data.surveys} 次来自公开普查（${data.surveyors.join('、')}），没有列出。这些机构在自己的网页上公布了用来扫描互联网的地址；来源地址可以伪造，所以名称不能证明就是它们。`:'';
  if(!rows.length)empty($('network-scan-rows'),6,hidden?'除公开普查外没有记录，不代表没有人扫描。':scanAddress?'没有记录到这个地址的扫描。很快结束的扫描、只试了几个端口的来访，日志里往往不够判断，所以不能说它没来过。':'还没有记录到扫描；没有记录不代表没有人扫描。');
  scanPage=data.page;scanPages=data.total_pages;text('network-scan-page',`${scanAddress?`仅 ${scanAddress} · `:''}第 ${data.page} / ${data.total_pages} 页 · 共 ${data.total} 次扫描`);text('network-scan-status',data.pending?'还有未归并的日志，名单稍后更新。':'');
 }catch(error){if(request===scanRequest)text('network-scan-status',error.message+' 已保留上次读取的名单。');}
 finally{if(request===scanRequest){$('network-scans').setAttribute('aria-busy','false');$('network-scan-prev').disabled=scanPage<=1;$('network-scan-next').disabled=scanPage>=scanPages;}}
}
function networkLogSourceAvailable(){return networkLogEnabled&&networkLogSourceList.some(source=>source.source_id===$('network-log-source').value);}
function networkLogPager(){
 const available=networkLogSourceAvailable();$('network-log-submit').disabled=networkLogLoading||!available;
 $('network-log-refresh').disabled=networkLogLoading||!available||!networkLogQuery;
 $('network-log-prev').disabled=networkLogLoading||!available||networkLogIndex<=0;
 $('network-log-next').disabled=networkLogLoading||!available||!networkLogPages[networkLogIndex]?.next;
 $('network-logs').setAttribute('aria-busy',String(networkLogLoading));
}
function invalidateNetworkLogs(message='条件已修改，请提交查询。'){
 ++networkLogRequest;if(networkLogController)networkLogController.abort();networkLogController=null;networkLogLoading=false;
 networkLogQuery=null;networkLogPages=[];networkLogIndex=-1;$('network-log-rows').replaceChildren();
 text('network-log-page','');text('network-log-scope',message);text('network-log-status','');text('network-log-coverage',networkLogRetention);networkLogPager();
}
function networkLogSources(status){
 const select=$('network-log-source'),previous=select.value;
 networkLogEnabled=status.enabled===true;networkLogSourceList=networkLogEnabled?(status.sources||[]).filter(source=>source.enabled!==false&&source.hidden!==true):[];
 select.replaceChildren();const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent=networkLogSourceList.length?'选择一个已登记网络来源':'没有可用的已登记网络来源';select.append(placeholder);
 for(const source of networkLogSourceList){const option=document.createElement('option');option.value=source.source_id;option.textContent=`${source.hostname||source.source_id} · ${source.source_id}`;select.append(option);}
 select.value=networkLogSourceList.some(source=>source.source_id===previous)?previous:!previous&&networkLogSourceList.length===1?networkLogSourceList[0].source_id:'';
 select.disabled=!networkLogSourceList.length;
 if(!networkLogEnabled||!networkLogSourceList.length||previous&&select.value!==previous)invalidateNetworkLogs('网络来源未配置、已停用或不再可用；无法查询，请核对来源登记。');
 else networkLogPager();
}
function networkLogLocal(value){const date=new Date(value),pad=n=>String(n).padStart(2,'0');return `${date.getFullYear()}-${pad(date.getMonth()+1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;}
function networkLogReadQuery(){
 const source_id=$('network-log-source').value,ip=$('network-log-ip').value.trim();
 if(!networkLogSourceAvailable())throw new Error('请选择一个可用的已登记网络来源。');
 if(!ip)throw new Error('请输入完整源 IP（IPv4 / IPv6）；不能进行空 IP 查询。');
 const mode=$('network-log-window').value||'24h',hours={'1h':1,'24h':24,'7d':168};let start,end;
 if(mode==='custom'){
  const first=$('network-log-start').value,last=$('network-log-end').value;start=new Date(first);end=new Date(last);
  if(!first||!last||!Number.isFinite(start.valueOf())||!Number.isFinite(end.valueOf())||networkLogLocal(start).slice(0,first.length)!==first||networkLogLocal(end).slice(0,last.length)!==last)throw new Error('请输入有效的本地开始、结束时间；请避开夏令时跳过的时间。');
 }else{if(!hours[mode])throw new Error('请选择有效的时间范围。');end=new Date();start=new Date(end.valueOf()-hours[mode]*3600000);}
 if(start>=end||end-start>604800000)throw new Error('开始时间必须早于结束时间，查询范围最多 7 天。');
 const protocol=$('network-log-protocol').value;
 return {source_id,ip,...(protocol?{protocol}:{}),start:start.toISOString(),end:end.toISOString()};
}
function networkLogScope(query){text('network-log-scope',`当前查询：来源 ${query.source_id} · 完整源 IP ${query.ip} · ${query.protocol==='unknown'?'未识别':query.protocol||'全部协议'}\n${when(query.start)} 至 ${when(query.end)}（浏览器本地时间，起止时间均含）。`);}
async function getNetworkLogs(query,signal){
 const end=withEnd(signal),response=await fetch('/api/network/events/search?'+query,{credentials:'same-origin',cache:'no-store',signal:end.signal}).catch(error=>{throw end.reason(error);});
 if(!response.ok){
  if(response.status===422)throw new Error('查询条件无效或来源不可用：请核对已登记来源、完整 IPv4 / IPv6（不支持网段）及最多 7 天的有效时间范围。');
  if(response.status===404)throw new Error('网络来源未配置或已移除，当前查询未完成；请刷新网络检测以更新来源列表。');
  if(response.status===503)throw new Error('查询暂不可用，请缩小时间范围或重试；本次未展示结果。');
  if(response.status===401)throw new Error('登录已失效，请刷新页面重新登录。');
  throw new Error('网络日志读取失败，请重试或检查中控服务。');
 }
 try{return await response.json();}catch{throw new Error('网络日志返回异常，请重新提交查询。');}
}
function networkLogIPKey(value){
 const ipv4=address=>{const parts=address.split('.');return parts.length===4&&parts.every(part=>/^\d{1,3}$/.test(part)&&Number(part)<=255&&String(Number(part))===part)?parts.map(Number):null;};
 let address=String(value).toLowerCase();if(!address.includes(':')){const parts=ipv4(address);return parts?'v4:'+parts.join('.'):null;}
 if(address.includes('.')){const split=address.lastIndexOf(':'),parts=ipv4(address.slice(split+1));if(!parts)return null;address=address.slice(0,split+1)+(parts[0]*256+parts[1]).toString(16)+':'+(parts[2]*256+parts[3]).toString(16);}
 const halves=address.split('::');if(halves.length>2)return null;const first=halves[0]?halves[0].split(':'):[],last=halves.length===2&&halves[1]?halves[1].split(':'):[];
 if(![...first,...last].every(part=>/^[0-9a-f]{1,4}$/.test(part)))return null;
 const missing=8-first.length-last.length;if(halves.length===1&&missing!==0||halves.length===2&&missing<1)return null;
 return 'v6:'+[...first,...Array(missing).fill('0'),...last].map(part=>parseInt(part,16).toString(16)).join(':');
}
function networkLogPageValid(data,query,index){
 return data&&Array.isArray(data.items)&&data.items.length<=50&&typeof data.page_cursor==='string'&&data.page_cursor.length>0&&(data.next_cursor===null||typeof data.next_cursor==='string'&&data.next_cursor.length>0)&&Number.isSafeInteger(data.snapshot)&&data.snapshot>=0&&Array.isArray(data.limitations)&&data.query&&data.query.source_id===query.source_id&&data.query.protocol===query.protocol&&typeof data.query.ip==='string'&&networkLogIPKey(query.ip)!==null&&networkLogIPKey(data.query.ip)===networkLogIPKey(query.ip)&&Date.parse(data.query.start)===Date.parse(query.start)&&Date.parse(data.query.end)===Date.parse(query.end)&&(index===0&&!networkLogPages.length||data.snapshot===networkLogPages[0]?.snapshot)&&data.items.every(item=>(!query.protocol||data.protocols?.[item.event_id]?.transport===query.protocol)&&item.source_id===data.query.source_id&&item.src_ip===data.query.ip&&typeof item.dst_ip==='string'&&Number.isSafeInteger(item.journal_realtime_us)&&item.journal_realtime_us>=Date.parse(query.start)*1000&&item.journal_realtime_us<=Date.parse(query.end)*1000&&Array.isArray(item.coverage));
}
async function loadNetworkLogPage(index,cursor=null){
 if(!networkLogQuery||!networkLogSourceAvailable())return;
 const request=++networkLogRequest,query={...networkLogQuery};if(networkLogController)networkLogController.abort();networkLogController=new AbortController();networkLogLoading=true;networkLogPager();
 $('network-log-rows').replaceChildren();text('network-log-page','');text('network-log-status','正在查询已保留的网络日志…');networkLogScope(query);
 try{
  const params=new URLSearchParams({...query,limit:'50'});if(cursor)params.set('cursor',cursor);
  const data=await getNetworkLogs(params,networkLogController.signal);if(request!==networkLogRequest)return;
  if(!networkLogPageValid(data,query,index))throw new Error('网络日志返回异常，请重新提交查询。');
  const rows=[];for(const item of data.items){const tr=document.createElement('tr');cell(tr,`${networkDate(item.journal_realtime_us)}\n${item.source_id}`);cell(tr,`${item.src_ip} / ${item.src_port??'未知'}`);cell(tr,`${item.dst_ip} / ${item.dst_port??'未知'}`);cell(tr,networkProtocolLabel(item,data));cell(tr,`${item.direction==='inbound'?'入站':item.direction==='local_input'?'本机入站':item.direction} · ${item.observation_point==='local_input'?'本机入站位置':'采集位置未知'} · ${item.ingress_interface||'未知接口'}\n${networkQuality(item.coverage)||'无额外记录限制'}；最终处置${item.final_outcome==='unknown'?'未知':item.final_outcome}`);rows.push(tr);}
  $('network-log-rows').replaceChildren(...rows);if(!rows.length)empty($('network-log-rows'),5,'没有匹配的已保留网络日志；无匹配不代表没有活动或完整覆盖。');
  networkLogQuery={...data.query};networkLogIndex=index;networkLogPages[index]={cursor:data.page_cursor,next:data.next_cursor,snapshot:data.snapshot};networkLogPages.length=index+1;
  networkLogScope(networkLogQuery);text('network-log-page',`第 ${index+1} 页 · 本页 ${data.items.length} 条${data.next_cursor?' · 还有下一页':''}`);
  text('network-log-coverage',networkLogRetention+(data.limitations.length?' '+[...new Set(data.limitations.map(code=>networkLogLimitations[code]||'存在额外覆盖限制，请核对采集来源。'))].join('；'):''));text('network-log-status','');
 }catch(error){if(request===networkLogRequest&&error.name!=='AbortError'){
  networkLogQuery=null;networkLogPages=[];networkLogIndex=-1;$('network-log-rows').replaceChildren();empty($('network-log-rows'),5,'当前查询未完成，未展示结果；不能据此判断有无活动。');text('network-log-page','');text('network-log-status',error.message);
 }}finally{if(request===networkLogRequest){networkLogLoading=false;networkLogController=null;networkLogPager();}}
}
function submitNetworkLogs(){
 invalidateNetworkLogs();try{networkLogQuery=networkLogReadQuery();return loadNetworkLogPage(0);}catch(error){text('network-log-status',error.message);networkLogPager();}
}
function networkLogAction(item){
 const button=document.createElement('button');button.type='button';button.textContent='查网络日志';button.setAttribute('aria-label',`查网络日志：${item.src_ip}`);button.title='查询此网络来源与源 IP，默认证据前后各 30 分钟；相同 IP 不代表已确认关联。';
 button.addEventListener('click',async event=>{event.stopPropagation();const dialog=$('network-dialog');if(dialog.open){if(typeof dialog.close==='function')dialog.close();else{dialog.removeAttribute('open');clearNetworkDetail();}}setWorkspace('network');setNetworkView('logs');
  invalidateNetworkLogs('正在准备此来源的网络日志查询…');const request=networkLogRequest;
  if(!networkLogEnabled||!networkLogSourceList.some(source=>source.source_id===item.source_id)){await loadNetwork();if(request!==networkLogRequest)return;}
  $('network-log-source').value=networkLogSourceList.some(source=>source.source_id===item.source_id)?item.source_id:'';$('network-log-ip').value=item.src_ip;$('network-log-protocol').value='';
  const first=Date.parse(item.first_seen),last=Date.parse(item.last_seen);$('network-log-window').value=Number.isFinite(first)&&Number.isFinite(last)&&first<=last?'custom':'24h';$('network-log-dates').hidden=$('network-log-window').value!=='custom';
  if($('network-log-window').value==='custom'){$('network-log-start').value=networkLogLocal(first-1800000);$('network-log-end').value=networkLogLocal(last+1800000);}
  const pending=submitNetworkLogs();$('network-log-ip').focus?.();return pending;
 });return button;
}
function initializeNetworkLogs(){
 setNetworkView('scans');$('network-log-window').value='24h';text('network-log-timezone',`时间按浏览器时区 ${Intl.DateTimeFormat().resolvedOptions().timeZone} 输入并转换为 UTC 查询；夏令时重复时刻使用浏览器的较早偏移。`);
 for(const name of networkViews){$('network-view-'+name).addEventListener('click',()=>setNetworkView(name));$('network-view-'+name).addEventListener('keydown',event=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(event.key)){event.preventDefault();const place=networkViews.indexOf(name),next=event.key==='Home'?networkViews[0]:event.key==='End'?networkViews.at(-1):networkViews.at((place+(event.key==='ArrowRight'?1:-1))%networkViews.length);setNetworkView(next);$('network-view-'+next).focus?.();}});}
 for(const id of ['network-log-source','network-log-ip','network-log-start','network-log-end'])$(id).addEventListener(id==='network-log-source'?'change':'input',()=>invalidateNetworkLogs());
 $('network-log-protocol').addEventListener('change',()=>invalidateNetworkLogs());
 $('network-log-window').addEventListener('change',()=>{$('network-log-dates').hidden=$('network-log-window').value!=='custom';invalidateNetworkLogs();});
 $('network-log-form').addEventListener('submit',event=>{event.preventDefault();return submitNetworkLogs();});$('network-log-refresh').addEventListener('click',submitNetworkLogs);
 $('network-log-prev').addEventListener('click',()=>{const index=networkLogIndex-1;if(!networkLogLoading&&index>=0)return loadNetworkLogPage(index,networkLogPages[index].cursor);});
 $('network-log-next').addEventListener('click',()=>{const cursor=networkLogPages[networkLogIndex]?.next;if(!networkLogLoading&&cursor)return loadNetworkLogPage(networkLogIndex+1,cursor);});networkLogPager();
}

function initializeNetwork(){
 setNetworkDetailTab('overview');initializeNetworkLogs();
 $('network-scan-form').addEventListener('submit',event=>{event.preventDefault();return loadScans(1,$('network-scan-ip').value.trim());});
 $('network-scan-surveys').addEventListener('change',()=>loadScans(1,scanAddress));
 $('network-scan-prev').addEventListener('click',()=>loadScans(scanPage-1));$('network-scan-next').addEventListener('click',()=>loadScans(scanPage+1));
 for(const id of ['network-source','network-focus'])$(id).addEventListener('change',()=>loadNetwork(1));
 $('network-refresh').addEventListener('click',()=>loadNetwork());$('network-prev').addEventListener('click',()=>loadNetwork(networkPage-1));$('network-next').addEventListener('click',()=>loadNetwork(networkPage+1));
 $('network-close').addEventListener('click',()=>{const dialog=$('network-dialog');if(typeof dialog.close==='function')dialog.close();else{dialog.removeAttribute('open');clearNetworkDetail();}});$('network-dialog').addEventListener('close',clearNetworkDetail);
 $('network-current').addEventListener('click',()=>{if(networkDetail)return showNetworkIncident(networkDetail.incident_id);});
 $('network-revision-prev').addEventListener('click',()=>{if(networkDetail)return showNetworkIncident(networkDetail.incident_id,networkDetail.revision-1);});$('network-revision-next').addEventListener('click',()=>{if(networkDetail)return showNetworkIncident(networkDetail.incident_id,networkDetail.revision+1);});
 $('network-evidence-prev').addEventListener('click',()=>loadNetworkEvidence(networkEvidencePage-1));$('network-evidence-next').addEventListener('click',()=>loadNetworkEvidence(networkEvidencePage+1));$('network-evidence-retry').addEventListener('click',()=>loadNetworkEvidence(networkEvidencePage));
 for(const name of ['overview','evidence']){$('network-tab-'+name).addEventListener('click',()=>setNetworkDetailTab(name));$('network-tab-'+name).addEventListener('keydown',event=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(event.key)){event.preventDefault();const next=event.key==='Home'?'overview':event.key==='End'?'evidence':name==='overview'?'evidence':'overview';setNetworkDetailTab(next);$('network-tab-'+next).focus();}});}
}
"""
