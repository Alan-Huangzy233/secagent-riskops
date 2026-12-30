"""Shipped joint UI with inert HTTP, pinned revisions and real-browser acceptance."""
from app.telemetry.dashboard import DASHBOARD_HTML
from test_dashboard_control import ControlsHTML, run_dashboard

FIXTURE = r"""
const jointID='JOINT-'+'a'.repeat(32),jointNetID='NET-'+'b'.repeat(32);
const jointRow={case_id:jointID,revision:1,publish_generation:1,asset_id:'asset-a',peer_ip:'198.51.100.23',association_state:'linked',window_start_us:1767267000000000,window_end_us:1767270600000000,temporal_available:true,network_count:30,ssh_count:5,saved_count:26,observed_count:35,timeline_complete:false};
const jointStatus={enabled:true,state:'ready',store_id:'fixture',query_epoch:'one',generation:1,catalog_min_seq:7,assets:[{asset_id:'asset-a'}],discovery:{complete:true,scanned_count:2},cycle:{attempted_complete:true,all_items_refreshed:true,counts:{failed:0}},capacity:{},error:null};
const jointEvent={kind:'ssh',event_id:'ssh-event',event_ts_us:1767268800000000,source_id:'ssh-a',src_ip:'198.51.100.23',event_type:'auth_failure',account:'<img src=x onerror=alert(1)>',incident_refs:[{incident_id:'SSH-original',canonical_incident_id:'SSH-canonical'}]};
const jointProjection={case_id:jointID,state:'linked',asset_id:'asset-a',anchor:{incident_id:jointNetID,revision:3,source_id:'net-a',src_ip:'198.51.100.23',producer_id:'fixture'},window:{start_us:jointRow.window_start_us,end_us:jointRow.window_end_us},temporal_association_available:true,timeline:[jointEvent],timeline_complete:false,observed_evidence_count:35,reasons:['explicit_asset_mapping','same_observed_peer'],uncertainties:['timeline_truncated','shared_ip_does_not_establish_identity'],counts:{network:{'net-a':30},ssh:{'ssh-a':{evidence:5}}},mapping_sha256:'map',evidence_sha256:'evidence'};
const jointResult={case_id:jointID,revision:1,projection:jointProjection,first_read_metadata:{network_observation:{started_at:'2026-01-01T12:00:00Z',finished_at:'2026-01-01T12:00:01Z'},ssh_observation:{state:'read',started_at:'2026-01-01T12:00:01Z',finished_at:'2026-01-01T12:00:02Z'}},current:{revision:2,refresh_state:'unavailable',last_success:'2026-01-01T12:00:02Z',error:'source_busy'}};
const refreshMetadata={enabled:true,state:'waiting',phase:'idle',last_attempt_at:'2026-01-01T12:01:00Z',last_complete_at:'2026-01-01T12:01:02Z',last_success_at:'2026-01-01T12:01:02Z',next_attempt_at:'2026-01-01T12:02:02Z',age_seconds:65,stale:false,stalled:false,pending:0,failed:0,error:null,interval_seconds:60,stale_after_seconds:300};
const jointDialog=$('joint-dialog');jointDialog.showModal=()=>{jointDialog.open=true;};jointDialog.close=()=>{jointDialog.open=false;jointDialog.listeners.close();};
route=path=>{
 if(path==='/api/joint/status')return response(jointStatus);
 if(path.startsWith('/api/joint/cases?')){const q=new URLSearchParams(path.split('?')[1]);return response({items:[{...jointRow,asset_id:q.get('page')==='2'?'asset-page-two':jointRow.asset_id}],page:Number(q.get('page')),total_pages:2,total:21,snapshot:q.get('snapshot')||'snapshot-one',current_generation:jointStatus.generation});}
 if(path.includes('/timeline?')){const q=new URLSearchParams(path.split('?')[1]);return response({case_id:jointID,revision:Number(q.get('revision')),items:[{...jointEvent,event_type:q.get('page')==='2'?'auth_success':'auth_failure'}],page:Number(q.get('page')),total_pages:2,total_saved:26,observed_count:35,timeline_complete:false});}
 if(path.startsWith('/api/joint/cases/'+jointID+'?')){const q=new URLSearchParams(path.split('?')[1]);return response({...jointResult,revision:Number(q.get('revision'))});}
 throw new Error('Unexpected '+path);
};
"""


def test_joint_html_has_independent_accessible_table_and_default_off_boundary():
    html = ControlsHTML()
    html.feed(DASHBOARD_HTML)
    assert not html.duplicates
    assert html.elements['workspace-tab-joint'][1]['aria-controls'] == 'workspace-joint'
    assert html.elements['joint-dialog'][0] == 'dialog'
    for name in ('overview', 'timeline', 'sources', 'ai'):
        assert html.elements['joint-tab-'+name][1]['aria-controls'] == 'joint-pane-'+name
    assert 'hidden' in html.elements['joint-pane-timeline'][1]
    assert '这里的刷新只读取已有结果' in DASHBOARD_HTML
    assert '不代表同一攻击者或入侵成功' in DASHBOARD_HTML


def test_pinned_pages_filters_are_independent_and_get_only():
    run_dashboard(FIXTURE + r"""
currentSource='ssh-other';await selectWorkspace('joint');assert.equal($('source-filter').disabled,true);
assert.equal(jointSnapshot,'snapshot-one');await $('joint-next').listeners.click();assert.match($('joint-rows').textContent,/asset-page-two/);
assert.match(calls[calls.length-1].path,/page=2&limit=20&snapshot=snapshot-one/);
jointStatus.generation=2;await loadJoint();assert.equal(jointPage,2);assert.match($('joint-new').textContent,/有新观察/);
$('joint-ip').value='198.51.100.23';$('joint-state').value='partial';$('joint-asset').value='asset-a';await $('joint-search').listeners.submit({preventDefault(){}});
const q=new URLSearchParams(calls[calls.length-1].path.split('?')[1]);assert.equal(q.get('page'),'1');assert.equal(q.get('snapshot'),null);assert.equal(q.get('ip'),'198.51.100.23');assert.equal(q.get('asset_id'),'asset-a');assert.equal(q.get('state'),'partial');assert.equal(q.get('source_id'),null);
setWorkspace('incidents');assert.equal($('source-filter').disabled,false);setWorkspace('joint');assert.equal(jointFilters.ip,'198.51.100.23');
assert.equal(calls.every(c=>c.path.startsWith('/api/joint/')&&(c.options.method||'GET')==='GET'),true);
""")


def test_disabled_does_not_fetch_cases_and_failures_preserve_only_same_query():
    run_dashboard(FIXTURE + r"""
route=()=>response({enabled:false});await loadJoint();assert.equal(calls.length,1);assert.match($('joint-rows').textContent,/尚未配置/);assert.equal($('joint-next').disabled,true);
""")
    run_dashboard(FIXTURE + r"""
await loadJoint(2);const normal=route;route=path=>path.startsWith('/api/joint/cases?')?({ok:false,status:503}):normal(path);
await loadJoint();assert.match($('joint-rows').textContent,/asset-page-two/);assert.match($('joint-page').textContent,/第 2/);assert.match($('joint-status').textContent,/已保留/);
$('joint-ip').value='198.51.100.0/24';route=path=>path.startsWith('/api/joint/cases?')?({ok:false,status:422}):normal(path);await submitJointSearch();
assert.doesNotMatch($('joint-rows').textContent,/asset-page-two/);assert.match($('joint-status').textContent,/查询条件无效/);assert.equal($('joint-next').disabled,true);
""")


def test_invalid_local_dates_cancel_old_queries_and_do_not_relabel_rows():
    run_dashboard(FIXTURE + r"""
await loadJoint();let finish;const normal=route;route=path=>path.startsWith('/api/joint/cases?')?new Promise(resolve=>{finish=()=>resolve(normal(path));}):normal(path);
const pending=loadJoint(2);for(let i=0;i<15;i++)await Promise.resolve();$('joint-start').value='2026-02-01T00:00:00';$('joint-end').value='2026-01-01T00:00:00';await submitJointSearch();finish();await pending;
assert.match($('joint-status').textContent,/开始时间/);assert.doesNotMatch($('joint-rows').textContent,/asset-a|asset-page-two/);assert.equal($('joint-next').disabled,true);
""")


def test_snapshot_mismatch_or_refresh_required_cannot_replace_confirmed_page():
    run_dashboard(FIXTURE + r"""
await loadJoint(2);const normal=route;
route=path=>path.startsWith('/api/joint/cases?')?response({items:[jointRow],page:1,total_pages:2,total:21,snapshot:'changed',current_generation:4}):normal(path);
await loadJoint(1);assert.match($('joint-status').textContent,/快照/);assert.match($('joint-rows').textContent,/asset-page-two/);
route=path=>path.startsWith('/api/joint/cases?')?({ok:false,status:409}):normal(path);await loadJoint();assert.match($('joint-status').textContent,/读取最新观察/);
route=normal;await $('joint-latest').listeners.click();assert.equal(jointPage,1);assert.equal(new URLSearchParams(calls[calls.length-1].path.split('?')[1]).get('snapshot'),null);
""")


def test_older_list_or_status_cannot_replace_new_query_or_disabled_state():
    run_dashboard(FIXTURE + r"""
let finish;const normal=route;route=path=>path.startsWith('/api/joint/cases?')?new Promise(resolve=>{finish=()=>resolve(normal(path));}):normal(path);
const pending=loadJoint(1);for(let i=0;i<15;i++)await Promise.resolve();route=normal;await loadJoint(2);finish();await pending;assert.match($('joint-rows').textContent,/asset-page-two/);
route=path=>path==='/api/joint/status'?new Promise(resolve=>{finish=()=>resolve(response(jointStatus));}):normal(path);
const old=loadJoint();for(let i=0;i<10;i++)await Promise.resolve();route=()=>response({enabled:false});await loadJoint();finish();await old;assert.match($('joint-health').textContent,/尚未配置/);assert.equal(jointSnapshot,null);
""")


def test_partial_recovery_and_failure_states_are_not_reported_complete():
    run_dashboard(FIXTURE + r"""
jointStatus.state='revalidation_pending';jointStatus.revalidation_pending=true;jointStatus.discovery={complete:false,scanned_count:4,error:'source_busy'};jointStatus.cycle={attempted_complete:true,all_items_refreshed:false,counts:{failed:1}};jointStatus.error='joint_capacity_exceeded';
const normal=route;route=path=>path.startsWith('/api/joint/cases?')?response({items:[],page:1,total_pages:1,total:0,snapshot:'empty',current_generation:1}):normal(path);
await loadJoint();assert.match($('joint-health').textContent,/来源待重新核验/);assert.match($('joint-health').textContent,/本轮未完成/);assert.match($('joint-health').textContent,/部分条目未成功/);assert.match($('joint-health').textContent,/达到容量上限/);assert.match($('joint-rows').textContent,/不能据此判断安全/);
""")


def test_refresh_metadata_is_optional_and_disabled_means_manual_without_losing_rows():
    run_dashboard(FIXTURE + r"""
await loadJoint(2);assert.match($('joint-refresh-health').textContent,/状态未提供.*人工更新/);
const rows=$('joint-rows').textContent,snapshot=jointSnapshot;
jointStatus.refresh={...refreshMetadata,enabled:false};await loadJoint();
assert.match($('joint-refresh-health').textContent,/持续更新未启用.*人工更新/);assert.match($('joint-refresh-health').textContent,/只读取已保存/);
assert.equal($('joint-rows').textContent,rows);assert.equal(jointPage,2);assert.equal(jointSnapshot,snapshot);
assert.equal(calls.every(c=>(c.options.method||'GET')==='GET'),true);
""")


def test_refresh_age_backlog_stalled_and_unknown_values_do_not_claim_freshness():
    run_dashboard(FIXTURE + r"""
jointStatus.refresh={...refreshMetadata,state:'backoff',stale:true,stalled:true,pending:7,failed:2,age_seconds:3665,last_complete_at:'2026-01-01T12:03:00Z',error:'source_busy'};
await loadJoint(2);const health=$('joint-refresh-health').textContent;
assert.match(health,/等待重试/);assert.match(health,/更新进度停滞/);assert.match(health,/更新已延迟/);assert.match(health,/待处理：7.*失败：2/);assert.match(health,/距上次完整成功：1 小时 1 分/);assert.match(health,/结束不代表全部刷新成功/);assert.match(health,/来源暂忙/);
assert.match($('joint-rows').textContent,/asset-page-two/);assert.equal(jointPage,2);
for(const state of ['not_started','running','waiting','blocked','unavailable']){jointStatus.refresh={...refreshMetadata,state,phase:'discover'};jointHealth(jointStatus);assert.doesNotMatch($('joint-refresh-health').textContent,/后台更新状态未知/);}
jointStatus.refresh={...refreshMetadata,state:'<img src=x onerror=alert(1)>',phase:'constructor',error:'<script>secret()</script>',last_attempt_at:'<img src=x onerror=alert(1)>',last_success_at:null,age_seconds:-5,pending:'<img>',failed:-1};
jointHealth(jointStatus);const unknown=$('joint-refresh-health').textContent;
assert.match(unknown,/状态未知/);assert.match(unknown,/时间不可用/);assert.match(unknown,/尚无完整成功记录/);assert.match(unknown,/距上次完整成功：未知.*待处理：未知.*失败：未知/);
assert.match(unknown,/未识别的限制/);assert.doesNotMatch(unknown,/<img|<script|secret|constructor/);assert.equal($('joint-refresh-health').children.length,0);
assert.equal(jointLabel('constructor'),'更新遇到未识别的限制');
""")


def test_the_store_before_the_book_is_described_as_ever():
    """Also what the page shows while its versions are being taken over."""
    run_dashboard(FIXTURE + r"""
jointStatus.capacity={registrations:30,registration_limit:1000,revisions:50,revision_limit:10000,payload_bytes:5,payload_byte_limit:9};
jointStatus.refresh={...refreshMetadata,state:'running',phase:'refresh',stale:true,pending:20};jointHealth(jointStatus);
const at=jointRefreshTime(refreshMetadata.last_success_at),lines=id=>$(id).textContent.split('\n');
assert.deepEqual(lines('joint-health'),['可以查看已保存的观察','网络目录范围从序号 7 起；这不是完整历史或全部流量。','目录检查：本轮已结束 · 已检查 2 个候选',
 '登记范围内本轮刷新完成；不代表来源覆盖完整。','保存范围：30 / 1000 个登记案件 · 50 / 10000 个观察版本']);
assert.deepEqual(lines('joint-refresh-health'),['后台正在更新联合观察','正在刷新已登记案件','更新已延迟，以下观察可能已过时；不影响查阅已有历史。',
 `最近尝试：${jointRefreshTime(refreshMetadata.last_attempt_at)}（本地时间）`,`最近完整成功：${at}（本地时间）`,'距上次完整成功：1 分 5 秒 · 待处理：20 · 失败：0',
 `下次尝试：${jointRefreshTime(refreshMetadata.next_attempt_at)}（本地时间）`,'更新间隔约 1 分 0 秒 · 超过 5 分 0 秒 未完整成功会提示延迟。',
 '页面每 15 秒只读取更新状态；有新观察时会提示，当前案件和分页不会自动替换。']);
assert.equal($('joint-refresh-health').className,'error');
jointStatus.refresh={...refreshMetadata,enabled:false};jointHealth(jointStatus);assert.match($('joint-refresh-health').textContent,/^持续更新未启用：当前使用人工更新。/);
""")


# What GET /api/joint/status says when the page reads the book (joint_book.BookQuery).
BOOK = FIXTURE + r"""
const bookRefresh={enabled:true,state:'waiting',error:null,age_seconds:130,stale:false,pending:0,last_attempt_at:'2026-01-01T12:01:02.000000Z',last_success_at:'2026-01-01T12:01:02.000000Z',stale_after_seconds:900};
Object.assign(jointStatus,{begun_at:'2026-01-01T09:12:00.000000Z',discovery:null,cycle:null,revalidation_pending:false,left_out:[],unreadable:[],
 capacity:{registrations:40,revisions:70,file_bytes:3145728,file_byte_limit:536870912},refresh:bookRefresh});
const show=(refresh={},more={})=>{jointHealth({...jointStatus,...more,refresh:{...bookRefresh,...refresh}});return $('joint-refresh-health').textContent.split('\n');};
const red=()=>$('joint-refresh-health').className==='error',box=()=>$('joint-health').textContent.split('\n');
const last=age=>`最近一次完整核对：${jointRefreshTime(bookRefresh.last_success_at)}（本地时间，${age}前）`;
const note='页面每 15 秒只读取更新状态；有新观察时会提示，当前案件和分页不会自动替换。';
const late='超过 15 分钟没有完成核对，以下内容可能不是最新。夜间备份期间会暂停，属正常情况；备份结束后仍未恢复，请告知维护人员。';
const never={stale:true,age_seconds:null,last_success_at:null},hours={stale:true,age_seconds:5400},full={state:'full',error:'joint_capacity_exceeded'};
"""


def test_book_says_in_every_state_what_is_going_on():
    run_dashboard(BOOK + r"""
const first=['首次核对尚未完成；若长时间没有进展，请告知维护人员。','最近一次完整核对：尚无记录',note],fine=[last('2 分 10 秒'),note],old=[late,last('1 小时 30 分'),note];
const noRoom='已有内容不受影响，腾出空间后自动继续；请告知维护人员。';
for(const [refresh,isRed,...lines] of [
 [{},false,'全部案件已核对；没有变化的案件不需要重读。',...fine],
 [hours,true,'后台核对没有按时进行。',...old],
 [{state:'running',pending:12},false,'正在读取有变化的案件，还有 12 个。',...fine],
 [{state:'running',pending:12,...hours},true,'正在读取有变化的案件，还有 12 个。',...old],
 [{state:'running',pending:35,...never},true,'正在读取有变化的案件，还有 35 个。',...first],
 [{state:'backoff',error:'source_busy',pending:3},true,'暂时无法核对（来源暂忙），稍后自动重试。',...fine],
 [{state:'backoff',error:'joint_anchor_mismatch',...hours},true,'暂时无法核对（网络来源与登记不符），稍后自动重试。',...old],
 [{state:'backoff',error:'source_unavailable',...never},true,'暂时无法核对（来源不可用），稍后自动重试。',...first],
 [{...full,pending:7},true,'案件簿暂时写不下：7 个案件等待保存。'+noRoom,...fine],
 [{...full,pending:7,...hours},true,'案件簿暂时写不下：7 个案件等待保存。'+noRoom,...old],
 [full,true,'案件簿暂时写不下。'+noRoom,...fine],
 [{enabled:false,state:'disabled',...hours,stale_after_seconds:null},false,'后台核对未启用，案件簿不会更新；已保存的内容仍可查看。',last('1 小时 30 分'),note],
]){assert.deepEqual(show(refresh),lines);assert.equal(red(),isRed,lines[0]);}
// Some cases cannot be read: the box above names them, so this line must not say that all of them were checked.
const some={unreadable:[{reason:'evidence_invalid',cases:3}]},except='除上面列出的无法读取的案件外，其余已核对；没有变化的案件不需要重读。';
assert.deepEqual(show({},some),[except,...fine]);assert.equal(red(),false);
assert.equal(show(hours,some)[0],'后台核对没有按时进行。');assert.equal(show({state:'running',pending:2},some)[0],'正在读取有变化的案件，还有 2 个。');
// A list that is open stays as it is, and the page says when there is something new.
show();setWorkspace('joint');await loadJoint(2);const rows=$('joint-rows').textContent;
jointStatus.generation=2;await pollJointStatus();assert.match($('joint-new').textContent,/有新观察/);assert.equal($('joint-rows').textContent,rows);
""")


def test_book_names_what_is_missing_and_how_large_it_is():
    run_dashboard(BOOK + r"""
const size=`已保存 40 个案件、70 个版本，占用 3.0 / 512 MiB；案件簿始于 ${jointRefreshTime(jointStatus.begun_at)}。`;
const head=['可以查看已保存的观察','网络目录范围从序号 7 起；这不是完整历史或全部流量。'];
show();assert.deepEqual(box(),[...head,size]);
show({},{unreadable:[{reason:'adapter_limit_exceeded',cases:1},{reason:'network_revision_missing',cases:2},{reason:'network_observation_not_local_tcp',cases:4}],
 left_out:[{source_id:'net-c',reason:'server_not_included',cases:3},{source_id:'net-a',reason:'address_not_listed',cases:1},{source_id:'net-a',reason:'registration_not_usable',cases:5},{source_id:'net-b',reason:'damaged_record',cases:1}]});
assert.deepEqual(box(),[...head,'1 个案件现在无法读取（来源读取达到上限）；此前保存的版本（如有）仍可查看。','2 个案件现在无法读取（缺少所需网络版本）；此前保存的版本（如有）仍可查看。',
 '4 个案件现在无法读取（不是本机入站 TCP 观察）；此前保存的版本（如有）仍可查看。','未纳入：net-c 的 3 个网络案件（该服务器未参加联合案件）。','未纳入：net-a 的 1 个网络案件（目的地址未登记）。',
 '未纳入：net-a 的 5 个网络案件（该登记不在服务器的登记列表中，或没有可用的本机入站标记）。','未纳入：net-b 的 1 个网络案件（网络记录损坏）。',size]);
show({},{not_taken_over:3});assert.deepEqual(box(),[...head,'原案件库后来又保存了 3 个版本（由旧版程序或人工命令），未纳入案件簿，此处不显示。',size]);
show({},{not_taken_over:0});assert.deepEqual(box(),[...head,size]);
show({},{state:'empty',capacity:{registrations:0,revisions:0,file_bytes:53248,file_byte_limit:536870912}});
assert.equal(box()[0],'尚未生成联合观察');assert.match(box()[2],/^已保存 0 个案件、0 个版本，占用 0\.1 \/ 512 MiB；/);
const words={joint_store_busy:'案件库暂忙',joint_store_unavailable:'案件库暂不可用',joint_store_corrupt:'案件库内容校验未通过',joint_store_schema_mismatch:'案件库格式不符',joint_anchor_mismatch:'网络来源与登记不符',joint_scope_mismatch:'关联范围不符',joint_result_invalid:'结果校验未通过',evidence_invalid:'来源证据格式无效',network_observation_not_local_tcp:'不是本机入站 TCP 观察'};
for(const [code,label] of Object.entries(words))assert.equal(jointLabel(code),label);
""")


def test_book_takes_strange_values_as_text_and_never_stops_the_page():
    run_dashboard(BOOK + r"""
const hostile='<img src=x onerror=alert(1)>';
const lines=show({state:hostile,error:hostile,pending:hostile,age_seconds:-4,stale:true,last_success_at:hostile,stale_after_seconds:hostile},
 {left_out:[{source_id:hostile,reason:'constructor',cases:hostile},null],unreadable:[{reason:'constructor',cases:-1},null],capacity:{registrations:hostile},begun_at:hostile});
assert.deepEqual(lines,['后台更新状态未知。',late.replace('15','若干'),'最近一次完整核对：时间不可用',note]);assert(red());
const unreadable='若干 个案件现在无法读取（更新遇到未识别的限制）；此前保存的版本（如有）仍可查看。';
assert.deepEqual(box().slice(2),[unreadable,unreadable,`未纳入：${hostile} 的 若干 个网络案件（原因未知）。`,'未纳入：未知来源 的 若干 个网络案件（原因未知）。']);
for(const state of ['constructor','running','full','backoff'])assert.doesNotMatch(show({state,error:hostile,pending:hostile}).join(),/<img|undefined|NaN|function/);
for(const more of [{unreadable:hostile,capacity:null},{unreadable:null,capacity:hostile},{not_taken_over:hostile,capacity:null}]){show({},more);assert.equal(box().length,2);}
show({},{begun_at:null});assert.match(box()[2],/案件簿始于 时间不可用。$/);
assert.equal($('joint-health').children.length+$('joint-refresh-health').children.length,0);
""")


def test_waiting_between_steps_reports_continuation_instead_of_next_round():
    run_dashboard(FIXTURE + r"""
for(const phase of ['discover','refresh']){
 jointStatus.refresh={...refreshMetadata,state:'waiting',phase,next_attempt_at:null};jointHealth(jointStatus);
 const message=$('joint-refresh-health').textContent;
 assert.match(message,/等待继续本轮更新/);assert.doesNotMatch(message,/等待下一轮更新/);
 assert.match(message,phase==='discover'?/正在检查网络案件/:/正在刷新已登记案件/);
}
jointStatus.refresh={...refreshMetadata,state:'waiting',phase:'idle'};jointHealth(jointStatus);assert.match($('joint-refresh-health').textContent,/等待下一轮更新/);
""")


def test_status_poll_keeps_asset_option_nodes_until_registry_changes():
    run_dashboard(FIXTURE + r"""
setWorkspace('joint');await loadJoint(2);const select=$('joint-asset');select.value='asset-a';
const original=[...select.children],snapshot=jointSnapshot,rows=$('joint-rows').textContent;
jointStatus.generation=2;await pollJointStatus();
assert.equal(select.children.length,original.length);for(let i=0;i<original.length;i++)assert.equal(select.children[i],original[i]);
assert.equal(select.value,'asset-a');assert.equal(jointSnapshot,snapshot);assert.equal($('joint-rows').textContent,rows);
jointStatus.assets=[{asset_id:'asset-b'}];await pollJointStatus();
assert.notEqual(select.children[0],original[0]);assert.equal(select.value,'asset-a');assert.match(select.children[2].textContent,/asset-a（不在当前登记中）/);
const updated=[...select.children];await pollJointStatus();for(let i=0;i<updated.length;i++)assert.equal(select.children[i],updated[i]);
select.value='asset-b';await pollJointStatus();assert.equal(select.value,'asset-b');assert.equal(select.children.length,2);assert.equal(jointPage,2);
""")


def test_refresh_timestamps_require_timezone_and_render_equivalent_instants_locally():
    run_dashboard(FIXTURE + r"""
assert.equal(jointRefreshTime('2026-01-01T12:01:02Z'),jointRefreshTime('2026-01-01T20:01:02+08:00'));
assert.equal(jointRefreshTime('2026-01-01T12:01:02.123456Z'),new Date('2026-01-01T12:01:02.123456Z').toLocaleString('zh-CN',{hour12:false}));
for(const value of ['2026-01-01T12:01:02','not-a-date','2026-99-99T99:99:99Z',42])assert.equal(jointRefreshTime(value),'时间不可用');
jointStatus.refresh=refreshMetadata;await loadJoint();assert.match($('joint-refresh-health').textContent,/最近尝试：.*本地时间/);assert.match($('joint-refresh-health').textContent,/最近完整成功：.*本地时间/);
""")


def test_status_poll_is_get_only_and_preserves_pinned_page_when_generation_advances():
    run_dashboard(FIXTURE + r"""
setWorkspace('joint');jointStatus.refresh=refreshMetadata;await loadJoint(2);
const rows=$('joint-rows').textContent,page=$('joint-page').textContent,snapshot=jointSnapshot,count=calls.length;
jointStatus.generation=3;jointStatus.refresh={...refreshMetadata,state:'running',phase:'refresh',pending:4};await pollJointStatus();
assert.equal(calls.length,count+1);assert.equal(calls[calls.length-1].path,'/api/joint/status');
assert.equal($('joint-rows').textContent,rows);assert.equal($('joint-page').textContent,page);assert.equal(jointSnapshot,snapshot);assert.equal(jointPage,2);assert.equal(jointPinnedGeneration,1);
assert.match($('joint-new').textContent,/有新观察.*当前分页保持不变/);assert.match($('joint-refresh-health').textContent,/正在刷新已登记案件/);
const before=calls.length;document.hidden=true;await pollJointStatus();document.hidden=false;setWorkspace('events');await pollJointStatus();assert.equal(calls.length,before);
setWorkspace('joint');route=()=>({ok:false,status:503});await pollJointStatus();assert.match($('joint-refresh-health').textContent,/暂无法确认.*保留当前案件与分页/);assert.equal($('joint-rows').textContent,rows);assert.equal(jointSnapshot,snapshot);
assert.equal(calls.every(c=>(c.options.method||'GET')==='GET'),true);
""")


def test_status_poll_single_inflight_and_late_response_cannot_override_new_list():
    run_dashboard(FIXTURE + r"""
setWorkspace('joint');jointStatus.refresh=refreshMetadata;await loadJoint();
let release;const normal=route;route=path=>path==='/api/joint/status'?new Promise(resolve=>{release=()=>resolve(response({...jointStatus,generation:999,refresh:{...refreshMetadata,state:'blocked'}}));}):normal(path);
const before=calls.length,pending=pollJointStatus();for(let i=0;i<8;i++)await Promise.resolve();await pollJointStatus();assert.equal(calls.length,before+1);
route=normal;await loadJoint(2);release();await pending;assert.match($('joint-rows').textContent,/asset-page-two/);assert.doesNotMatch($('joint-refresh-health').textContent,/更新受阻/);assert.equal($('joint-new').textContent,'');
route=path=>path==='/api/joint/status'?new Promise(resolve=>{release=()=>resolve(response({...jointStatus,refresh:{...refreshMetadata,state:'blocked'}}));}):normal(path);
const leaving=pollJointStatus();for(let i=0;i<8;i++)await Promise.resolve();setWorkspace('events');setWorkspace('joint');release();await leaving;assert.doesNotMatch($('joint-refresh-health').textContent,/更新受阻/);
""")


def test_status_poll_timeout_keeps_previous_observation_and_can_retry():
    run_dashboard(FIXTURE + r"""
setWorkspace('joint');jointStatus.refresh=refreshMetadata;await loadJoint(2);const rows=$('joint-rows').textContent,snapshot=jointSnapshot,normal=route;
route=(path,options)=>new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(Object.assign(new Error('timeout'),{name:'AbortError'}))));
const pending=pollJointStatus();for(let i=0;i<8;i++)await Promise.resolve();const timer=timers[timers.length-1];assert.equal(timer.ms,10000);timer.fn();await pending;
assert.equal(jointStatusLoading,false);assert.match($('joint-refresh-health').textContent,/暂无法确认/);assert.equal(jointSnapshot,snapshot);assert.equal($('joint-rows').textContent,rows);
route=normal;await pollJointStatus();assert.match($('joint-refresh-health').textContent,/等待下一轮/);assert.equal(jointPage,2);
assert.equal(timers.some(timer=>timer.ms===15000),true);
""")


def test_details_pin_revision_lazy_timeline_and_escape_observed_strings():
    run_dashboard(FIXTURE + r"""
let restored=0;document.activeElement={isConnected:true,focus:()=>restored++};await showJointCase(jointID,1);
assert.equal(calls.length,1);assert.match(calls[0].path,/revision=1$/);assert.equal(jointDialog.open,true);assert.match($('joint-revision').textContent,/历史观察/);assert.match($('joint-freshness').textContent,/最近刷新失败/);assert.match($('joint-provenance').textContent,/无持久版本/);
await setJointTab('timeline');assert.match($('joint-timeline').textContent,/<img src=x onerror=alert\(1\)>/);assert.equal($('joint-timeline').children[0].children[2].children.length,0);
assert.match($('joint-timeline-page').textContent,/保存 26 \/ 观察 35.*截断/);await loadJointTimeline(2);assert.match(calls[calls.length-1].path,/revision=1&page=2&limit=25/);assert.match($('joint-timeline').textContent,/认证成功/);
jointDialog.close();assert.equal(jointDetail,null);assert.equal(restored,1);assert.equal(calls.every(c=>(c.options.method||'GET')==='GET'),true);
""")


def test_timeline_rejects_wrong_revision_source_or_identity_without_mixing_rows():
    run_dashboard(FIXTURE + r"""
await showJointCase(jointID,1);await loadJointTimeline(2);const normal=route;
for(const change of [{case_id:'wrong'},{revision:2},{items:[{...jointEvent,source_id:'wrong'}]}]){
 route=path=>path.includes('/timeline?')?response({case_id:jointID,revision:1,items:[jointEvent],page:1,total_pages:2,total_saved:26,observed_count:35,timeline_complete:false,...change}):normal(path);
 await loadJointTimeline(1);assert.match($('joint-timeline').textContent,/认证成功/);assert.match($('joint-timeline-status').textContent,/不匹配/);assert.equal(jointTimelinePage,2);
}
""")


def test_closed_or_new_revision_drawer_ignores_delayed_detail_and_timeline():
    run_dashboard(FIXTURE + r"""
let finish;const normal=route;route=()=>new Promise(resolve=>{finish=()=>resolve(response(jointResult));});
const old=showJointCase(jointID,1);for(let i=0;i<8;i++)await Promise.resolve();jointDialog.close();finish();await old;assert.equal(jointDetail,null);assert.equal(jointDialog.open,false);
route=normal;await showJointCase(jointID,1);route=path=>path.includes('/timeline?')?new Promise(resolve=>{finish=()=>resolve(normal(path));}):normal(path);
const timeline=loadJointTimeline(1);for(let i=0;i<8;i++)await Promise.resolve();route=normal;await showJointCase(jointID,2);finish();await timeline;assert.equal(jointDetail.revision,2);assert.equal($('joint-timeline').children.length,0);
""")


def test_detail_keyboard_tabs_and_current_ssh_pivot_are_read_only():
    run_dashboard(FIXTURE + r"""
let focused='';for(const name of ['overview','timeline','sources','ai'])$('joint-tab-'+name).focus=()=>{focused=name;};
$('joint-tab-overview').listeners.keydown({key:'End',preventDefault(){}});assert.equal(focused,'ai');assert.equal($('joint-pane-overview').hidden,true);
$('joint-tab-ai').listeners.keydown({key:'Home',preventDefault(){}});assert.equal(focused,'overview');assert.equal(calls.length,0);
await showJointCase(jointID,1);const normal=route;route=path=>path.startsWith('/api/incidents?')?response({items:[],page:1,total_pages:1,total:0}):normal(path);
currentSource='wrong';incidentTriage='pending';await $('joint-source-actions').children[1].listeners.click();assert.equal(workspaceView,'incidents');assert.equal(jointDialog.open,false);assert.equal(currentSource,'');assert.equal(incidentTriage,'all');assert.equal(incidentFilters.ip,jointProjection.anchor.src_ip);assert.equal(calls.some(c=>c.path.includes('/ai/')||c.path.includes('/controls')),false);
""")


BROWSER_RUNNER = r"""
const assert=require('node:assert/strict');
const {chromium}=require(process.env.RISKOPS_PLAYWRIGHT_MODULE);
(async()=>{
 const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);const input=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 const browser=await chromium.launch({executablePath:process.env.RISKOPS_BROWSER_EXECUTABLE,headless:true,args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage']});
 const reports=[];
 try{for(const [name,viewport] of [['desktop',{width:1440,height:1000}],['mobile',{width:390,height:844}]]){
  const context=await browser.newContext({viewport,serviceWorkers:'block',timezoneId:'Asia/Shanghai'}),calls=[],writes=[],external=[],errors=[];
  const {jointID,jointRow,jointStatus,jointEvent,jointResult,refreshMetadata}=new Function(input.fixture+';return {jointID,jointRow,jointStatus,jointEvent,jointResult,refreshMetadata};')();
  let disabled=false,holdNext=false,release=null;
  await context.addInitScript(()=>sessionStorage.setItem('riskops-workspace','joint'));
  await context.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url()),path=url.pathname;calls.push(path+url.search);
   if(url.origin!=='http://joint-ui.invalid'){external.push(req.url());return route.abort();}
   if(req.method()!=='GET'){writes.push(req.method());return route.abort();}
   if(path==='/')return route.fulfill({contentType:'text/html',headers:{'Content-Security-Policy':input.csp},body:input.html});
   let data;
   if(path==='/api/console/bootstrap')data={state:'disabled'};
   else if(path==='/api/summary')data={sources:[],totals:{events:0,ssh_failures:0,ssh_successes:0,incidents:0}};else if(path==='/api/notifications/unread')data={others:0,scans:0};
   else if(path==='/api/joint/status')data=disabled?{enabled:false}:jointStatus;
   else if(path==='/api/joint/cases'){
    const q=url.searchParams;data={items:[{...jointRow,peer_ip:q.get('ip')||jointRow.peer_ip,asset_id:'<img src=x onerror=alert(1)>'}],page:Number(q.get('page')),total_pages:2,total:21,snapshot:q.get('snapshot')||'snapshot-one',current_generation:jointStatus.generation};
    if(holdNext){holdNext=false;await new Promise(resolve=>{release=resolve;});}
   }else if(path.endsWith('/timeline'))data={case_id:jointID,revision:Number(url.searchParams.get('revision')),items:[{...jointEvent,event_type:url.searchParams.get('page')==='2'?'auth_success':'auth_failure'}],page:Number(url.searchParams.get('page')),total_pages:2,total_saved:26,observed_count:35,timeline_complete:false};
   else if(path==='/api/joint/cases/'+jointID)data={...jointResult,revision:Number(url.searchParams.get('revision'))};
   else throw new Error('Unexpected '+path);
   await route.fulfill({contentType:'application/json',body:JSON.stringify(data)}).catch(error=>{if(!/closed|canceled|cancelled|interception/i.test(error.message))throw error;});
  });
  const page=await context.newPage();page.on('pageerror',error=>errors.push(error.message));
  await page.goto('http://joint-ui.invalid/');await page.locator('#joint-rows').getByRole('button',{name:'查看详情',exact:true}).waitFor();
  assert.equal(await page.locator('#source-filter').isDisabled(),true);assert.equal(await page.locator('#joint-rows img').count(),0);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.locator('#joint-next').click();await page.waitForFunction(()=>document.getElementById('joint-page').textContent.includes('第 2 / 2 页'));
  assert(calls.some(path=>path.includes('page=2&limit=20&snapshot=snapshot-one')));
  jointStatus.refresh={...refreshMetadata,state:'backoff',stale:true,stalled:true,pending:4,failed:2,error:'<img src=x onerror=alert(1)>'};jointStatus.generation=2;
  const listCalls=calls.filter(path=>path.startsWith('/api/joint/cases?')).length;
  await page.evaluate(()=>pollJointStatus());await page.waitForFunction(()=>document.getElementById('joint-new').textContent.includes('有新观察'));
  assert.equal(calls.filter(path=>path.startsWith('/api/joint/cases?')).length,listCalls);
  assert.match(await page.locator('#joint-refresh-health').textContent(),/更新进度停滞/);assert.match(await page.locator('#joint-refresh-health').textContent(),/更新已延迟/);
  assert.match(await page.locator('#joint-refresh-health').textContent(),/20:01:02/);assert.match(await page.locator('#joint-refresh-health').textContent(),/本地时间/);
  assert.equal(await page.locator('#joint-refresh-health img').count(),0);assert.doesNotMatch(await page.locator('#joint-refresh-health').textContent(),/<img/);
  await page.locator('#joint-refresh').click();await page.waitForFunction(()=>document.getElementById('joint-status').textContent==='');
  assert.match(await page.locator('#joint-page').textContent(),/第 2/);
  await page.locator('#joint-rows').getByRole('button',{name:'查看详情',exact:true}).click();await page.waitForFunction(()=>document.getElementById('joint-revision').textContent.includes('历史观察'));
  assert.match(await page.locator('#joint-freshness').textContent(),/最近刷新失败/);
  await page.locator('#joint-tab-overview').focus();await page.keyboard.press('End');assert.equal(await page.locator('#joint-tab-ai').evaluate(el=>el===document.activeElement),true);
  await page.keyboard.press('ArrowLeft');await page.keyboard.press('ArrowLeft');await page.waitForFunction(()=>document.getElementById('joint-timeline').textContent.includes('<img'));
  assert.equal(await page.locator('#joint-timeline img').count(),0);assert.match(await page.locator('#joint-timeline-page').textContent(),/保存 26 \/ 观察 35.*截断/);
  await page.locator('#joint-timeline-next').click();await page.waitForFunction(()=>document.getElementById('joint-timeline').textContent.includes('认证成功'));
  assert(calls.includes('/api/joint/cases/'+jointID+'/timeline?revision=1&page=2&limit=25'));
  const box=await page.locator('#joint-dialog').boundingBox();assert(box.x>=0&&box.x+box.width<=viewport.width+1&&box.height<=viewport.height);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.keyboard.press('Escape');await page.locator('#joint-dialog').waitFor({state:'hidden'});assert.equal(await page.locator('#joint-rows').getByRole('button',{name:'查看详情',exact:true}).evaluate(el=>el===document.activeElement),true);
  holdNext=true;await page.locator('#joint-refresh').click();for(let i=0;i<100&&!release;i++)await new Promise(resolve=>setTimeout(resolve,10));assert(release);
  await page.locator('#joint-ip').fill('203.0.113.9');await page.locator('#joint-search').getByRole('button',{name:'查询案件',exact:true}).click();await page.waitForFunction(()=>document.getElementById('joint-rows').textContent.includes('203.0.113.9'));
  release();await page.waitForTimeout(80);assert.match(await page.locator('#joint-rows').textContent(),/203.0.113.9/);assert.doesNotMatch(await page.locator('#joint-rows').textContent(),/198.51.100.23/);
  // The same page over the book: long names stay in the box, and nothing becomes HTML.
  const hostile='<img src=x onerror=alert(1)>'+'x'.repeat(100);
  Object.assign(jointStatus,{discovery:null,cycle:null,begun_at:'2026-01-01T09:12:00.000000Z',unreadable:[{reason:'network_revision_missing',cases:2}],left_out:[{source_id:hostile,reason:'registration_not_usable',cases:3}],
   capacity:{registrations:40,revisions:70,file_bytes:3145728,file_byte_limit:536870912},refresh:{enabled:true,state:'running',error:null,age_seconds:5400,stale:true,pending:12,last_success_at:'2026-01-01T12:01:02.000000Z',stale_after_seconds:900}});
  await page.evaluate(()=>pollJointStatus());await page.waitForFunction(()=>document.getElementById('joint-refresh-health').textContent.startsWith('正在读取有变化的案件，还有 12 个。'));
  assert.match(await page.locator('#joint-refresh-health').textContent(),/20:01:02（本地时间，1 小时 30 分前）/);assert.match(await page.locator('#joint-health').textContent(),/未纳入：<img.*x 的 3 个网络案件/);
  assert.equal(await page.locator('#joint-health img').count(),0);assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  assert.notEqual(await page.locator('#joint-refresh-health').evaluate(el=>getComputedStyle(el).color),await page.locator('#joint-health').evaluate(el=>getComputedStyle(el).color));
  disabled=true;await page.locator('#joint-refresh').click();await page.waitForFunction(()=>document.getElementById('joint-health').textContent.includes('尚未配置'));assert.equal(await page.locator('#joint-next').isDisabled(),true);
  assert.deepEqual(errors,[]);assert.deepEqual(writes,[]);assert.deepEqual(external,[]);
  reports.push({viewport:name,passed:true,page_errors:errors.length,writes:writes.length,external_requests:external.length});await context.close();
 }}finally{await browser.close();}
 console.log(JSON.stringify(reports));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
"""


def test_optional_real_browser_joint_workspace():
    import json
    import os
    import shutil
    import subprocess

    import pytest

    from app.telemetry.dashboard import CONTENT_SECURITY_POLICY

    node = shutil.which('node')
    if not node or not os.environ.get('RISKOPS_PLAYWRIGHT_MODULE'):
        pytest.skip('Set RISKOPS_PLAYWRIGHT_MODULE for synthetic desktop/mobile acceptance')
    result = subprocess.run(
        [node, '-e', BROWSER_RUNNER],
        input=json.dumps({'html': DASHBOARD_HTML, 'csp': CONTENT_SECURITY_POLICY,
                          'fixture': FIXTURE.split("const jointDialog=")[0]}),
        text=True, encoding='utf-8', capture_output=True, timeout=150,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        {'viewport': name, 'passed': True, 'page_errors': 0, 'writes': 0, 'external_requests': 0}
        for name in ('desktop', 'mobile')
    ]
