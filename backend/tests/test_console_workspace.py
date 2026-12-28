"""User-facing tab, pagination and refresh semantics with inert HTTP fixtures."""
from test_dashboard_control import ControlsHTML, run_dashboard
from app.telemetry.dashboard import DASHBOARD_HTML


FIXTURE = r"""
const page=(items=[],extra={})=>({page:1,total_pages:1,total:items.length,items,...extra});
const fixture={state:'ready',age_seconds:1,max_age_seconds:120,generation:1,stale:false,generated_at:'2026-01-01T00:00:00Z',data:{
 summary:{sources:[],totals:{events:40,ssh_failures:20,ssh_successes:3,incidents:1}},
 events:page([{event_id:'cached-event',message:'cached log'}],{snapshot:'r1:40'}),
 incidents:page([{incident_id:'cached-incident',src_ip:'192.0.2.1'}])}};
route=path=>{
 if(path==='/api/console/bootstrap')return response(fixture);
 if(path==='/api/controls')return response({enabled:false,csrf_token:'fixture',sources:[],blocks:[],jobs:[]});
 throw new Error('Unexpected request '+path);
};
"""


def test_semantic_tabs_dialog_and_inline_content_have_unique_targets():
    html = ControlsHTML()
    html.feed(DASHBOARD_HTML)
    assert not html.duplicates
    for key in ("incidents", "events", "overview", "notifications", "collection", "ip", "controls"):
        panel = html.elements[f"workspace-{key}"][1]
        tab = html.elements[f"workspace-tab-{key}"][1]
        assert tab["role"] == "tab" and panel["role"] == "tabpanel"
        assert ("hidden" in panel) == (key != "incidents")
        assert tab["aria-controls"] == f"workspace-{key}"
    assert html.elements["detail-dialog"][0] == "dialog"
    for key in ("overview", "evidence", "ai"):
        assert html.elements[f"detail-tab-{key}"][1]["aria-controls"] == f"detail-pane-{key}"


def test_first_visit_renders_warm_data_before_control_state_without_eager_hidden_reads():
    run_dashboard(FIXTURE + r"""
let finishControls;
const normal=route;route=path=>path==='/api/controls'?new Promise(resolve=>{finishControls=()=>resolve(response({enabled:false}));}):normal(path);
const reading=refresh();
for(let i=0;i<12;i++)await Promise.resolve();
assert.match($('incidents').textContent,/192.0.2.1/);
assert.equal(JSON.stringify(calls.map(c=>c.path)),JSON.stringify(['/api/console/bootstrap','/api/controls']));
finishControls();await reading;
await selectWorkspace('events');assert.match($('events').textContent,/cached log/);
assert.equal(eventSnapshot,'r1:40');assert.equal(calls.length,2);
assert.equal($('workspace-incidents').hidden,true);assert.equal($('workspace-events').hidden,false);
assert.equal(calls.filter(c=>(c.options.method||'GET')!=='GET').length,0);
""")


def test_custom_queries_pages_and_frozen_log_snapshot_do_not_take_cached_first_page():
    run_dashboard(FIXTURE + r"""
await readBootstrap();
eventFilters={q:'filter'};assert.equal(cachedListAvailable('event'),false);
eventFilters={};pages.event.page=2;assert.equal(cachedListAvailable('event'),false);
pages.event.page=1;eventSnapshot='r1:39';assert.equal(cachedListAvailable('event'),false);
eventSnapshot=null;currentSource='source-a';assert.equal(cachedListAvailable('event'),false);
currentSource='';incidentTriage='resolved';assert.equal(cachedListAvailable('incident'),false);
incidentTriage='pending';assert.equal(cachedListAvailable('incident'),true);
fixture.stale=true;await readBootstrap();assert.equal(cachedListAvailable('incident'),false);
fixture.stale=false;fixture.age_seconds=121;await readBootstrap();assert.equal(cachedListAvailable('incident'),false);
""")


def test_local_disposition_blocks_old_bootstrap_until_a_new_clean_generation():
    run_dashboard(FIXTURE + r"""
await readBootstrap();invalidateBootstrap();
await readBootstrap();assert.equal(cachedListAvailable('incident'),false);
fixture.generation=2;fixture.stale=true;await readBootstrap();assert.equal(cachedListAvailable('incident'),false);assert.equal(bootstrapBlocked,true);
fixture.stale=false;await readBootstrap();assert.equal(cachedListAvailable('incident'),true);
""")


def test_new_logs_are_offered_without_replacing_a_frozen_page():
    run_dashboard(FIXTURE + r"""
await readBootstrap();await selectWorkspace('events');
fixture.generation=2;fixture.data.events.snapshot='r1:41';fixture.data.events.items=[{message:'new log'}];
scheduleBootstrap();await timers[timers.length-1].fn();
assert.equal(eventSnapshot,'r1:40');assert.match($('events').textContent,/cached log/);
assert.match($('event-latest').textContent,/有新日志/);
assert.equal(calls.filter(c=>c.path.startsWith('/api/events')).length,0);
""")


def test_the_first_look_after_a_pause_asks_again_soon_and_offers_no_old_logs_as_new():
    run_dashboard(FIXTURE + r"""
const next=()=>timers[timers.length-1],direct=route;
route=path=>path.startsWith('/api/events?')?response(page([{event_id:'direct',message:'direct log'}],{snapshot:'r1:44'})):direct(path);
setWorkspace('events');fixture.stale=true;await refreshWorkspace();
// The list was read directly, so it is newer than the overview.
assert.match($('events').textContent,/direct log/);assert.equal($('event-latest').textContent,'获取最新日志');
assert.equal($('console-sync-line').dataset.stale,'true');assert.match($('console-sync').textContent,/正在同步最新数据/);
assert.equal(next().ms,4000);await next().fn();assert.equal(next().ms,15000,'only once');
bootstrapReceivedAt=-15000+100;await next().fn();assert.equal(next().ms,15000,'a page that asks every 15 seconds');
fixture.stale=false;fixture.generation=2;fixture.data.events.snapshot='r1:45';await next().fn();
assert.match($('event-latest').textContent,/有新日志/);assert.equal(next().ms,15000);
fixture.stale=true;await next().fn();assert.match($('event-latest').textContent,/有新日志/,'an older overview takes nothing back');
bootstrapReceivedAt=-60001+100;await next().fn();assert.equal(next().ms,4000,'a tab that was hidden for more than a minute');
fixture.stale=false;await refreshWorkspace();assert.equal(next().ms,15000);
""")


def test_views_that_do_not_need_the_overview_do_not_wait_for_it():
    run_dashboard(FIXTURE + r"""
fixture.state='warming';fixture.data=null;const direct=route;
route=path=>path.startsWith('/api/notifications')?response({items:[],page:1,total_pages:1,total:0,unread:0,health:[]}):path==='/api/network/status'?response({enabled:false}):direct(path);
for(const event of [undefined,{manual:true}])for(const [view,reads] of [['notifications',1],['network',1],['events',0],['incidents',0],['overview',0]]){
 setWorkspace(view);calls.length=0;await refreshWorkspace(event);
 assert.equal(calls.filter(call=>call.path!=='/api/console/bootstrap').length,reads,view);
 assert.equal(timers[timers.length-1].ms,2000);assert.match($('console-sync').textContent,/正在准备数据/);
 await timers[timers.length-1].fn();assert.equal(timers[timers.length-1].ms,2000);
}
// Nor do they when it cannot be prepared at all.
const others=route;route=path=>path==='/api/console/bootstrap'?{ok:false,status:503,json:async()=>({detail:'unavailable'})}:others(path);
for(const [view,reads] of [['notifications',1],['network',1],['events',0],['incidents',0],['overview',0]]){
 setWorkspace(view);calls.length=0;await refreshWorkspace();
 assert.equal(calls.filter(call=>call.path!=='/api/console/bootstrap').length,reads,view);assert.equal(timers[timers.length-1].ms,15000);
}
""")


def test_source_switch_cancels_hidden_reads_and_fetches_only_visible_view():
    run_dashboard(FIXTURE + r"""
setWorkspace('events');controlsData={enabled:false,sources:[]};
const pending=beginList('incident',2);$('source-filter').value='source-a';
route=path=>{assert.match(path,/^\/api\/events\?/);assert.match(path,/source_id=source-a/);return response(page([],{snapshot:'r1:40'}));};
changeWorkspaceSource();for(let i=0;i<12;i++)await Promise.resolve();
assert.equal(pending.state.controller.signal.aborted,true);assert.equal(pages.incident.page,1);
assert.equal(calls.length,1);assert.equal(pages.event.displayed.source,'source-a');
""")


def test_drawer_keeps_untrusted_record_text_in_place_and_does_not_submit_ai():
    run_dashboard(r"""
const dialog=$('detail-dialog');dialog.showModal=()=>{dialog.open=true;};dialog.close=()=>{dialog.open=false;dialog.listeners.close();};
let restored=0;document.activeElement={isConnected:true,focus:()=>restored++};
details({message:'<img src=x onerror=alert(1)>',source_id:'fixture'},'日志详情');
assert.equal(dialog.open,true);assert.match($('detail-fields').textContent,/<img src=x onerror=alert\(1\)>/);
assert.equal($('detail-pane-overview').hidden,false);setDetailTab('evidence');assert.equal($('detail-pane-overview').hidden,true);
closeRecordDrawer();assert.equal(dialog.open,false);assert.equal(restored,1);assert.equal(calls.length,0);
""")


def test_background_overview_does_not_replace_source_scoped_disposition_counts():
    run_dashboard(FIXTURE + r"""
currentSource='source-a';
renderTriageCounts({pending:1,acknowledged:2,resolved:3,total:6},'list');
fixture.data.summary.triage_counts={pending:20,acknowledged:30,resolved:40,total:90};
await readBootstrap();
assert.equal($('incident-total').textContent,'20');
assert.match($('incident-triage-counts').textContent,/待处理 1 · 已知晓 2 · 已处理 3/);
""")


def test_manual_refresh_reads_current_table_when_summary_cache_is_unavailable():
    run_dashboard(FIXTURE + r"""
await readBootstrap();await selectWorkspace('events');
route=path=>{
 if(path==='/api/console/bootstrap')return {ok:false,status:503,json:async()=>({detail:'cache unavailable'})};
 if(path.startsWith('/api/events?'))return response(page([{event_id:'direct-event',message:'direct log'}],{snapshot:'r1:40'}));
 throw new Error('Unexpected request '+path);
};
calls.length=0;await refreshWorkspace({manual:true});
assert.match($('events').textContent,/direct log/);
assert.equal(calls.filter(c=>c.path.startsWith('/api/events?')).length,1);
assert.equal(calls.filter(c=>c.path==='/api/summary').length,0);
assert.equal($('console-sync-line').dataset.stale,'true');
setWorkspace('overview');calls.length=0;await refreshWorkspace({manual:true});
assert.equal(calls.length,1);assert.match($('console-sync').textContent,/后台会继续重试/);
""")


def test_a_list_does_not_stay_empty_and_the_open_cases_do_not_go_back():
    run_dashboard(FIXTURE + r"""
const data=fixture.data,direct=route;fixture.state='warming';fixture.data=null;
route=path=>path.startsWith('/api/incidents?')?response(page([{incident_id:'direct',src_ip:'192.0.2.9'}],{triage_counts:{pending:9,acknowledged:0,resolved:0,total:9}})):path==='/api/console/bootstrap'?response({...fixture}):direct(path);
data.summary.triage_counts={pending:4,acknowledged:0,resolved:0,total:4};
setWorkspace('incidents');await refreshWorkspace();assert.doesNotMatch($('incidents').textContent,/192.0.2.9/);
fixture.state='ready';fixture.data=data;fixture.stale=true;await timers[timers.length-1].fn();
assert.match($('incidents').textContent,/192.0.2.9/,'the first overview was stale');assert.equal($('incident-total').textContent,'9');
await timers[timers.length-1].fn();assert.equal($('incident-total').textContent,'9','the same older overview once more');
fixture.generated_at='2026-01-01T00:01:00Z';await timers[timers.length-1].fn();assert.equal($('incident-total').textContent,'4','after a restart of the server its numbers begin again');
""")


def test_every_view_that_does_not_need_the_overview_is_read_at_once():
    run_dashboard(FIXTURE + r"""
const direct=route;
for(const answer of [()=>response({state:'warming',data:null}),()=>({ok:false,status:503,json:async()=>({detail:'unavailable'})})]){
 route=path=>path==='/api/console/bootstrap'?answer():direct(path);
 for(const view of ['collection','controls','joint','http']){
  setWorkspace(view);calls.length=0;await refreshWorkspace();
  assert.ok(calls.some(call=>call.path!=='/api/console/bootstrap'),view);
 }
}
""")


def test_an_older_overview_does_not_bring_back_the_number_before_a_disposition():
    run_dashboard(FIXTURE + r"""
route=path=>response({...fixture});
fixture.data.summary.triage_counts={pending:5,acknowledged:0,resolved:0,total:5};
await readBootstrap();assert.equal($('incident-total').textContent,'5');
invalidateBootstrap();renderTriageCounts({pending:4,acknowledged:0,resolved:1,total:5},'summary');
fixture.generation=2;fixture.stale=true;await readBootstrap();assert.equal($('incident-total').textContent,'4');
fixture.generation=3;fixture.stale=false;fixture.data.summary.triage_counts={pending:4,acknowledged:0,resolved:1,total:5};await readBootstrap();
assert.equal(bootstrapBlocked,false);assert.equal($('incident-total').textContent,'4');
""")


def test_a_list_follows_a_restarted_server_that_has_the_same_number_by_chance():
    run_dashboard(FIXTURE + r"""
const direct=route;route=path=>path==='/api/console/bootstrap'?response(JSON.parse(JSON.stringify(fixture))):direct(path);
setWorkspace('incidents');await refreshWorkspace();assert.match($('incidents').textContent,/192.0.2.1/);
fixture.generated_at='2026-01-01T00:01:00Z';fixture.data.incidents.items=[{incident_id:'new-incident',src_ip:'192.0.2.7'}];
await timers[timers.length-1].fn();assert.match($('incidents').textContent,/192.0.2.7/);
""")


def test_the_error_of_the_opening_goes_when_the_overview_is_back():
    run_dashboard(FIXTURE + r"""
const direct=route;let down=true;route=path=>path==='/api/console/bootstrap'&&down?{ok:false,status:503,json:async()=>({detail:'unavailable'})}:direct(path);
setWorkspace('incidents');await refreshWorkspace();assert.notEqual($('error').textContent,'');
down=false;await timers[timers.length-1].fn();assert.match($('incidents').textContent,/192.0.2.1/);assert.equal($('error').textContent,'');
down=true;await refreshWorkspace();assert.notEqual($('error').textContent,'');text('error','something else');
down=false;await timers[timers.length-1].fn();assert.equal($('error').textContent,'something else','only its own message goes');
""")


def test_a_list_waits_while_a_record_is_open_or_lines_are_chosen():
    run_dashboard(FIXTURE + r"""
const direct=route;route=path=>path==='/api/console/bootstrap'?response(JSON.parse(JSON.stringify(fixture))):direct(path);
setWorkspace('incidents');await refreshWorkspace();assert.match($('incidents').textContent,/192.0.2.1/);
const poll=async()=>{fixture.generation=(fixture.generation||0)+1;fixture.data.incidents.items=[{incident_id:'new-incident',src_ip:'192.0.2.7'}];await timers[timers.length-1].fn();};
$('detail-dialog').open=true;await poll();assert.match($('incidents').textContent,/192.0.2.1/);
$('detail-dialog').open=false;selectedTargets.set('x',{source_id:'a',ip:'192.0.2.1'});await poll();assert.match($('incidents').textContent,/192.0.2.1/);
selectedTargets.clear();await poll();assert.match($('incidents').textContent,/192.0.2.7/);
""")


def test_the_error_of_the_opening_goes_although_the_overview_was_opened_meanwhile():
    run_dashboard(FIXTURE + r"""
const direct=route;let down=true;route=path=>down?{ok:false,status:503,json:async()=>({detail:'unavailable'})}:direct(path);
setWorkspace('incidents');await refreshWorkspace();await selectWorkspace('overview');assert.notEqual($('error').textContent,'');
down=false;await timers[timers.length-1].fn();assert.equal($('error').textContent,'');
""")
