"""Inert DOM only. No external requests, credentials or browser processes."""

from test_dashboard_control import run_dashboard
from test_joint_ai_live_dashboard import run_live


def test_incomplete_legacy_preview_and_zero_week_cannot_submit_even_from_a_stale_button():
    run_dashboard(r"""
detailIncident='fixture';
const cfg={enabled:true,mode:'api',external_calls:true,model:'offline-test',blockers:[],reservation_micro:150};
const w={unit:'micro_usd',scope:'local_owner',simulation:true,known:true,reason:null,limit:500,
 charged:100,reserved:200,left:200,reset_at:1801000000,timezone:'UTC',all_reserved:340,all_unsettled:3,uncertain:2,conflicts:0};
const latest={...cfg,external_calls:false,blockers:['weekly_exhausted'],budget:{weekly:{...w,reserved:300,left:100}}};
route=path=>path==='/api/ai/status'?response({...cfg,budget:{weekly:w}}):
 response({execution:latest,preview_key:'frozen',case:{evidence_status:'complete'},meta:{observed_included:1,evidence_count:1},history:[]});
await loadAnalysis('fixture',true);
assert.equal($('ai-start').disabled,true);assert.equal($('ai-preview').hidden,false);
assert.match($('ai-weekly').textContent,/周余额不足.*免费预览/);
assert.match($('ai-weekly').textContent,/重置.*全期未结 3 笔.*扣费不明 2 笔/);
$('ai-start').disabled=false;
await $('ai-start').listeners.click();
assert.equal(calls.some(c=>c.options.method==='POST'),false);
assert.equal(aiCanSubmit(cfg),false);
assert.equal(aiCanSubmit({...cfg,budget:{weekly:w}}),true);
assert.equal(aiCanSubmit({...cfg,budget:{weekly:{...w,left:201}}}),false);
assert.equal(aiCanSubmit({...cfg,budget:{weekly:{...w,known:false}}}),false);
""")


def test_joint_budget_is_rechecked_between_confirmation_and_submission():
    run_live(r"""
await showJointCase(jointID,1);await setJointTab('ai');await loadJointPreview();
assert.match($('joint-ai-execution').textContent,/本周可用.*全期未结/);
confirmAPI();assert.equal($('joint-ai-submit').disabled,false);
apiStatus.budget.weekly.known=false;
await submitJointReview();assert.equal(calls.some(call=>call.options.method==='POST'),false);
assert.equal($('joint-ai-confirm').checked,false);
""")


def test_unknown_week_discards_old_amounts_even_if_a_stale_object_contains_them():
    from test_console_ai_settings import STATUS

    run_dashboard(STATUS + r"""
cfg.reservation_micro=1000;cfg.budget.weekly.known=false;cfg.blockers=['weekly_unknown'];
cfg.budget.weekly.reset_at=Number.MAX_SAFE_INTEGER;
route=()=>response(cfg);await selectWorkspace('ai-settings');
assert.equal($('settings-limits').textContent,'');
assert.match($('settings-reserved').textContent,/周额度未知.*免费预览/);
assert.doesNotMatch($('settings-reserved').textContent,/\$|未结|预留|undefined|NaN/);
assert.equal(aiCanSubmit(cfg),false);
delete cfg.budget.weekly;assert.doesNotMatch(aiWeekText(cfg),/\$|未结|预留/);
""")


def test_unknown_joint_week_keeps_free_preview_and_clears_old_amounts():
    run_live(r"""
previewData.execution.paused=true;previewData.execution.external_calls=false;
previewData.execution.blockers=['weekly_unknown'];previewData.execution.budget={weekly:{known:false}};
await showJointCase(jointID,1);await setJointTab('ai');await loadJointPreview();
assert.equal($('joint-ai-result').hidden,false);
assert.equal($('joint-ai-submit').disabled,true);
assert.match($('joint-ai-execution').textContent,/周额度未知.*免费预览/);
assert.doesNotMatch($('joint-ai-execution').textContent,/\$|未结|预留|undefined|NaN/);
""")
