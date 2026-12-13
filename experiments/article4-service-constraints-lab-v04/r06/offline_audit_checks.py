"""Finite premeasurement checks of independent r06 analysis, without a service.

Synthetic decision/domain/lifecycle fixtures are not measurements. Integration
checks stub only raw-stage IO and expensive presentation aggregation; the new
eligibility, receipt, frozen-table and lifecycle logic runs independently.
No runner/controller/measurement/service/selector module is imported.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('r06_independent_audit_for_offline_checks', HERE/'analyze.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
plan = a.base.load_json(HERE/'plan.json')
checks = []


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    checks.append({'name':name, 'passed':True})


def rejects(name, function, kind=ValueError):
    try:
        function()
    except kind:
        checks.append({'name':name, 'passed':True})
    else:
        raise AssertionError(name+' did not reject')


def calibration_rows():
    rows = []
    for i, spec in enumerate(a.expected_schedule('calibration', plan, 1)):
        e = (0,1,7,20)[i%4]
        rows.append({'id':spec['id'],'action':spec['action'],'dependency':spec['dependency'],
                     'repeat':spec['repeat'],'load':'reference','spent_errors':e,
                     'context_match':True,'context_mismatch_reasons':[],
                     'X':[0,1,20,0 if spec['action']=='a0' else .05]})
    return rows


def qualification_rows():
    rows=[]
    for i,spec in enumerate(a.expected_schedule('qualification',plan,1)):
        rows.append({'id':spec['id'],'action':spec['action'],'dependency':spec['dependency'],
                     'repeat':spec['repeat'],'load':'reference','spent_errors':(0,7,20)[i%3],
                     'context_match':True,'X':[2,10,100,0 if spec['action']=='a0' else .15]})
    return rows


U={'reference':{'a0':[2,10,100,0], 'aE':[2,10,100,.15], 'aS':[2,10,100,.15]}}
initial=dict.fromkeys(a.ACTIONS,True)
frozen={'by_load':deepcopy(U)}


def evaluation_rows():
    histories={}; previous={}; rows=[]
    for i,spec in enumerate(a.expected_schedule('evaluation',plan,1)):
        key='|'.join((spec['family'],spec['mode'],spec['policy']))
        before=deepcopy(histories.get(key,initial))
        target=spec['target_action']; alt='aS' if target=='aE' else 'aE'
        e=20 if spec['trajectory_step']==4 else 0
        trigger_history=(spec['policy']=='monitor' and (spec['mode']=='challenge' or
                         (spec['mode']=='nominal' and spec['family']=='E_more')))
        revoked_earlier=trigger_history and spec['trajectory_step']>2
        if spec['policy']=='keep' or e==20:
            action='a0'
        else:
            action=alt if revoked_earlier else target
        assigned=spec['mode']=='challenge' and spec['trajectory_step'] in (2,3,4)
        applied=assigned and action==target
        undefined=spec['policy']=='monitor' and spec['mode']=='nominal' and spec['family']=='E_more' and spec['trajectory_step']==2
        X=[0,5,50,None if undefined else .4 if applied else 0 if action=='a0' else .05]
        numerical=applied
        after=deepcopy(before)
        revoked=spec['policy']=='monitor' and spec['trajectory_step']==2 and (undefined or numerical)
        if revoked:
            after[action]=False
        if spec['policy']=='monitor':
            update='selected_metric_undefined' if undefined else 'selected_forecast_exceeded' if numerical else 'selected_forecast_not_exceeded'
        else:
            update='historical_mask_frozen' if spec['policy']=='frozen' else 'fixed_preservation_no_mask_update'
        prior=previous.get(key)
        row={**spec,'history_key':key,'spent_errors':e,'limits':[20-e,100,100,.75],
             'V_before':before,'V_effective':deepcopy(before),'V_after':after,
             'context_match':True,'context_mismatch_reasons':[],
             'action':action,'reason':'fixed_action' if spec['policy']=='keep' else 'no_feasible' if e==20 else 'selected',
             'baseline':None if spec['policy']=='keep' else 'violation' if e==20 else 'within_forecast_limits',
             'forecast':deepcopy(U['reference'][action]),'X':X,
             'forecast_exceedance_components':[False,False,False,undefined or numerical],
             'forecast_exceedance':undefined or numerical,'undefined_components':[False,False,False,undefined],
             'mask_update_reason':update,'mask_revoked':revoked,'quality_violation':undefined,
             'new_budget_violation':False,'preexisting_budget_violation':False,
             'selected_model_coverage':0 if action=='a0' else .75 if action==target else .5,
             'mask_before_ns':i*1000+10,'decision_ns':i*1000+20,'observation_complete_ns':i*1000+90,
             'mask_update_ns':i*1000+100,'previous_own_episode_id':prior['id'] if prior else None,
             'previous_mask_update_ns':prior['mask_update_ns'] if prior else None,
             'disturbance':{'assigned':assigned,'applied':applied,'prescribed_delay_s':.4 if assigned else 0,
                            'actual_wait_s':.4 if applied else None,'successful_operations_fully_during_wait':0}}
        rows.append(row);histories[key]=after;previous[key]=row
    return rows, {'final_historical_masks':histories}


def identity(pid=9,ticks=100,namespace=1000):
    return {'boot_id':'00000000-0000-4000-8000-000000000001',
            'pid_namespace_inode':namespace,'pid':pid,'start_ticks':ticks}


def process_dataset(stage_uuid='00000000-0000-4000-8000-000000000002',pid=9,ticks=100):
    life={}
    for i,name in enumerate(('launch_requested','ready','identity_start_recorded','identity_end_recorded','stop_requested','stopped')):
        life[name+'_ns']=(100,200,300,800,900,1000)[i]
        life[name+'_utc']='2026-01-01T00:00:%02d+00:00'%(i+1)
    life.update(exitcode=0,alive_after_stop=False)
    ident=identity(pid,ticks)
    row={'id':'fixture-window','stage_instance_id':stage_uuid,'process_identity':ident,
         'metadata':{'pid':pid,'begin_ns':400,'generation':0,'ready':True},
         'server':{'metadata':{'pid':pid},'events':[{'event':'episode_begin','monotonic_ns':410}]},
         'start_ns':420,'mask_update_ns':700,'utc_completed':'2026-01-01T00:00:03.5+00:00','operations':[]}
    manifest={'run_status':'completed','stage_instance_id':stage_uuid,'process_identity_start':ident,
              'process_identity_end':deepcopy(ident),'process_start_method':'spawn','process_lifecycle':life,
              'started_utc':'2026-01-01T00:00:00+00:00','finished_utc':'2026-01-01T00:00:07+00:00'}
    return {'manifest':manifest,'records':[row],'hashes':{'fixture':'hash1'}}


def run():
    a.check_numeric_profile(plan)
    check('fixed 100 ms numerical profile',plan['limits']=={
        'strict':[20,100,100,.75], 'loose':[20,100,100,.75]})
    for label in ('strict','loose'):
        old_profile=deepcopy(plan);old_profile['limits'][label][1]=25
        rejects(label+' old 25 ms profile rejected',lambda:a.check_numeric_profile(old_profile))
    observed=deepcopy(plan['forecast_context'])
    for e in (0,1,7,20):
        observed['prefix_errors']=e
        check('domain accepts actual integer e='+str(e), a.independent_context_match(plan['forecast_context'],observed)==(True,[]))
    for e in (-1,21,40,True,1.0):
        observed['prefix_errors']=e
        check('domain rejects '+repr(e)+' type '+type(e).__name__, a.independent_context_match(plan['forecast_context'],observed)==(False,['prefix_errors']))
    observed['prefix_errors']=0
    missing=deepcopy(observed);missing.pop('workers')
    check('missing context dimension rejected',a.independent_context_match(plan['forecast_context'],missing)==(False,['workers']))
    extra=deepcopy(observed);extra['unregistered']=1
    check('extra context dimension rejected',a.independent_context_match(plan['forecast_context'],extra)==(False,['unregistered']))
    typed=deepcopy(observed);typed['workers']=8.0
    check('ordinary context requires exact type',a.independent_context_match(plan['forecast_context'],typed)==(False,['workers']))
    cal=calibration_rows()
    check('all positive in-domain e retained in calibration',a.calibration_assessment(cal)['forecast_build_eligible'])
    check('unchanged numerical envelope with positive e',a.recompute_forecasts(cal,plan)==U)
    worst=deepcopy(cal);worst[0]['spent_errors']=7;worst[0]['X'][0]=11
    check('U1 includes worst positive-e post observation without adding prefix',a.recompute_forecasts(worst,plan)['reference'][worst[0]['action']][0]==13)
    rejects('incomplete calibration cannot be fitted',lambda:a.recompute_forecasts(cal[:-1],plan))
    duplicate=deepcopy(cal);duplicate[-1]=deepcopy(duplicate[0])
    rejects('duplicate calibration cell cannot replace a missing cell',lambda:a.recompute_forecasts(duplicate,plan))
    outside=deepcopy(cal);outside[0].update(spent_errors=21,context_match=False,context_mismatch_reasons=['prefix_errors'])
    assessment=a.calibration_assessment(outside)
    check('one out-of-domain window terminates full calibration',assessment['terminal_calibration'] and len(assessment['eligibility_issues'])==1)
    rejects('out-of-domain calibration cannot silently fit remaining windows',lambda:a.recompute_forecasts(outside,plan),a.ForecastBuildIneligible)
    undefined=deepcopy(cal);undefined[0]['X'][3]=None
    check('undefined complete calibration has separate refusal issue',a.calibration_assessment(undefined)['eligibility_issues'][0]['kind']=='undefined_metric')
    high=deepcopy(cal);high[0]['X'][0]=160
    check('large valid post count broadens U without selective QoS rejection',a.recompute_forecasts(high,plan)['reference'][high[0]['action']][0]==162)
    qrows=qualification_rows()
    check('positive e and equality can qualify all actions',a.recompute_qualification(qrows,frozen)['V_qualified']==initial)
    bad=deepcopy(qrows);bad[0]['X'][1]=10.0001
    q=a.recompute_qualification(bad,frozen)['V_qualified']
    check('one measured exceedance closes only its action',q[bad[0]['action']] is False and sum(q.values())==2)
    bad=deepcopy(qrows);bad[0]['context_match']=False;bad[0]['spent_errors']=21
    check('qualification out-of-domain closes its action',a.recompute_qualification(bad,frozen)['V_qualified'][bad[0]['action']] is False)
    bad=deepcopy(qrows);bad[0]['X'][3]=None
    check('qualification undefined closes its action',a.recompute_qualification(bad,frozen)['V_qualified'][bad[0]['action']] is False)
    check('zero residual budget prevents active choice without changing c0',a.independent_decision(U['reference'],[0,100,100,.75],'E_more',plan['scales'],initial)['action']=='a0')
    check('in-domain positive residual budget selects preferred action',a.independent_decision(U['reference'],[13,100,100,.75],'E_more',plan['scales'],initial)['action']=='aE')
    check('context mismatch temporally blocks effective initial mask',a.independent_decision(U['reference'],[20,100,100,.75],'E_more',plan['scales'],a.empty_mask())['reason']=='baseline_missing')
    erows,em=evaluation_rows()
    traj,final=a.check_histories(erows,{'V_qualified':initial},em,frozen,plan)
    check('all 72 shadow decisions retained with explicit policy',len(traj)==72 and all('policy' in row and 'shadow_initial_mask_choice' in row for row in traj))
    check('frozen physical choices equal same-input initial-mask shadow',all(r['shadow_action_differs'] is False for r in erows if r['policy']=='frozen'))
    check('fixed keep is not attributed to historical mask',all(r['shadow_action_differs'] is None and not r['mask_effect_on_action_same_input'] for r in erows if r['policy']=='keep'))
    check('later e=20 explains preservation in both masks',all(r['action']=='a0' and r['shadow_action']=='a0' and not r['mask_effect_on_action_same_input'] for r in erows if r['trajectory_step']==4))
    h={key:a.functional_history_outcomes([r for r in erows if r['history_key']==key],initial) for key in final}
    check('two challenge monitor numerical chains observed',sum(v['full_controlled_target_numerical_chain_observed'] for v in h.values())==2)
    check('undefined trigger is not mislabelled as numerical',h['E_more|nominal|monitor']['full_undefined_revocation_chain_observed'] and not h['E_more|nominal|monitor']['full_numerical_revocation_chain_observed'] and h['E_more|nominal|monitor']['revocation_followup_chains'][0]['numerically_exceeded_components']==[])
    check('planned opportunities are distinct from applied delays',h['E_more|challenge|monitor']['planned_delay_opportunities']==3 and h['E_more|challenge|monitor']['actually_applied_delays']==1)
    check('mask effect is visible on the same factual input after revocation',h['E_more|challenge|monitor']['same_input_mask_effect_on_action_observed'])
    last=deepcopy([r for r in erows if r['history_key']=='S_more|nominal|monitor'])
    last[-1].update(mask_revoked=True,mask_update_reason='selected_forecast_exceeded',X=[0,5,50,.4])
    check('last-step revocation has no fabricated followup chain',not a.functional_history_outcomes(last,initial)['full_numerical_revocation_chain_observed'])
    ds=process_dataset()
    check('compound process lifecycle valid',a.audit_process_lifecycle(ds)['identity_unchanged_within_stage'])
    reused=process_dataset('00000000-0000-4000-8000-000000000003',9,200)
    reused['manifest'].update(started_utc='2026-01-01T00:00:08+00:00',finished_utc='2026-01-01T00:00:15+00:00')
    reused['records'][0]['id']='second-fixture';reused['hashes']={'fixture2':'hash2'}
    a.check_stage_separation({'first':ds,'second':reused})
    check('same numerical PID with distinct start ticks is allowed',True)
    bad=deepcopy(reused);bad['manifest']['process_identity_start']=deepcopy(ds['manifest']['process_identity_start'])
    rejects('same compound identity across stages rejected',lambda:a.check_stage_separation({'first':ds,'second':bad}))
    bad=deepcopy(ds);bad['manifest']['process_identity_end']['start_ticks']+=1
    rejects('process replacement inside stage rejected',lambda:a.audit_process_lifecycle(bad))
    bad=deepcopy(ds);bad['manifest']['process_lifecycle']['identity_end_recorded_ns']=600
    rejects('end identity before final observation rejected',lambda:a.audit_process_lifecycle(bad))
    bad=deepcopy(ds);bad['manifest']['process_lifecycle']['alive_after_stop']=True
    rejects('unclosed process lifecycle rejected',lambda:a.audit_process_lifecycle(bad))
    prior={'status':'terminal_calibration_ineligible','terminal_calibration':True,'outcome_recorded':True,'closed_utc':'2026-01-01T00:00:07+00:00'}
    a.verify_cycle_transition(prior,reused)
    check('recorded terminal calibration permits assigned second cycle',True)
    a.verify_cycle_transition({**prior,'status':'evaluation_complete','terminal_calibration':False},reused)
    check('complete first evaluation permits assigned second cycle',True)
    rejects('unfrozen terminal receipt cannot start cycle2',lambda:a.verify_cycle_transition({**prior,'outcome_recorded':False},reused))
    rejects('unfinished eligible first cycle cannot be bypassed',lambda:a.verify_cycle_transition({**prior,'status':'forecast_frozen'},reused))
    rejects('cycle2 cannot predate terminal receipt',lambda:a.verify_cycle_transition({**prior,'closed_utc':'2026-01-01T00:00:09+00:00'},reused))
    lifecycle_integration_checks(cal,qrows,erows,em,traj,final)
    output={'all_passed':True,'checks_passed':len(checks),'physical_service_starts':0,'physical_windows':0,
            'fixtures_are_measurements':False,
            'imports_execution_modules':False,
            'scope':'Independent domain, numerical envelope, qualification, histories, shadow choices, process identities, receipts and full cycle lifecycle checks before freeze.',
            'analyzer_sha256':a.base.sha(HERE/'analyze.py'),'plan_sha256':a.base.sha(HERE/'plan.json'),
            'protocol_sha256':a.base.sha(HERE/'PROTOCOL_RU.md'),'checks':checks}
    a.base.write_json(HERE/'offline_audit_checks.json',output)
    print(json.dumps({'all_passed':True,'checks_passed':len(checks),'physical_windows':0}))


def lifecycle_integration_checks(cal,qrows,erows,em,traj,final):
    """Use isolated synthetic file trees. New lifecycle/receipt logic is not mocked."""
    with tempfile.TemporaryDirectory(prefix='r06-audit-offline-') as name:
        root=Path(name); data=root/'data'; data.mkdir()
        for fname,content in [('plan.json',json.dumps(plan)),('PROTOCOL_RU.md','synthetic protocol'),('registration.json','{}'),('analyze.py','synthetic source')]:
            (root/fname).write_text(content)
        hashes={key:'0'*64 for key in a.SOURCE_NAMES}
        fixtures={}
        def make_stage(cycle,stage,rows,second_offset=0):
            key='pilot' if stage=='pilot' else f'cycle{cycle:02d}/{stage}'
            folder=data/key;folder.mkdir(parents=True,exist_ok=True)
            offset={('pilot',0):0,('calibration',1):10,('qualification',1):30,('evaluation',1):50,('calibration',2):70}.get((stage,cycle),90)+second_offset
            start=f'2026-01-01T00:{offset//60:02d}:{offset%60:02d}+00:00'
            finish=f'2026-01-01T00:{(offset+5)//60:02d}:{(offset+5)%60:02d}+00:00'
            manifest={'started_utc':start,'finished_utc':finish,'process_identity_start':identity(9,100+offset),
                      'stage_instance_id':f'00000000-0000-4000-8000-{offset+1:012d}',
                      'forecast_sha256':None,'qualification_sha256':None}
            if stage=='evaluation':manifest.update(em)
            a.base.write_json(folder/'run_manifest.json',manifest)
            raw=[{'id':key+':'+str(i),'server':{'events':[]},'operations':[]} for i in range(len(rows))]
            ds={'manifest':manifest,'records':raw,'hashes':{str(i):hashlib.sha256((key+str(i)).encode()).hexdigest() for i in range(len(rows))},
                'manifest_sha256':a.base.sha(folder/'run_manifest.json'),'process_run_evidence':{}}
            fixtures[(cycle,stage)]=(ds,deepcopy(rows),deepcopy(traj) if stage=='evaluation' else None,deepcopy(final) if stage=='evaluation' else None)
            return ds
        def payload(path,stage,p,h,c,r,frozen=None,qualified=None):
            return deepcopy(fixtures[(c,stage)])
        def receipt(cycle,eligible):
            folder=data/f'cycle{cycle:02d}';ds,rows,_,_=fixtures[(cycle,'calibration')]
            if eligible:
                value={'created_utc':('2026-01-01T00:00:16+00:00' if cycle==1 else '2026-01-01T00:01:16+00:00'),'cycle':cycle,
                       'plan_sha256':a.base.sha(root/'plan.json'),'protocol_sha256':a.base.sha(root/'PROTOCOL_RU.md'),
                       'registration_sha256':a.base.sha(root/'registration.json'),'code_sha256':hashes,
                       'source_hashes':ds['hashes'],'calibration_manifest_sha256':ds['manifest_sha256'],
                       'by_load':U,'context':plan['forecast_context'],'calibration_episodes':36,'rule':plan['forecast_rule']}
                a.base.write_json(folder/'forecasts.json',value)
            assessment=a.calibration_assessment(rows)
            out={**assessment,'cycle':cycle,'created_utc':('2026-01-01T00:00:17+00:00' if cycle==1 else '2026-01-01T00:01:17+00:00'),
                 'plan_sha256':a.base.sha(root/'plan.json'),'protocol_sha256':a.base.sha(root/'PROTOCOL_RU.md'),
                 'registration_sha256':a.base.sha(root/'registration.json'),'code_sha256':hashes,
                 'calibration_manifest_sha256':ds['manifest_sha256'],'source_hashes':ds['hashes'],'rule':plan['calibration_rule'],
                 'lifecycle_status':'forecast_frozen' if eligible else 'terminal_calibration_ineligible',
                 'forecast_sha256':a.base.sha(folder/'forecasts.json') if eligible else None}
            a.base.write_json(folder/'calibration_outcome.json',out)
            return out
        make_stage(0,'pilot',cal[:3]);make_stage(1,'calibration',cal)
        with patch.object(a,'HERE',root),patch.object(a,'audit_stage_payload',side_effect=payload),patch.object(a,'stage_report',return_value={}),patch.object(a,'common_report',return_value={'audit_passed':True}),patch.object(a,'summarize',side_effect=lambda rows:{'windows':len(rows)}):
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('eligible complete calibration before freeze is explicit pending state',result['status']=='calibration_eligible_pending_freeze')
            receipt(1,True)
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('eligible receipt and U yield forecast-frozen state',result['status']=='forecast_frozen' and result['outcome_recorded'])
            path=data/'cycle01/calibration_outcome.json';out=a.base.load_json(path);out['created_utc']='2026-01-01T00:00:14+00:00';a.base.write_json(path,out)
            rejects('receipt before complete calibration rejected independently',lambda:a.audit_cycle(data,1,'evaluation',plan,hashes,{},{}))
            receipt(1,True)
            qset=make_stage(1,'qualification',qrows)
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('complete qualification before freeze is explicit pending state',result['status']=='qualification_complete_pending_freeze')
            folder=data/'cycle01';qualification={**a.recompute_qualification(qrows,frozen),'created_utc':'2026-01-01T00:00:36+00:00','cycle':1,
                'context':plan['forecast_context'],'rule':plan['qualification_rule'],'plan_sha256':a.base.sha(root/'plan.json'),
                'code_sha256':hashes,'protocol_sha256':a.base.sha(root/'PROTOCOL_RU.md'),'registration_sha256':a.base.sha(root/'registration.json'),
                'forecast_sha256':a.base.sha(folder/'forecasts.json'),'source_hashes':qset['hashes'],'manifest_sha256':qset['manifest_sha256']}
            a.base.write_json(folder/'qualification.json',qualification)
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('frozen separate qualification is explicit state',result['status']=='qualification_frozen')
            make_stage(1,'evaluation',erows)
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('complete evaluation branch contains all three stage reports',result['status']=='evaluation_complete' and len(result['reports'])==3)
            # Replace only the isolated test tree with a terminal first-cycle fixture.
            import shutil
            for child in list(folder.iterdir()):
                if child.name!='calibration':
                    shutil.rmtree(child) if child.is_dir() else child.unlink()
            terminal=deepcopy(cal);terminal[0].update(context_match=False,spent_errors=21,context_mismatch_reasons=['prefix_errors'])
            ds=make_stage(1,'calibration',terminal)
            result=a.audit_cycle(data,1,'evaluation',plan,hashes,{}, {})
            check('valid terminal calibration before receipt remains explicit negative outcome',result['status']=='terminal_calibration_ineligible' and not result['outcome_recorded'])
            receipt(1,False)
            make_stage(2,'calibration',cal)
            audit=a.audit_available(data,'calibration',2,plan,hashes,{})
            check('full audit accepts terminal cycle1 then cycle2 without prior evaluation',audit['summary']['cycle_states']['1']['status']=='terminal_calibration_ineligible' and audit['requested_key']=='cycle02/calibration')
            audit=a.audit_available(data,'all',None,plan,hashes,{})
            check('all-stage audit distinguishes completed raw windows from unstarted stages',audit['summary']['audited_observed_windows']==75 and audit['summary']['stage_status']['cycle01/evaluation']['observed']==0)
            make_stage(2,'calibration',terminal)
            receipt(2,False)
            audit=a.audit_available(data,'all',None,plan,hashes,{})
            check('two terminal calibrated cycles are fully accounted without fake downstream windows',audit['summary']['assigned_lifecycle_fully_accounted'] and audit['summary']['observed_windows']==75 and audit['summary']['unexecuted_conditional_windows']==180)
            badreceipt=data/'cycle02/calibration_outcome.json';badout=a.base.load_json(badreceipt);badout['terminal_calibration']=False;a.base.write_json(badreceipt,badout)
            rejects('inconsistent terminal receipt rejected before final acceptance',lambda:a.audit_available(data,'all',None,plan,hashes,{}))
            a.base.write_json(folder/'forecasts.json',{'forbidden':True})
            rejects('terminal receipt cannot coexist with invented forecast',lambda:a.audit_cycle(data,1,'evaluation',plan,hashes,{},{}))


if __name__=='__main__':
    run()
