"""Finite premeasurement checks of independent r07 analysis, without a service.

Synthetic decision/domain/lifecycle fixtures are not measurements. Integration
checks stub only raw-stage IO and expensive presentation aggregation; the new
eligibility, receipt, frozen-table and lifecycle logic runs independently.
No runner/controller/measurement/service/selector module is imported.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('r07_independent_audit_for_offline_checks', HERE/'analyze.py')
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


def evaluation_rows(cycle, qualified, admission, prior=None):
    histories = {key: deepcopy(value['V_initial']) for key,value in admission['histories'].items()}
    previous = {}
    if prior:
        for row in prior['rows']['cycle01/evaluation']:
            previous[row['history_key']] = row
    rows=[]
    for i,sp in enumerate(a.expected_schedule('evaluation',plan,cycle)):
        key='|'.join((sp['family'],sp['mode'],sp['policy']))
        before=deepcopy(histories[key]); target=sp['target_action']; alt='aS' if target=='aE' else 'aE'
        e=0
        if sp['policy']=='keep':
            action,reason,baseline='a0','fixed_action',None
        elif not before['a0']:
            action,reason,baseline='a0','baseline_missing','unknown'
        elif before[target]:
            action,reason,baseline=target,'selected','within_forecast_limits'
        elif before[alt]:
            action,reason,baseline=alt,'selected','within_forecast_limits'
        else:
            action,reason,baseline='a0','no_feasible','within_forecast_limits'
        assigned=cycle==1 and sp['mode']=='challenge' and sp['trajectory_step'] in (2,3,4)
        applied=assigned and action==target
        X=[0,5,50,.4 if applied else 0 if action=='a0' else .05]
        numerical=applied
        after=deepcopy(before)
        revoked=sp['policy'] in ('readmit','no_readmit') and numerical and before[action]
        if revoked:
            after[action]=False
        update=('selected_forecast_exceeded' if numerical else 'selected_forecast_not_exceeded') if sp['policy']!='keep' else 'fixed_preservation_no_mask_update'
        old=previous.get(key); ns=cycle*1000000+i*1000
        completed=(datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=60+120*(cycle-1)+i*.5)).isoformat()
        row={**sp,'history_key':key,'spent_errors':e,'limits':[20-e,100,100,.75],
             'V_before':before,'V_effective':deepcopy(before),'V_after':after,
             'context_match':True,'context_mismatch_reasons':[],
             'action':action,'reason':reason,'baseline':baseline,
             'forecast':deepcopy(U['reference'][action]),'X':X,
             'forecast_exceedance_components':[False,False,False,numerical],
             'forecast_exceedance':numerical,'undefined_components':[False]*4,
             'mask_update_reason':update,'mask_revoked':revoked,'quality_violation':False,
             'new_budget_violation':False,'preexisting_budget_violation':False,
             'selected_model_coverage':0 if action=='a0' else .75 if action==target else .5,
             'mask_before_ns':ns+10,'decision_ns':ns+20,'observation_complete_ns':ns+90,
             'mask_update_ns':ns+100,'utc_completed':completed,
             'forecast_version_id':'U'+str(cycle),'admission_sha256':'test-admission-'+str(cycle),
             'previous_own_episode_id':old['id'] if old else None,
             'previous_mask_update_ns':old['mask_update_ns'] if old else None,
             'disturbance':{'assigned':assigned,'applied':applied,'prescribed_delay_s':.4 if assigned else 0,
                            'actual_wait_s':.4 if applied else None,'successful_operations_fully_during_wait':0}}
        rows.append(row);histories[key]=after;previous[key]=row
    return rows, {'final_historical_masks':histories}


def simple_admission(cycle, q, prior=None):
    histories={}
    for key in a.history_keys():
        old=[r for r in prior['rows']['cycle01/evaluation'] if r['history_key']==key] if prior else []
        terminal=deepcopy(old[-1]['V_after']) if old else None
        mask={x:q[x] and terminal[x] for x in a.ACTIONS} if cycle==2 and key.endswith('|no_readmit') else deepcopy(q)
        histories[key]={'V_initial':mask,'own_terminal_mask':terminal}
    return {'cycle':cycle,'forecast_version_id':'U'+str(cycle),'histories':histories}


def basic_and_history_checks():
    a.check_numeric_profile(plan)
    check('fixed numerical profile remains 100 ms',plan['limits']=={'strict':[20,100,100,.75],'loose':[20,100,100,.75]})
    for label in ('strict','loose'):
        wrong=deepcopy(plan);wrong['limits'][label][1]=25
        rejects(label+' silently changed SLO rejected',lambda:a.check_numeric_profile(wrong))
    check('one pilot plus linked versions has 255 scheduled windows',3+sum(len(a.expected_schedule(stage,plan,c)) for c in (1,2) for stage in ('calibration','qualification','evaluation'))==255)
    for stage in a.STAGES:
        for cycle in ((0,) if stage=='pilot' else (1,2)):
            schedule=a.expected_schedule(stage,plan,cycle)
            check('schedule '+stage+' '+str(cycle)+' has unique ids',len({s['id'] for s in schedule})==len(schedule))
            if cycle==2 or stage!='evaluation':
                check('no assigned wait '+stage+' '+str(cycle),all(s['prescribed_delay_s']==0 for s in schedule))
    e1=a.expected_schedule('evaluation',plan,1)
    check('U1 exactly 18 assigned algorithmic wait opportunities',sum(s['prescribed_delay_s']>0 for s in e1)==18)
    check('same twelve history identities across versions',set('|'.join((s['family'],s['mode'],s['policy'])) for s in e1)==set(a.history_keys()))
    observed=deepcopy(plan['forecast_context'])
    for e in (0,1,7,20):
        observed['prefix_errors']=e
        check('declared integer context accepts '+str(e),a.independent_context_match(plan['forecast_context'],observed)==(True,[]))
    for e in (-1,21,40,True,1.0):
        observed['prefix_errors']=e
        check('domain rejects '+repr(e)+' '+type(e).__name__,a.independent_context_match(plan['forecast_context'],observed)==(False,['prefix_errors']))
    observed['prefix_errors']=0
    for field in ('workers','mutation_delay_hook_version'):
        wrong=deepcopy(observed);wrong.pop(field)
        check('missing context '+field+' rejected',not a.independent_context_match(plan['forecast_context'],wrong)[0])
    cal=calibration_rows()
    check('all complete valid calibration cells eligible',a.calibration_assessment(cal)['forecast_build_eligible'])
    check('unchanged numerical envelope',a.recompute_forecasts(cal,plan)==U)
    rejects('incomplete calibration cannot be fitted',lambda:a.recompute_forecasts(cal[:-1],plan))
    wrong=deepcopy(cal);wrong[-1]=deepcopy(wrong[0])
    rejects('duplicate cell cannot replace missing calibration',lambda:a.recompute_forecasts(wrong,plan))
    wrong=deepcopy(cal);wrong[0].update(context_match=False,spent_errors=21,context_mismatch_reasons=['prefix_errors'])
    check('complete out-of-domain calibration terminal',a.calibration_assessment(wrong)['terminal_calibration'])
    rejects('terminal calibration cannot selectively omit a row',lambda:a.recompute_forecasts(wrong,plan),a.ForecastBuildIneligible)
    wrong=deepcopy(cal);wrong[0]['X'][3]=None
    check('undefined calibration separate negative result',a.calibration_assessment(wrong)['eligibility_issues'][0]['kind']=='undefined_metric')
    high=deepcopy(cal);high[0]['X'][0]=160
    check('valid large failures widen U without QoS selection',a.recompute_forecasts(high,plan)['reference'][high[0]['action']][0]==162)
    qrows=qualification_rows()
    check('equality qualifies all six windows',a.recompute_qualification(qrows,frozen)['V_qualified']==initial)
    for kind in ('exceeded','context','undefined'):
        wrong=deepcopy(qrows)
        if kind=='exceeded':wrong[0]['X'][1]=10.0001
        elif kind=='context':wrong[0]['context_match']=False
        else:wrong[0]['X'][3]=None
        q=a.recompute_qualification(wrong,frozen)['V_qualified']
        check('one '+kind+' qualification closes exactly its action',q[wrong[0]['action']] is False and sum(q.values())==2)
    check('zero residual budget prevents active selection',a.independent_decision(U['reference'],[0,100,100,.75],'E_more',plan['scales'],initial)['action']=='a0')
    for policy in ('readmit','no_readmit'):
        after,reason,revoked,_,_=a.independent_update(initial,policy,'aE',[0,5,50,.4],U['reference']['aE'],True)
        check(policy+' revokes its own numeric exceedance',not after['aE'] and revoked and reason=='selected_forecast_exceeded')
        after,reason,revoked,_,_=a.independent_update(initial,policy,'aE',[0,5,50,None],U['reference']['aE'],True)
        check(policy+' revokes undefined selected metric separately',not after['aE'] and revoked and reason=='selected_metric_undefined')
        after,reason,revoked,_,_=a.independent_update(initial,policy,'aE',[0,5,50,.4],U['reference']['aE'],False)
        check(policy+' context mismatch preserves historical mask',after==initial and not revoked)
    adm1=simple_admission(1,initial)
    rows1,manifest1=evaluation_rows(1,initial,adm1)
    trajectories1,final1=a.check_histories(rows1,{'V_qualified':initial},manifest1,frozen,plan,adm1)
    prior={'rows':{'cycle01/evaluation':rows1},'qualified':{'V_qualified':initial},'final_masks':final1}
    adm2=simple_admission(2,initial,prior)
    rows2,manifest2=evaluation_rows(2,initial,adm2,prior)
    trajectories2,final2=a.check_histories(rows2,{'V_qualified':initial},manifest2,frozen,plan,adm2,prior)
    check('four actual U1 numerical revocations in own histories',sum(r['mask_revoked'] for r in rows1)==4)
    check('readmission shadow only 24 U2 readmit choices',sum(r['old_cap_shadow_choice'] is not None for r in rows1+rows2)==24)
    check('no_readmit and keep have no inverse bare-q2 shadow',all(r['old_cap_shadow_choice'] is None for r in rows2 if r['policy']!='readmit'))
    check('U2 challenge is inherited label with no physical waits',all(not r['disturbance']['assigned'] and not r['disturbance']['applied'] for r in rows2))
    check('readmit executes target after admission while control retains cap',all(r['action']==r['target_action'] for r in rows2 if r['policy']=='readmit') and all(r['action']!=r['target_action'] for r in rows2 if r['policy']=='no_readmit' and r['mode']=='challenge'))
    check('all first U2 own links retain U1 predecessor',all(r['version_transition'] and r['previous_own_episode_id'].startswith('r07-c01-') for r in rows2 if r['trajectory_step']==1))
    key='E_more|challenge|readmit'
    old=[r for r in rows1 if r['history_key']==key];new=[r for r in rows2 if r['history_key']==key]
    endpoint=lambda oo,nn,oq=initial,nq=initial,term=final1[key]:a.evaluate_readmission_history(oo,nn,oq,nq,term)
    check('strict complete controlled readmission is positive',endpoint(old,new)['strict_primary_positive'])
    check('late assignments are reported but primary uses first',len(endpoint(old,new)['late_U2_target_selection_episode_ids'])==5)
    for name,change in [
        ('no physically applied wait',lambda rr:rr['disturbance'].update(applied=False,actual_wait_s=None)),
        ('wait shorter than prescription',lambda rr:rr['disturbance'].update(actual_wait_s=.399)),
        ('X4 equality rather than exceedance',lambda rr:rr['X'].__setitem__(3,rr['forecast'][3])),
        ('only another numeric component exceeds',lambda rr:(rr['X'].__setitem__(0,5),rr['X'].__setitem__(3,.1))),
        ('undefined other metric',lambda rr:rr['X'].__setitem__(0,None)),
        ('out-of-context trigger',lambda rr:rr.update(context_match=False)),
        ('undefined revocation classification',lambda rr:rr.update(mask_update_reason='selected_metric_undefined')),
        ('no own numeric revocation',lambda rr:rr.update(mask_revoked=False)),
    ]:
        wrong=deepcopy(old);trigger=next(r for r in wrong if r['mask_revoked']);change(trigger)
        check(name+' cannot be strict positive',not endpoint(wrong,new)['strict_primary_positive'])
    qfalse={**initial,'aE':False};q0false={**initial,'a0':False}
    check('old negative qualification is not runtime readmission',not endpoint(old,new,oq=qfalse)['strict_primary_positive'])
    check('new negative target qualification blocks strict endpoint',not endpoint(old,new,nq=qfalse)['strict_primary_positive'])
    check('new negative baseline qualification blocks strict endpoint',not endpoint(old,new,nq=q0false)['strict_primary_positive'])
    check('old bit never closed is not re-admission',not endpoint(old,new,term=initial)['strict_primary_positive'])
    for name,change in [
        ('first action differs although later target executes',lambda r:r.update(action='aS')),
        ('first context mismatch',lambda r:r.update(context_match=False)),
        ('no same-input mask effect',lambda r:r.update(old_cap_same_input_action_effect=False)),
        ('old cap still admits target',lambda r:r['old_cap_mask'].__setitem__('aE',True)),
    ]:
        wrong=deepcopy(new);change(wrong[0])
        check(name+' cannot become strict positive',not endpoint(old,wrong)['strict_primary_positive'])
    row=deepcopy(new[0]);row['V_before']['aS']=False
    cap,eff,_=a.old_cap_shadow(row,U['reference'],plan,final1[key])
    check('old cap intersects factual current mask and does not restore q2 bit',not cap['aS'])
    row['spent_errors']=20;row['limits']=[0,100,100,.75]
    _,_,choice=a.old_cap_shadow(row,U['reference'],plan,final1[key])
    check('cap shadow retains factual zero residual budget',choice['action']=='a0')
    wrong=deepcopy(rows2);first=next(r for r in wrong if r['trajectory_step']==1)
    first['previous_own_episode_id']='another-policy-history'
    rejects('foreign cross-version predecessor rejected',lambda:a.check_histories(wrong,{'V_qualified':initial},manifest2,frozen,plan,adm2,prior))
    wrong=deepcopy(rows2);first=next(r for r in wrong if r['trajectory_step']==1);first['previous_mask_update_ns']-=1
    rejects('wrong cross-version predecessor time rejected',lambda:a.check_histories(wrong,{'V_qualified':initial},manifest2,frozen,plan,adm2,prior))
    wrong=deepcopy(rows1);row=next(r for r in wrong if r['policy']=='readmit' and r['mode']=='challenge' and r['trajectory_step']==3);row['V_after'][row['target_action']]=True
    rejects('successful same-version observation cannot reopen a bit',lambda:a.check_histories(wrong,{'V_qualified':initial},manifest1,frozen,plan,adm1))
    wrong=deepcopy(rows2);row=next(r for r in wrong if r['policy']=='no_readmit' and r['mode']=='challenge');row['V_before'][row['target_action']]=True
    rejects('control cannot drop its own old cap',lambda:a.check_histories(wrong,{'V_qualified':initial},manifest2,frozen,plan,adm2,prior))
    wrong=deepcopy(rows2);wrong[0]['forecast_version_id']='U1'
    rejects('U2 row with old forecast identity rejected',lambda:a.check_histories(wrong,{'V_qualified':initial},manifest2,frozen,plan,adm2,prior))
    ds=process_dataset();check('compound service process evidence valid',a.audit_process_lifecycle(ds)['identity_unchanged_within_stage'])
    bad=deepcopy(ds);bad['manifest']['process_identity_end']['start_ticks']+=1
    rejects('process replacement inside stage rejected',lambda:a.audit_process_lifecycle(bad))
    bad=deepcopy(ds);bad['manifest']['process_lifecycle']['alive_after_stop']=True
    rejects('unclosed process lifecycle rejected',lambda:a.audit_process_lifecycle(bad))
    later={'manifest':{'started_utc':'2026-01-01T00:02:00+00:00'}}
    complete={'status':'evaluation_complete','terminal_calibration':False,'closed_utc':'2026-01-01T00:01:59+00:00'}
    a.verify_cycle_transition(complete,later);check('complete U1 permits new U2 calibration',True)
    rejects('terminal U1 may not start U2',lambda:a.verify_cycle_transition({**complete,'status':'terminal_calibration_ineligible','terminal_calibration':True},later))
    rejects('U2 calibration cannot start at parent closure time',lambda:a.verify_cycle_transition({**complete,'closed_utc':later['manifest']['started_utc']},later))
    return cal,qrows


def lifecycle_integration_checks(cal,qrows):
    """Only raw-stage loading/reconstruction and presentation aggregation are stubbed.

    All version receipts, parent snapshots, first-own links, shadows, admission
    reconstruction, completion counts and terminal branches run actual audit code.
    """
    from datetime import datetime, timedelta, timezone
    import shutil
    def utc(seconds):
        return (datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=seconds)).isoformat()
    with tempfile.TemporaryDirectory(prefix='r07-audit-offline-') as name:
        root=Path(name);data=root/'data';data.mkdir()
        for fname,content in [('plan.json',json.dumps(plan)),('PROTOCOL_RU.md','synthetic protocol'),('registration.json','{}')]:
            (root/fname).write_text(content)
        hashes={key:hashlib.sha256(key.encode()).hexdigest() for key in a.SOURCE_NAMES}
        fixtures={}
        def make_stage(cycle,stage,rows,prior=None):
            folder=data/('pilot' if stage=='pilot' else f'cycle{cycle:02d}/{stage}');folder.mkdir(parents=True,exist_ok=True)
            offset=(0 if stage=='pilot' else {"calibration":10,"qualification":30,"evaluation":60}[stage]+120*(cycle-1))
            base=data/f'cycle{cycle:02d}'
            version=a.version_metadata(data if cycle==0 else base,cycle,prior)
            meta={**version,'forecast_sha256':a.base.sha(base/'forecasts.json') if stage in ('qualification','evaluation') else None,
                  'qualification_sha256':a.base.sha(base/'qualification.json') if stage=='evaluation' else None,
                  'admission_sha256':a.base.sha(base/'admission.json') if stage=='evaluation' else None}
            manifest={**meta,'started_utc':utc(offset),'finished_utc':utc(offset+(55 if stage=='evaluation' else 5)),
                      'process_identity_start':identity(9,100+offset),
                      'stage_instance_id':f'00000000-0000-4000-8000-{offset+1:012d}'}
            if stage=='evaluation':
                manifest['final_historical_masks']={key:deepcopy([r for r in rows if r['history_key']==key][-1]['V_after']) for key in a.history_keys()}
            a.base.write_json(folder/'run_manifest.json',manifest)
            raw=[]
            for i,r in enumerate(rows):
                r.update(meta)
                r['utc_completed']=utc(offset+1+i*.5) if stage=='evaluation' else utc(offset+4)
                raw.append({**meta,'id':r['id'],'server':{'events':[]},'operations':[],
                    'V_before':deepcopy(r['V_before']) if stage=='evaluation' else a.empty_mask(),
                    'V_after':deepcopy(r['V_after']) if stage=='evaluation' else a.empty_mask(),
                    'history_key':r['history_key'] if stage=='evaluation' else None,
                    'previous_own_episode_id':r['previous_own_episode_id'] if stage=='evaluation' else None,
                    'previous_mask_update_ns':r['previous_mask_update_ns'] if stage=='evaluation' else None,
                    'mask_update_ns':r['mask_update_ns'] if stage=='evaluation' else offset*100000+i,
                    'utc_completed':r['utc_completed']})
            # Synthetic stable episode bytes stand in for the independently audited raw archive.
            episode_hashes={}
            for i,r in enumerate(raw):
                filename=f'episode-{i:03d}.json.gz'
                (folder/filename).write_text(json.dumps(r,sort_keys=True))
                episode_hashes[filename]=a.base.sha(folder/filename)
            dataset={'manifest':manifest,'records':raw,'hashes':episode_hashes,
                     'manifest_sha256':a.base.sha(folder/'run_manifest.json'),'process_run_evidence':{}}
            fixtures[(cycle,stage)]=(dataset,deepcopy(rows))
            return dataset
        def load_stage(path,stage,p,h,c,r):
            return deepcopy(fixtures[(c,stage)][0])
        def reconstruct(dataset,p,f):
            for ds,rs in fixtures.values():
                if ds['manifest_sha256']==dataset['manifest_sha256']:
                    return deepcopy(rs)
            raise AssertionError('missing isolated synthetic stage')
        def freeze_calibration(cycle,prior=None):
            folder=data/f'cycle{cycle:02d}';ds,rows=fixtures[(cycle,'calibration')]
            offset=120*(cycle-1);assessment=a.calibration_assessment(rows)
            common={'cycle':cycle,**a.version_metadata(folder,cycle,prior),
                    'plan_sha256':a.base.sha(root/'plan.json'),'protocol_sha256':a.base.sha(root/'PROTOCOL_RU.md'),
                    'registration_sha256':a.base.sha(root/'registration.json'),'code_sha256':hashes,
                    'source_hashes':ds['hashes'],'calibration_manifest_sha256':ds['manifest_sha256']}
            if assessment['forecast_build_eligible']:
                value={**common,'created_utc':utc(offset+16),'by_load':U,'context':plan['forecast_context'],
                       'calibration_episodes':36,'rule':plan['forecast_rule']}
                a.base.write_json(folder/'forecasts.json',value)
            outcome={**common,**assessment,'created_utc':utc(offset+17),'rule':plan['calibration_rule'],
                     'lifecycle_status':'forecast_frozen' if assessment['forecast_build_eligible'] else 'terminal_calibration_ineligible',
                     'forecast_sha256':a.base.sha(folder/'forecasts.json') if assessment['forecast_build_eligible'] else None}
            a.base.write_json(folder/'calibration_outcome.json',outcome)
        def freeze_qualification(cycle,prior=None):
            folder=data/f'cycle{cycle:02d}';ds,rows=fixtures[(cycle,'qualification')]
            fr=a.base.load_json(folder/'forecasts.json')
            q={**a.recompute_qualification(rows,fr),'cycle':cycle,**a.version_metadata(folder,cycle,prior),
                'created_utc':utc(120*(cycle-1)+36),'context':plan['forecast_context'],'rule':plan['qualification_rule'],
                'plan_sha256':a.base.sha(root/'plan.json'),'code_sha256':hashes,'protocol_sha256':a.base.sha(root/'PROTOCOL_RU.md'),
                'registration_sha256':a.base.sha(root/'registration.json'),'forecast_sha256':a.base.sha(folder/'forecasts.json'),
                'source_hashes':ds['hashes'],'manifest_sha256':ds['manifest_sha256']}
            a.base.write_json(folder/'qualification.json',q)
        def freeze_admission(cycle,prior=None):
            folder=data/f'cycle{cycle:02d}';fr=a.base.load_json(folder/'forecasts.json');q=a.base.load_json(folder/'qualification.json')
            value={**a.expected_admission(folder,plan,hashes,cycle,fr,q,prior),'created_utc':utc(120*(cycle-1)+37)}
            a.base.write_json(folder/'admission.json',value)
            return value
        def version_rows(template,cycle,stage):
            result=deepcopy(template)
            for r,sp in zip(result,a.expected_schedule(stage,plan,cycle)):
                r.update(sp)
                r['X'][3]=0 if sp['action']=='a0' else (.15 if stage=='qualification' else .05)
            return result
        def audit_cycle(cycle,limit='evaluation',prior=None):
            return a.audit_cycle(data,cycle,limit,plan,hashes,{}, {},prior)
        def mutate_file(path,key,value,run,label):
            original=a.base.load_json(path);modified=deepcopy(original);modified[key]=value
            a.base.write_json(path,modified)
            try: rejects(label,run)
            finally: a.base.write_json(path,original)
        with patch.object(a,'HERE',root),patch.object(a,'checked_stage',side_effect=load_stage),patch.object(a,'reconstruct_stage',side_effect=reconstruct),patch.object(a,'common_report',return_value={'audit_passed':True}),patch.object(a,'summarize',side_effect=lambda rows:{'windows':len(rows)}):
            make_stage(0,'pilot',version_rows(cal[:3],0,'pilot'));make_stage(1,'calibration',deepcopy(cal))
            check('eligible calibration is pending until frozen',audit_cycle(1)['status']=='calibration_eligible_pending_freeze')
            freeze_calibration(1)
            check('first forecast freeze independently reconstructed',audit_cycle(1)['status']=='forecast_frozen')
            make_stage(1,'qualification',deepcopy(qrows));freeze_qualification(1)
            check('new qualification alone does not activate evaluation',audit_cycle(1)['status']=='qualification_frozen')
            adm1=freeze_admission(1)
            r1=audit_cycle(1,'admission')
            check('explicit admission stage audited before first evaluation',r1['status']=='admission_frozen' and r1['reports']['cycle01/admission']['windows']==0)
            path=data/'cycle01/admission.json'
            mutate_file(path,'created_utc',utc(35),lambda:audit_cycle(1,'admission'),'admission timestamp before qualification rejected')
            mutate_file(path,'lineage_status','linked_prior_version',lambda:audit_cycle(1,'admission'),'U1 cannot invent a parent lineage')
            rows1,_=evaluation_rows(1,initial,adm1);make_stage(1,'evaluation',rows1)
            prior=audit_cycle(1)
            check('all U1 observations audited before U2',prior['status']=='evaluation_complete' and len(prior['rows']['cycle01/evaluation'])==72)
            make_stage(2,'calibration',version_rows(cal,2,'calibration'),prior)
            freeze_calibration(2,prior)
            make_stage(2,'qualification',version_rows(qrows,2,'qualification'),prior);freeze_qualification(2,prior)
            adm2=freeze_admission(2,prior)
            r2=audit_cycle(2,'admission',prior)
            check('new admission has own terminal links and full parent hashes',r2['admission']['parent']['evaluation_episode_sha256']==prior['datasets']['cycle01/evaluation']['hashes'])
            key='E_more|challenge|no_readmit'
            check('new control initial state retains its own old zero',not adm2['histories'][key]['V_initial']['aE'])
            check('readmit initial q2 can lift old zero',adm2['histories']['E_more|challenge|readmit']['V_initial']['aE'])
            path=data/'cycle02/admission.json'
            changed=deepcopy(adm2['histories']);changed[key]['V_initial']['aE']=True
            mutate_file(path,'histories',changed,lambda:audit_cycle(2,'admission',prior),'admission cannot drop no_readmit own terminal cap')
            changed=deepcopy(adm2['histories']);changed['E_more|challenge|readmit']['previous_own_episode_id']='foreign-history'
            mutate_file(path,'histories',changed,lambda:audit_cycle(2,'admission',prior),'admission cannot cite foreign own predecessor')
            changed=deepcopy(adm2['parent']);changed['evaluation_episode_sha256']['episode-000.json.gz']='f'*64
            mutate_file(path,'parent',changed,lambda:audit_cycle(2,'admission',prior),'admission parent raw hash mutation rejected')
            mutate_file(path,'qualification_sha256',a.base.sha(data/'cycle01/qualification.json'),lambda:audit_cycle(2,'admission',prior),'old qualification cannot substitute for separate new qualification')
            mutate_file(path,'created_utc',utc(155),lambda:audit_cycle(2,'admission',prior),'new activation before qualification freeze rejected')
            mutate_file(data/'cycle02/forecasts.json','parent_admission_sha256','f'*64,lambda:audit_cycle(2,'admission',prior),'forecast with foreign parent admission rejected')
            rows2,_=evaluation_rows(2,initial,adm2,prior);make_stage(2,'evaluation',rows2,prior)
            result=a.audit_available(data,'all',None,plan,hashes,{})
            check('full linked series accounts for exactly 255 windows',result['summary']['assigned_lifecycle_fully_accounted'] and result['summary']['observed_windows']==255 and result['summary']['unexecuted_conditional_windows']==0)
            check('two challenge/readmit strict positives independently reconstructed',result['summary']['version_readmission_outcomes']['strict_primary_positive_histories']==2)
            check('admission receipts add zero physical observations',result['summary']['evaluation_measurements_only']['windows']==144 and len(result['reports'])==9)
            stage=fixtures[(2,'calibration')][0];stored=stage['manifest']['parent_evaluation_manifest_sha256'];stage['manifest']['parent_evaluation_manifest_sha256']='f'*64
            rejects('U2 calibration must already cite parent manifest',lambda:a.audit_available(data,'all',None,plan,hashes,{}));stage['manifest']['parent_evaluation_manifest_sha256']=stored
            parent_ds=fixtures[(1,'evaluation')][0]
            parent_file=data/'cycle01/evaluation/episode-000.json.gz'
            old_bytes=parent_file.read_bytes();old_hash=parent_ds['hashes'][parent_file.name]
            parent_file.write_bytes(old_bytes+b' ')
            parent_ds['hashes'][parent_file.name]=a.base.sha(parent_file)
            rejects('changed old raw archive with unchanged manifest breaks pre-calibration parent snapshot',lambda:a.audit_available(data,'all',None,plan,hashes,{}))
            parent_file.write_bytes(old_bytes);parent_ds['hashes'][parent_file.name]=old_hash
            stage=fixtures[(2,'calibration')][0];stored=stage['manifest']['parent_snapshot_sha256'];stage['manifest']['parent_snapshot_sha256']='f'*64
            rejects('U2 calibration cannot cite only a stale parent snapshot',lambda:a.audit_available(data,'all',None,plan,hashes,{}));stage['manifest']['parent_snapshot_sha256']=stored
            raw=fixtures[(2,'evaluation')][0]['records'][0];stored=raw['admission_sha256'];raw['admission_sha256']='f'*64
            rejects('physical U2 row must cite its actual admission',lambda:a.audit_available(data,'all',None,plan,hashes,{}));raw['admission_sha256']=stored
            # A terminal U2 is scientifically accounted without qualification/admission/evaluation.
            folder=data/'cycle02'
            for child in list(folder.iterdir()):
                if child.name!='calibration':shutil.rmtree(child) if child.is_dir() else child.unlink()
            terminal=version_rows(cal,2,'calibration');terminal[0].update(context_match=False,spent_errors=21,context_mismatch_reasons=['prefix_errors'])
            make_stage(2,'calibration',terminal,prior);freeze_calibration(2,prior)
            result=a.audit_available(data,'all',None,plan,hashes,{})
            check('terminal U2 closes 165 measured and 90 unexecuted windows',result['summary']['assigned_lifecycle_fully_accounted'] and result['summary']['observed_windows']==165 and result['summary']['unexecuted_conditional_windows']==90)
            check('terminal U2 remains negative in fixed denominator two',result['summary']['version_readmission_outcomes']['strict_primary_positive_histories']==0 and result['summary']['version_readmission_outcomes']['primary_outcomes_observed_or_terminal']==2)
            a.base.write_json(folder/'admission.json',{})
            rejects('terminal U2 cannot coexist with an invented admission',lambda:a.audit_available(data,'all',None,plan,hashes,{}));(folder/'admission.json').unlink()
            # First terminal calibration prohibits all U2, even its empty folder.
            shutil.rmtree(data/'cycle02');folder=data/'cycle01'
            for child in list(folder.iterdir()):
                if child.name!='calibration':shutil.rmtree(child) if child.is_dir() else child.unlink()
            terminal=deepcopy(cal);terminal[0]['X'][3]=None
            make_stage(1,'calibration',terminal);freeze_calibration(1)
            result=a.audit_available(data,'all',None,plan,hashes,{})
            check('terminal U1 closes entire series at 39 and 216',result['summary']['assigned_lifecycle_fully_accounted'] and result['summary']['observed_windows']==39 and result['summary']['unexecuted_conditional_windows']==216)
            check('all U2 stages are explicitly conditional-unexecuted',all(result['summary']['stage_status']['cycle02/'+stage]['observed']==0 and result['summary']['stage_status']['cycle02/'+stage]['status']=='not_started_due_to_terminal_parent_calibration' for stage in ('calibration','qualification','evaluation')))
            (data/'cycle02').mkdir()
            rejects('even empty U2 artifact forbidden after terminal U1',lambda:a.audit_available(data,'all',None,plan,hashes,{}))
            (data/'cycle02').rmdir()
            a.base.write_json(folder/'forecasts.json',{'invented':True})
            rejects('terminal first calibration cannot produce a forecast',lambda:a.audit_available(data,'all',None,plan,hashes,{}))


def run():
    cal,qrows=basic_and_history_checks()
    lifecycle_integration_checks(cal,qrows)
    output={'all_passed':True,'checks_passed':len(checks),'physical_service_starts':0,'physical_windows':0,
            'fixtures_are_measurements':False,'imports_execution_modules':False,
            'scope':'Independent fixed schedules, calibration and qualification, immutable version admissions, own parent provenance and predecessor links, within-version revocation, strict first-own readmission endpoint, same-input old-cap shadows, process identity and linked terminal lifecycle checks.',
            'analyzer_sha256':a.base.sha(HERE/'analyze.py'),'plan_sha256':a.base.sha(HERE/'plan.json'),
            'protocol_sha256':a.base.sha(HERE/'PROTOCOL_RU.md'),'checks':checks}
    a.base.write_json(HERE/'offline_audit_checks.json',output)
    print(json.dumps({'all_passed':True,'checks_passed':len(checks),'physical_windows':0}))


if __name__=='__main__':
    run()
