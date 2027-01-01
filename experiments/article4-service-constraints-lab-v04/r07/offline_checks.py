"""Deterministic r07 software checks; never starts the service or sends HTTP.

Constructed controller/calibration records and temporary lifecycle files are
software fixtures, not measured windows or observations of the experiment.
"""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import hashlib
import ast
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

import runner
from controller import choose_action, compare_context, update_mask
from runner import (calibration_upper, calibration_issues, history_key,
                    qualification_result, schedule, stage_seed)

HERE = Path(__file__).resolve().parent


def main():
    plan = json.loads((HERE/'plan.json').read_text())
    checks = []

    def check(name, passed, detail=None):
        if not passed:
            raise AssertionError(name)
        checks.append({'name': name, 'passed': True, 'detail': detail})

    def rejected(call):
        try:
            call()
        except (ValueError, FileExistsError):
            return True
        return False

    def context(e=0):
        value = deepcopy(plan['forecast_context'])
        value['prefix_errors'] = e
        return value

    def constructed_row(spec, e=0, X=None):
        observed = context(e)
        matched, reasons = compare_context(plan['forecast_context'], observed)
        return {'id': spec['id'], 'spec': spec, 'action': spec['action'],
                'context_match': matched, 'context_mismatch_reasons': reasons,
                'context_observed': observed, 'spent_errors': e,
                'X': list(raw[spec['action']] if X is None else X)}

    schedules = {(0, 'pilot'): schedule('pilot', plan, 0)}
    for cycle in (1, 2):
        for stage in ('calibration', 'qualification', 'evaluation'):
            schedules[cycle, stage] = schedule(stage, plan, cycle)
    all_specs = [spec for specs in schedules.values() for spec in specs]
    check('complete_fixed_schedule_sizes', [len(v) for v in schedules.values()] == [3,36,18,72,36,18,72],
          '255 planned windows; zero executed by these checks')
    check('globally_unique_window_ids', len({s['id'] for s in all_specs}) == 255
          and all(s['id'].startswith('r07-') for s in all_specs))
    seeds = [stage_seed(stage, plan, cycle) for cycle, stage in schedules]
    check('seven_separate_preassigned_seeds', seeds == list(range(2026121401,2026121408)), seeds)
    check('fixed_40_ops_profile', plan['loads'] == {'reference': 40}
          and plan['operations'] == 200 and plan['prefix_operations'] == 40)
    runner.check_numeric_profile(plan)
    check('fixed_100_ms_numerical_profile', plan['limits'] == {
        'strict':[20,100,100,.75], 'loose':[20,100,100,.75]})
    for label in ('strict','loose'):
        old_profile = deepcopy(plan)
        old_profile['limits'][label][1] = 25
        check(label+'_old_25_ms_profile_rejected', rejected(lambda:runner.check_numeric_profile(old_profile)))
    check('pilot_calibration_qualification_undisturbed',
          all(s['prescribed_delay_s'] == 0 for (c,stage), specs in schedules.items()
              if stage != 'evaluation' for s in specs))
    for cycle in (1, 2):
        histories = defaultdict(list)
        for spec in schedules[cycle, 'evaluation']:
            histories[history_key(spec)].append(spec)
        check(f'cycle{cycle}_twelve_separate_ordered_histories', len(histories) == 12
              and all([s['trajectory_step'] for s in rows] == list(range(1,7)) for rows in histories.values()))
        check(f'cycle{cycle}_fixed_disturbance_schedule',
              all(s['prescribed_delay_s'] == (.4 if cycle == 1 and s['mode'] == 'challenge' and s['trajectory_step'] in (2,3,4) else 0)
                  and s['target_action'] == ('aE' if s['family'] == 'E_more' else 'aS')
                  for s in schedules[cycle, 'evaluation']))
    check('cycle2_separate_shuffle',
          [(s['family'],s['mode'],s['policy']) for s in schedules[1,'evaluation']]
          != [(s['family'],s['mode'],s['policy']) for s in schedules[2,'evaluation']])

    for e in (0,1,7,20):
        check(f'prefix_e_{e}_within_declared_domain', compare_context(plan['forecast_context'], context(e)) == (True, []))
    for name,e in [('negative',-1),('outside',21),('boolean',True),('float',1.0),('string','1'),('missing',None)]:
        check('prefix_domain_rejects_'+name,
              compare_context(plan['forecast_context'], context(e)) == (False, ['prefix_errors']))
    wrong = context(); wrong['rate_ops_s'] = 160
    check('other_fields_still_exact', compare_context(plan['forecast_context'],wrong) == (False,['rate_ops_s']))
    wrong = context(); wrong['initial_ready'] = 1
    check('ordinary_context_types_not_coerced', compare_context(plan['forecast_context'],wrong) == (False,['initial_ready']))
    wrong = context(); wrong['unexpected'] = 0
    check('additional_context_dimensions_rejected', compare_context(plan['forecast_context'],wrong) == (False,['unexpected']))

    raw = {'a0':[0,2,20,0], 'aE':[2,3,40,.05], 'aS':[4,3,60,.08]}
    constructed = [constructed_row(spec, (0,1,7,20)[i%4]) for i,spec in enumerate(schedules[1,'calibration'])]
    forecasts = calibration_upper(constructed, plan)
    expected = {'reference':{'a0':[2,10,100,0], 'aE':[4,10,100,.15], 'aS':[6,10,100,.15]}}
    check('functional_formula_pools_all_actual_prefix_errors', forecasts == expected, forecasts)
    kept = deepcopy(constructed)
    chosen = next(row for row in kept if row['spent_errors'] == 20)
    chosen['X'][0] = 13
    check('U1_uses_post_only_and_keeps_high_e_observation',
          calibration_upper(kept,plan)['reference'][chosen['action']][0] == 15)
    check('incomplete_calibration_not_filtered', rejected(lambda:calibration_upper(constructed[:-1],plan)))
    outside = deepcopy(constructed)
    outside[0] = constructed_row(outside[0]['spec'],21)
    check('one_outside_domain_window_prevents_all_forecasts', rejected(lambda:calibration_upper(outside,plan)))
    issues = calibration_issues(outside, plan)
    check('terminal_context_reason_identifies_actual_window', issues == [{
        'kind':'context_outside_domain', 'episode_id':outside[0]['id'], 'spent_errors':21,
        'context_mismatch_reasons':['prefix_errors']}])
    undefined = deepcopy(constructed); undefined[0]['X'][1] = None
    check('undefined_metric_prevents_freeze', rejected(lambda:calibration_upper(undefined,plan)))
    check('undefined_component_reported_without_replacement',
          calibration_issues(undefined,plan) == [{'kind':'undefined_metric','episode_id':undefined[0]['id'],'components':[1]}])
    forged = deepcopy(outside); forged[0]['context_match'] = True
    check('forged_context_flag_not_a_terminal_scientific_outcome', rejected(lambda:calibration_issues(forged,plan)))

    frozen = {'by_load':forecasts, 'context':plan['forecast_context']}
    qualified = [constructed_row(spec,(0,1,7,20)[i%4]) for i,spec in enumerate(schedules[1,'qualification'])]
    mask = qualification_result(qualified,frozen)['V_qualified']
    check('qualification_accepts_defined_in_domain_positive_e', mask == {'a0':True,'aE':True,'aS':True})
    q20 = deepcopy(qualified)
    for row in q20:
        row.update(constructed_row(row['spec'],20))
    check('forecast_qualification_separate_from_whole_window_qos',
          qualification_result(q20,frozen)['V_qualified'] == mask
          and any(row['spent_errors']+row['X'][0] > 20 for row in q20))
    bad = deepcopy(qualified)
    row = next(row for row in bad if row['action']=='a0'); row['X'][1] = 11
    bad_mask = qualification_result(bad,frozen)['V_qualified']
    check('failed_baseline_qualification_not_refitted', bad_mask == {'a0':False,'aE':True,'aS':True})
    bad = deepcopy(qualified); row = next(row for row in bad if row['action']=='aE')
    row.update(constructed_row(row['spec'],21))
    check('outside_domain_qualification_closes_its_action',
          qualification_result(bad,frozen)['V_qualified'] == {'a0':True,'aE':False,'aS':True})

    U = forecasts['reference']
    def choose(family, m, e=0, policy='readmit'):
        bounds = [20-e,*plan['limits']['strict'][1:]]
        return choose_action(U,bounds,family,plan['scales'],policy=policy,historical_mask=m,
                             expected_context=plan['forecast_context'],observed_context=context(e))
    check('e_20_exhausts_actual_remaining_budget',
          choose('E_more',mask,20)['decision']['action'] == 'a0'
          and choose('E_more',mask,20)['context_match'])
    check('e_21_temporarily_closes_all_effective_bits',
          not any(choose('E_more',mask,21)['V_effective'].values())
          and choose('E_more',mask,21)['decision']['action'] == 'a0')
    for family,target,alternate in [('E_more','aE','aS'),('S_more','aS','aE')]:
        check(f'{family}_qualified_preferred_action', choose(family,mask,7)['decision']['action'] == target)
        X = list(raw[target]); X[3] = .45
        update = update_mask(mask,policy='readmit',action=target,X=X,upper=U[target],context_match=True)
        check(f'{family}_observed_exceedance_within_qos_revokes', X[3]>U[target][3]
              and all(x<=b for x,b in zip(X,[13,*plan['limits']['strict'][1:]]))
              and update['revoked'] and not update['V_after'][target])
        check(f'{family}_next_own_choice_uses_remaining_action', choose(family,update['V_after'],7)['decision']['action'] == alternate)
        later = update_mask(update['V_after'],policy='readmit',action=target,X=raw[target],upper=U[target],context_match=True)
        check(f'{family}_later_success_does_not_readmit', later['V_after'] == update['V_after'])
        stable = update_mask(mask,policy='no_readmit',action=target,X=X,upper=U[target],context_match=True)
        check(f'{family}_no_readmit_also_revokes_within_version', stable == update)
        check(f'{family}_algorithmic_policies_choose_identically_for_identical_input', choose(family,mask,7,policy='no_readmit') == choose(family,mask,7,policy='readmit'))
    equal = update_mask(mask,policy='readmit',action='aE',X=U['aE'],upper=U['aE'],context_match=True)
    check('forecast_equality_does_not_revoke', equal['V_after']==mask and not equal['revoked'])
    outside_update = update_mask(mask,policy='readmit',action='aE',X=[100,100,100,1],upper=U['aE'],context_match=False)
    check('context_mismatch_preserves_historical_mask', outside_update['V_after']==mask)
    check('failed_baseline_not_bypassed', choose('E_more',bad_mask)['decision']['reason']=='baseline_missing')

    boot = '00000000-0000-0000-0000-000000000001'
    identity = {'boot_id':boot,'pid_namespace_inode':100,'pid':9,'start_ticks':1000}
    other = {**identity,'start_ticks':1001}
    m1 = {'stage_instance_id':'00000000-0000-0000-0000-000000000011','process_identity_start':identity}
    m2 = {'stage_instance_id':'00000000-0000-0000-0000-000000000012','process_identity_start':other}
    runner.check_distinct_stage_identities([m1,m2])
    check('numeric_pid_reuse_with_new_birth_identity_is_valid', True)
    check('same_full_process_identity_rejected', rejected(lambda:runner.check_distinct_stage_identities([m1,{**m2,'process_identity_start':identity}])))
    check('stage_uuid_reuse_rejected', rejected(lambda:runner.check_distinct_stage_identities([m1,{**m2,'stage_instance_id':m1['stage_instance_id']}])))
    text = '9 (worker (nested) spaces) '+' '.join(['S']+['0']*18+['12345'])
    check('proc_stat_comm_spaces_do_not_shift_starttime', runner.parse_proc_stat(text)==(9,12345))
    check('incomplete_os_identity_rejected', rejected(lambda:runner.checked_process_identity({'pid':9})))
    own = runner.process_identity(os.getpid())
    check('read_only_os_identity_available', own['pid']==os.getpid() and own['start_ticks']>0,
          'Read only the current software-check process; no service process created')

    life = {}
    events = ('launch_requested','ready','identity_start_recorded','identity_end_recorded','stop_requested','stopped')
    for event,n in zip(events,(1,2,3,8,9,10)):
        life[event+'_ns']=n
        life[event+'_utc']=f'2020-01-01T00:00:{n:02d}+00:00'
    life.update(exitcode=0,alive_after_stop=False)
    full = {**m1,'process_identity_end':identity,'process_start_method':'spawn','process_lifecycle':life,
            'started_utc':'2020-01-01T00:00:00+00:00','finished_utc':'2020-01-01T00:00:11+00:00'}
    erow = {'stage_instance_id':m1['stage_instance_id'],'process_identity':identity,
            'metadata':{'pid':9,'begin_ns':99999999},'server':{'metadata':{'pid':9}},
            'start_ns':4,'mask_update_ns':7,'utc_completed':'2020-01-01T00:00:07+00:00'}
    check('lifecycle_uses_os_birth_not_episode_begin_marker', runner.checked_stage_identity(full,[erow])==identity)
    changed = deepcopy(full); changed['process_identity_end']=other
    check('replaced_process_within_stage_rejected', rejected(lambda:runner.checked_stage_identity(changed,[erow])))
    changed = deepcopy(full); changed['process_lifecycle']['identity_end_recorded_ns']=6
    check('last_window_must_precede_end_identity_read', rejected(lambda:runner.checked_stage_identity(changed,[erow])))

    # Exercise outcome writes and cycle-two gate in a temporary filesystem with
    # an explicitly stubbed raw-data reader. No HTTP, process, or real data used.
    with tempfile.TemporaryDirectory(prefix='r07-offline-lifecycle-') as name:
        tmp = Path(name); source=tmp/'source'; source.mkdir(); data=tmp/'data'
        for filename in runner.SOURCE_NAMES:
            (source/filename).write_text('# deterministic software fixture\n')
        (source/'plan.json').write_text(json.dumps(plan))
        (source/'PROTOCOL_RU.md').write_text('Software test fixture only\n')
        (source/'registration.json').write_text('{}\n')
        caldir=data/'cycle01/calibration'; caldir.mkdir(parents=True)
        calman={**m2,'stage':'calibration','cycle':1,'started_utc':'2020-01-01T00:00:12+00:00',
                'finished_utc':'2020-01-01T00:00:20+00:00'}
        runner.write_json(caldir/'run_manifest.json',calman)
        hashes={f'episode-{i:03d}.json.gz':str(i) for i in range(36)}
        def read_stub(_data,stage,_plan,cycle):
            if stage=='pilot' and cycle==0:
                return [],full,{}
            if stage=='calibration' and cycle==1:
                return outside,calman,hashes
            raise AssertionError('unexpected requested stage '+str((cycle,stage)))
        with patch.object(runner,'HERE',source),patch.object(runner,'verify_stage',side_effect=read_stub):
            outcome=runner.freeze_calibration(data,plan,1)
            path=data/'cycle01/calibration_outcome.json'
            before=path.read_bytes()
            check('terminal_calibration_writes_receipt_without_forecast', outcome['terminal_calibration']
                  and outcome['lifecycle_status']=='terminal_calibration_ineligible'
                  and not outcome['forecast_build_eligible'] and not (data/'cycle01/forecasts.json').exists())
            check('terminal_receipt_recomputes_complete_dataset', runner.verify_calibration_outcome(data,plan,1)==outcome)
            check('terminal_U1_forbids_U2_calibration', rejected(lambda:runner.stage_prerequisites(data,'calibration',plan,2)))
            check('terminal_U1_forbids_admission', rejected(lambda:runner.freeze_admission(data,plan,1)))
            check('terminal_refuses_downstream_forecast_gate', rejected(lambda:runner.verify_forecasts(data,plan,1)))
            check('repeated_freeze_refuses_overwrite', rejected(lambda:runner.freeze_calibration(data,plan,1)) and path.read_bytes()==before)
            (data/'cycle01/forecasts.json').write_text('{}')
            check('terminal_cannot_hide_downstream_artifact', rejected(lambda:runner.verify_calibration_outcome(data,plan,1)))
            (data/'cycle01/forecasts.json').unlink()
        # A separate eligible software fixture tests both immutable outputs.
        gooddir=tmp/'eligible'; goodcal=gooddir/'cycle01/calibration'; goodcal.mkdir(parents=True)
        runner.write_json(goodcal/'run_manifest.json',calman)
        with patch.object(runner,'HERE',source),patch.object(runner,'verify_stage',return_value=(constructed,calman,hashes)):
            outcome=runner.freeze_calibration(gooddir,plan,1)
            check('eligible_calibration_writes_forecast_and_receipt', outcome['forecast_build_eligible']
                  and not outcome['terminal_calibration'] and outcome['forecast_sha256'] is not None)
            check('eligible_forecast_verifies_both_provenance_records', runner.verify_forecasts(gooddir,plan,1)['by_load']==forecasts)

    admission_checks(plan,check,rejected)
    for filename in ('service.py','selector.py','measurement.py'):
        check(filename+'_byte_identical_to_r06', (HERE/filename).read_bytes()==(HERE.parent/'r06'/filename).read_bytes())
    out={'kind':'deterministic_software_checks_not_physical_observations','checks':checks,'count':len(checks),
         'passed':len(checks),'physical_windows_executed':0,
         'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                          for name in ('offline_checks.py','runner.py','controller.py','service.py','measurement.py','selector.py','plan.json')}}
    print(json.dumps(out,ensure_ascii=False,indent=2))


def admission_checks(plan,check,rejected):
    """Constructed records exercise real admission logic; no service exists."""
    tree=ast.parse((HERE/'measurement.py').read_text())
    choice_calls=[node for node in ast.walk(tree) if isinstance(node,ast.Call)
                  and isinstance(node.func,ast.Name) and node.func.id=='choose_action']
    check('selector_input_boundary_has_one_declared_call',len(choice_calls)==1)
    call=choice_calls[0]
    check('selector_receives_no_phase_mode_target_or_delay',
          [ast.unparse(arg) for arg in call.args]==['U','bounds',"spec['family']","plan['scales']"]
          and {kw.arg for kw in call.keywords}=={'policy','historical_mask','expected_context','observed_context','fixed_action'}
          and all(word not in ast.unparse(call) for word in ('trajectory_step','prescribed_delay','target_action','cycle','mode')))
    delayed=[s for s in schedule('evaluation',plan,2) if s['prescribed_delay_s']!=0]
    check('all_U2_histories_are_physically_undisturbed_in_schedule',not delayed)
    check('U2_retains_both_U1_mode_history_labels',
          {s['mode'] for s in schedule('evaluation',plan,2)}=={'nominal','challenge'})

    def context(e=0):
        value=deepcopy(plan['forecast_context']);value['prefix_errors']=e
        return value

    def fixed_rows(stage,cycle):
        values={'a0':[0,2,20,0],'aE':[0,3,40,.05],'aS':[0,3,60,.08]}
        return [{'id':s['id'],'spec':s,'action':s['action'],'spent_errors':0,
                 'context_observed':context(),'context_match':True,'context_mismatch_reasons':[],
                 'X':values[s['action']][:]} for s in schedule(stage,plan,cycle)]

    def eval_rows(cycle,admission,U):
        states={key:deepcopy(entry['V_initial']) for key,entry in admission['histories'].items()}
        previous={key:({'id':entry['previous_own_episode_id'],'mask_update_ns':entry['previous_mask_update_ns']}
                       if entry['previous_own_episode_id'] else None)
                  for key,entry in admission['histories'].items()}
        rows=[]
        for i,spec in enumerate(schedule('evaluation',plan,cycle)):
            key=history_key(spec);before=deepcopy(states[key]);prior=previous[key]
            choice=choose_action(U,[20,100,100,.75],spec['family'],plan['scales'],policy=spec['policy'],
                                 historical_mask=before,expected_context=plan['forecast_context'],observed_context=context())
            action=choice['decision']['action']
            X=[0,5,50,0 if action=='a0' else .05]
            if cycle==1 and spec['mode']=='challenge' and spec['trajectory_step'] in (2,3,4) and action==spec['target_action']:
                X[3]=.45
            if cycle==1 and spec['policy']=='no_readmit' and spec['mode']=='nominal' and spec['family']=='E_more' and spec['trajectory_step']==2:
                X[0]=U[action][0]+1
            if cycle==1 and spec['policy']=='readmit' and spec['mode']=='nominal' and spec['family']=='S_more' and spec['trajectory_step']==2:
                X[1]=None
            update=update_mask(before,policy=spec['policy'],action=action,X=X,upper=U[action],context_match=True)
            start=cycle*100000+i*1000
            row={'id':spec['id'],'spec':spec,'history_key':key,'action':action,'spent_errors':0,
                 'limits':[20,100,100,.75],'decision':choice['decision'],'forecast':deepcopy(U[action]),'X':X,
                 'context_observed':context(),'context_match':True,'context_mismatch_reasons':[],
                 'V_before':before,'V_effective':choice['V_effective'],'V_after':update['V_after'],
                 'mask_update_reason':update['reason'],'mask_revoked':update['revoked'],
                 'mask_before_ns':start+10,'mask_update_ns':start+900,
                 'previous_own_episode_id':prior['id'] if prior else None,
                 'previous_mask_update_ns':prior['mask_update_ns'] if prior else None,
                 'utc_completed':f'2026-01-01T00:{5 if cycle==1 else 11:02d}:30+00:00'}
            rows.append(row);states[key]=deepcopy(update['V_after'])
            previous[key]={'id':row['id'],'mask_update_ns':row['mask_update_ns']}
        return rows,states

    with tempfile.TemporaryDirectory(prefix='r07-offline-admission-') as name:
        root=Path(name);source=root/'source';source.mkdir();data=root/'data';fixtures={}
        for filename in runner.SOURCE_NAMES:
            (source/filename).write_text('# deterministic software fixture only\n')
        runner.write_json(source/'plan.json',plan)
        (source/'PROTOCOL_RU.md').write_text('Synthetic admission test fixture only\n')
        runner.write_json(source/'registration.json',{})

        def stage(stage,cycle,rows,start,finish,final=None):
            base=runner.cycle_directory(data,cycle)
            manifest={'stage':stage,'cycle':cycle,'started_utc':start,'finished_utc':finish,
                      **runner.lineage_fields(data,cycle),
                      'forecast_sha256':runner.sha(base/'forecasts.json') if stage in ('qualification','evaluation') else None,
                      'qualification_sha256':runner.sha(base/'qualification.json') if stage=='evaluation' else None,
                      'admission_sha256':runner.sha(base/'admission.json') if stage=='evaluation' else None}
            if final is not None:manifest['final_historical_masks']=final
            runner.write_json(base/stage/'run_manifest.json',manifest)
            hashes={f'episode-{i:03d}.json.gz':hashlib.sha256((row['id']+' fixture').encode()).hexdigest()
                    for i,row in enumerate(rows)}
            fixtures[(cycle,stage)]=(rows,manifest,hashes)
            return manifest

        def raw_stage(_data,stage,_plan,cycle):
            return deepcopy(fixtures[cycle,stage])

        def instant(minute,second=10):
            return f'2026-01-01T00:{minute:02d}:{second:02d}+00:00'

        with patch.object(runner,'HERE',source),patch.object(runner,'verify_stage',side_effect=raw_stage),\
             patch.object(runner.ServiceProcess,'start',side_effect=AssertionError('offline tests must never start a service')):
            cal1=fixed_rows('calibration',1)
            stage('calibration',1,cal1,instant(1,0),instant(2,0))
            with patch.object(runner,'utc',return_value=instant(2)):
                runner.freeze_calibration(data,plan,1)
            q1rows=fixed_rows('qualification',1)
            stage('qualification',1,q1rows,instant(3,0),instant(4,0))
            with patch.object(runner,'utc',return_value=instant(4)):
                q1=runner.freeze_qualification(data,plan,1)
                runner.write_new_json(data/'cycle01/qualification.json',q1)
            with patch.object(runner,'utc',return_value=instant(4,20)):
                admission1=runner.freeze_admission(data,plan,1)
            check('U1_admission_has_no_parent_and_initializes_all_histories_from_q1',
                  admission1['parent'] is None and admission1['lineage_status']=='initial_version'
                  and all(entry['V_initial']==q1['V_qualified'] and entry['own_terminal_mask'] is None
                          and entry['previous_own_episode_id'] is None for entry in admission1['histories'].values()))
            check('U1_admission_independently_recomputes_at_execution_boundary',runner.verify_admission(data,plan,1)==admission1)
            frozen1=runner.verify_forecasts(data,plan,1)
            erows1,final1=eval_rows(1,admission1,frozen1['by_load']['reference'])
            em1=stage('evaluation',1,erows1,instant(5,0),instant(6,0),final1)
            state1=runner.evaluation_terminal_state(erows1,em1,admission1,frozen1,plan)
            check('parent_terminal_state_reconstructed_for_all_twelve_histories',len(state1)==12)
            for family,target in [('E_more','aE'),('S_more','aS')]:
                for policy in ('readmit','no_readmit'):
                    h=state1[f'{family}|challenge|{policy}']
                    check(f'{family}_{policy}_own_controlled_target_closed',
                          not h['own_terminal_mask'][target]
                          and len(h['parent_numeric_revocation_episode_ids_by_action'][target])==1)
            undefined=state1['S_more|nominal|readmit']
            check('undefined_parent_revocation_is_not_a_numerical_trigger',
                  len(undefined['parent_undefined_revocation_episode_ids_by_action']['aS'])==1
                  and not undefined['parent_numeric_revocation_episode_ids_by_action']['aS'])
            check('algorithmic_policies_keep_their_own_parent_masks',
                  state1['E_more|nominal|readmit']['own_terminal_mask']['aE']
                  and not state1['E_more|nominal|no_readmit']['own_terminal_mask']['aE'])
            old_files={path:runner.sha(path) for path in (data/'cycle01').rglob('*') if path.is_file()}
            cal2=fixed_rows('calibration',2)
            cm2=stage('calibration',2,cal2,instant(7,0),instant(8,0))
            check('U2_calibration_manifest_already_binds_parent_origin',
                  cm2['parent_evaluation_manifest_sha256']==runner.sha(data/'cycle01/evaluation/run_manifest.json')
                  and cm2['parent_admission_sha256']==runner.sha(data/'cycle01/admission.json')
                  and cm2['parent_snapshot_sha256']==hashlib.sha256(json.dumps(
                      runner.parent_version_origin(data,plan)[0],sort_keys=True,separators=(',',':'),
                      ensure_ascii=False).encode('utf-8')).hexdigest())
            with patch.object(runner,'utc',return_value=instant(8)):
                runner.freeze_calibration(data,plan,2)
            parent_fixture=fixtures[1,'evaluation']
            changed_hashes=deepcopy(parent_fixture[2]);changed_hashes['episode-000.json.gz']='f'*64
            fixtures[1,'evaluation']=(parent_fixture[0],parent_fixture[1],changed_hashes)
            changed_lineage=runner.lineage_fields(data,2)
            check('changed_parent_raw_digest_detected_despite_unchanged_two_legacy_links',
                  changed_lineage['parent_evaluation_manifest_sha256']==cm2['parent_evaluation_manifest_sha256']
                  and changed_lineage['parent_admission_sha256']==cm2['parent_admission_sha256']
                  and changed_lineage['parent_snapshot_sha256']!=cm2['parent_snapshot_sha256'])
            check('U2_freeze_provenance_rejects_parent_raw_changed_after_initial_manifest',
                  rejected(lambda:runner.verify_forecasts(data,plan,2)))
            fixtures[1,'evaluation']=parent_fixture
            q2rows=fixed_rows('qualification',2)
            stage('qualification',2,q2rows,instant(9,0),instant(10,0))
            with patch.object(runner,'utc',return_value=instant(10)):
                q2=runner.freeze_qualification(data,plan,2)
                runner.write_new_json(data/'cycle02/qualification.json',q2)
            with patch.object(runner,'utc',return_value=instant(10,20)):
                admission2=runner.freeze_admission(data,plan,2)
            check('U2_admission_reconstructs_complete_version_transition',runner.verify_admission(data,plan,2)==admission2)
            check('parent_receipt_retains_every_episode_hash_and_time',
                  len(admission2['parent']['evaluation_episode_sha256'])==72
                  and len(admission2['parent']['evaluation_episode_times'])==72)
            for family,target in [('E_more','aE'),('S_more','aS')]:
                readmit=admission2['histories'][f'{family}|challenge|readmit']
                capped=admission2['histories'][f'{family}|challenge|no_readmit']
                check(f'{family}_only_readmit_lifts_its_old_cap',
                      readmit['V_initial'][target] and not capped['V_initial'][target]
                      and not readmit['own_terminal_mask'][target] and not capped['own_terminal_mask'][target])
            check('every_U2_initial_mask_obeys_its_own_policy_rule',all(
                  entry['V_initial']==({a:q2['V_qualified'][a] and entry['own_terminal_mask'][a] for a in ('a0','aE','aS')}
                                      if key.endswith('|no_readmit') else q2['V_qualified'])
                  for key,entry in admission2['histories'].items()))
            frozen2=runner.verify_forecasts(data,plan,2)
            erows2,final2=eval_rows(2,admission2,frozen2['by_load']['reference'])
            em2=stage('evaluation',2,erows2,instant(11,0),instant(12,0),final2)
            runner.evaluation_terminal_state(erows2,em2,admission2,frozen2,plan)
            check('first_U2_decision_links_to_last_own_U1_not_a_reset',all(
                  row['previous_own_episode_id']==admission2['histories'][row['history_key']]['previous_own_episode_id']
                  and row['previous_own_episode_id'] is not None for row in erows2 if row['spec']['trajectory_step']==1))
            check('constructed_first_U2_target_choices_expose_readmission_cap',all(
                  row['action']==(row['spec']['target_action'] if row['spec']['policy']=='readmit'
                                  else 'aS' if row['spec']['target_action']=='aE' else 'aE')
                  for row in erows2 if row['spec']['trajectory_step']==1 and row['spec']['mode']=='challenge'
                  and row['spec']['policy'] in ('readmit','no_readmit')))
            check('old_version_files_remain_unchanged_after_new_admission',
                  all(runner.sha(path)==digest for path,digest in old_files.items()))
            path=data/'cycle02/admission.json';original=path.read_bytes()
            check('admission_freeze_is_immutable',rejected(lambda:runner.freeze_admission(data,plan,2)) and path.read_bytes()==original)
            corruptions=[
                ('old_mask',lambda v:v['histories']['E_more|challenge|readmit']['own_terminal_mask'].__setitem__('aE',True)),
                ('parent_episode_link',lambda v:v['histories']['E_more|challenge|readmit'].__setitem__('previous_own_episode_id','foreign-episode')),
                ('new_initial_mask',lambda v:v['histories']['E_more|challenge|no_readmit']['V_initial'].__setitem__('aE',True)),
                ('parent_manifest',lambda v:v['parent'].__setitem__('evaluation_manifest_sha256','0'*64)),
                ('parent_episode_digest',lambda v:v['parent']['evaluation_episode_sha256'].__setitem__('episode-000.json.gz','0'*64)),
                ('current_forecast',lambda v:v.__setitem__('forecast_sha256','0'*64)),
                ('qualification_origin',lambda v:v.__setitem__('qualification_sha256','0'*64)),
                ('version_identity',lambda v:v.__setitem__('forecast_version_id','U1')),
                ('premature_freeze',lambda v:v.__setitem__('created_utc',instant(9,59))),
                ('unknown_field',lambda v:v.__setitem__('unregistered_field',True)),
            ]
            for label,mutate in corruptions:
                value=deepcopy(admission2);mutate(value);runner.write_json(path,value)
                check('corrupted_admission_'+label+'_rejected',rejected(lambda:runner.verify_admission(data,plan,2)))
                path.write_bytes(original)
            broken=deepcopy(erows2);first=next(r for r in broken if r['spec']['trajectory_step']==1)
            first['previous_own_episode_id']=None
            check('U2_own_link_cannot_be_reset_to_none',rejected(lambda:runner.evaluation_terminal_state(broken,em2,admission2,frozen2,plan)))
            broken=deepcopy(erows1);broken[0]['V_after']['aE']=False
            check('forged_parent_terminal_mask_rejected_from_own_updates',
                  rejected(lambda:runner.evaluation_terminal_state(broken,em1,admission1,frozen1,plan)))
            missing=data/'cycle01/admission.json';old=missing.read_bytes();missing.unlink()
            try:
                try:runner.verify_admission(data,plan,2)
                except FileNotFoundError:missing_rejected=True
                else:missing_rejected=False
                check('missing_parent_admission_rejected',missing_rejected)
            finally:missing.write_bytes(old)
            # Only the isolated synthetic q2 fixture is changed, never measured data.
            qpath=data/'cycle02/qualification.json';qbytes=qpath.read_bytes()
            qfixture=fixtures[2,'qualification']
            badq=deepcopy(qfixture[0]);next(r for r in badq if r['action']=='aE')['X'][1]=1000
            fixtures[2,'qualification']=(badq,qfixture[1],qfixture[2])
            with patch.object(runner,'utc',return_value=instant(10)):
                runner.write_json(qpath,runner.freeze_qualification(data,plan,2))
            badfields=runner.admission_fields(data,plan,2)
            check('negative_q2_target_cannot_be_readmitted_by_either_policy',
                  all(not entry['V_initial']['aE'] for entry in badfields['histories'].values()))
            check('changed_q2_invalidates_an_existing_admission',rejected(lambda:runner.verify_admission(data,plan,2)))
            badq=deepcopy(qfixture[0]);next(r for r in badq if r['action']=='a0')['X'][1]=1000
            fixtures[2,'qualification']=(badq,qfixture[1],qfixture[2])
            with patch.object(runner,'utc',return_value=instant(10)):
                runner.write_json(qpath,runner.freeze_qualification(data,plan,2))
            badfields=runner.admission_fields(data,plan,2)
            check('negative_q2_baseline_remains_closed_for_every_history',
                  all(not entry['V_initial']['a0'] for entry in badfields['histories'].values()))
            fixtures[2,'qualification']=qfixture;qpath.write_bytes(qbytes)
            check('unmodified_transition_revalidates_after_synthetic_negative_cases',runner.verify_admission(data,plan,2)==admission2)


if __name__=='__main__':
    main()
