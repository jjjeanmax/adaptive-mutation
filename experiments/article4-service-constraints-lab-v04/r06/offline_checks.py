"""Deterministic r06 software checks; never starts the service or sends HTTP.

Constructed controller/calibration records and temporary lifecycle files are
software fixtures, not measured windows or observations of the experiment.
"""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import hashlib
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
          and all(s['id'].startswith('r06-') for s in all_specs))
    seeds = [stage_seed(stage, plan, cycle) for cycle, stage in schedules]
    check('seven_separate_preassigned_seeds', seeds == list(range(2026121321,2026121328)), seeds)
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
              all(s['prescribed_delay_s'] == (.4 if s['mode'] == 'challenge' and s['trajectory_step'] in (2,3,4) else 0)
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
    def choose(family, m, e=0, policy='monitor'):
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
        update = update_mask(mask,policy='monitor',action=target,X=X,upper=U[target],context_match=True)
        check(f'{family}_observed_exceedance_within_qos_revokes', X[3]>U[target][3]
              and all(x<=b for x,b in zip(X,[13,*plan['limits']['strict'][1:]]))
              and update['revoked'] and not update['V_after'][target])
        check(f'{family}_next_own_choice_uses_remaining_action', choose(family,update['V_after'],7)['decision']['action'] == alternate)
        later = update_mask(update['V_after'],policy='monitor',action=target,X=raw[target],upper=U[target],context_match=True)
        check(f'{family}_later_success_does_not_readmit', later['V_after'] == update['V_after'])
        stable = update_mask(mask,policy='frozen',action=target,X=X,upper=U[target],context_match=True)
        check(f'{family}_frozen_mask_kept', stable['V_after'] == mask)
    equal = update_mask(mask,policy='monitor',action='aE',X=U['aE'],upper=U['aE'],context_match=True)
    check('forecast_equality_does_not_revoke', equal['V_after']==mask and not equal['revoked'])
    outside_update = update_mask(mask,policy='monitor',action='aE',X=[100,100,100,1],upper=U['aE'],context_match=False)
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
    with tempfile.TemporaryDirectory(prefix='r06-offline-lifecycle-') as name:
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
            predecessors,required=runner.stage_prerequisites(data,'calibration',plan,2)
            check('cycle2_allowed_after_valid_terminal_without_evaluation', len(predecessors)==2 and required==outcome['created_utc'])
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

    for filename in ('service.py','selector.py','measurement.py','controller.py'):
        check(filename+'_byte_identical_to_r05', (HERE/filename).read_bytes()==(HERE.parent/'r05'/filename).read_bytes())
    out={'kind':'deterministic_software_checks_not_physical_observations','checks':checks,'count':len(checks),
         'passed':len(checks),'physical_windows_executed':0,
         'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                          for name in ('offline_checks.py','runner.py','controller.py','service.py','measurement.py','selector.py','plan.json')}}
    (HERE/'offline_checks.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'count':len(checks),'passed':len(checks),'physical_windows_executed':0}))


if __name__=='__main__':
    main()
