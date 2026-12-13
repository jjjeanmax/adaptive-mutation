"""Deterministic r04 checks; no service, socket, timing, or measured windows.

These constructed inputs test protocol bookkeeping and controller semantics.
They are not observations in the r04 experiment.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

from controller import choose_action, update_mask
from runner import calibration_upper, history_key, qualification_result, schedule, stage_seed

HERE = Path(__file__).resolve().parent


def main():
    plan = json.loads((HERE/"plan.json").read_text())
    checks = []
    def check(name, passed, detail=None):
        if not passed:
            raise AssertionError(name)
        checks.append({"name": name, "passed": True, "detail": detail})

    schedules = {(0,"pilot"): schedule("pilot", plan, 0)}
    for cycle in (1,2):
        for stage in ("calibration","qualification","evaluation"):
            schedules[cycle,stage] = schedule(stage, plan, cycle)
    all_specs = [spec for specs in schedules.values() for spec in specs]
    check("complete_fixed_schedule_sizes", [len(v) for v in schedules.values()]==[3,36,18,72,36,18,72],
          "255 scheduled windows, none executed by these checks")
    check("globally_unique_window_ids", len({s['id'] for s in all_specs})==255)
    seeds=[stage_seed(stage,plan,cycle) for cycle,stage in schedules]
    check("separate_seeds_for_seven_physical_stages", seeds==list(range(2026121313,2026121320)),seeds)
    check("pilot_calibration_qualification_are_undisturbed",
          all(s['prescribed_delay_s']==0 for (c,stage),specs in schedules.items() if stage!='evaluation' for s in specs))
    for cycle in (1,2):
        specs=schedules[cycle,'evaluation']
        histories=defaultdict(list)
        for spec in specs:histories[history_key(spec)].append(spec)
        check(f"cycle{cycle}_twelve_separate_ordered_histories",
              len(histories)==12 and all([s['trajectory_step'] for s in rows]==list(range(1,7))
                                         for rows in histories.values()))
        check(f"cycle{cycle}_disturbance_schedule_is_fixed",
              all(s['prescribed_delay_s']==(.4 if s['mode']=='challenge' and s['trajectory_step'] in (2,3,4) else 0)
                  and s['target_action']==('aE' if s['family']=='E_more' else 'aS') for s in specs))
        check(f"cycle{cycle}_nominal_histories_are_never_disturbed",
              all(s['prescribed_delay_s']==0 for s in specs if s['mode']=='nominal'))
    check("cycle2_schedule_is_a_separate_shuffle",
          [(s['family'],s['mode'],s['policy']) for s in schedules[1,'evaluation']]
          !=[(s['family'],s['mode'],s['policy']) for s in schedules[2,'evaluation']])

    raw={"a0":[0,2,20,0], "aE":[2,3,40,.05], "aS":[4,3,60,.08]}
    constructed=[]
    for spec in schedules[1,'calibration']:
        constructed.append({'spec':spec,'action':spec['action'],'context_match':True,'spent_errors':0,
                            'X':raw[spec['action']]})
    forecasts=calibration_upper(constructed,plan)
    expected={'reference':{'a0':[2,10,100,0],'aE':[4,10,100,.15],'aS':[6,10,100,.15]}}
    check("conservative_functional_profile_formula",forecasts==expected,forecasts)
    broken=[dict(row) for row in constructed];broken[0]['context_match']=False
    try: calibration_upper(broken,plan)
    except ValueError: rejected=True
    else: rejected=False
    check("calibration_context_failure_prevents_freeze",rejected)
    broken=[dict(row) for row in constructed];broken[0]['X']=[0,None,20,0]
    try: calibration_upper(broken,plan)
    except ValueError: rejected=True
    else: rejected=False
    check("undefined_calibration_metric_prevents_freeze",rejected)

    qualified=[]
    for spec in schedules[1,'qualification']:
        qualified.append({'id':spec['id'],'spec':spec,'action':spec['action'],'context_match':True,'spent_errors':0,
                          'X':raw[spec['action']]})
    frozen={'by_load':forecasts}
    mask=qualification_result(qualified,frozen)['V_qualified']
    check("separate_qualification_complete_success",mask=={'a0':True,'aE':True,'aS':True})
    broken=[dict(row) for row in qualified]
    target=next(row for row in broken if row['action']=='a0');target['X']=[0,11,20,0]
    bad_mask=qualification_result(broken,frozen)['V_qualified']
    check("single_failed_qualification_closes_only_its_action",bad_mask=={'a0':False,'aE':True,'aS':True})

    U=forecasts['reference'];limits=plan['limits']['strict'];ctx=plan['forecast_context']
    for family,target,alternate in [('E_more','aE','aS'),('S_more','aS','aE')]:
        choose=lambda m:choose_action(U,limits,family,plan['scales'],policy='monitor',historical_mask=m,
                                      expected_context=ctx,observed_context=ctx)['decision']
        check(f"{family}_qualified_preferred_action",choose(mask)['action']==target)
        X=list(raw[target]);X[3]=.45
        update=update_mask(mask,policy='monitor',action=target,X=X,upper=U[target],context_match=True)
        check(f"{family}_forecast_exceedance_within_qos_revokes",
              X[3]>U[target][3] and all(x<=b for x,b in zip(X,limits))
              and update['revoked'] and not update['V_after'][target])
        check(f"{family}_next_decision_uses_other_eligible_action",choose(update['V_after'])['action']==alternate)
        later=update_mask(update['V_after'],policy='monitor',action=target,X=raw[target],upper=U[target],context_match=True)
        check(f"{family}_success_does_not_readmit",later['V_after']==update['V_after'])
        stable=update_mask(mask,policy='frozen',action=target,X=X,upper=U[target],context_match=True)
        check(f"{family}_frozen_control_retains_original_mask",stable['V_after']==mask)
    equal=update_mask(mask,policy='monitor',action='aE',X=U['aE'],upper=U['aE'],context_match=True)
    check("equality_with_forecast_does_not_revoke",equal['V_after']==mask and not equal['revoked'])
    wrong_ctx=dict(ctx);wrong_ctx['rate_ops_s']=240
    excluded=choose_action(U,limits,'E_more',plan['scales'],policy='monitor',historical_mask=mask,
                           expected_context=ctx,observed_context=wrong_ctx)
    check("observed_context_mismatch_temporarily_blocks_all",not any(excluded['V_effective'].values())
          and excluded['decision']['action']=='a0')
    no_update=update_mask(mask,policy='monitor',action='aE',X=[100,100,100,1],upper=U['aE'],context_match=False)
    check("outside_context_preserves_historical_mask",no_update['V_after']==mask)
    no_base=choose_action(U,limits,'E_more',plan['scales'],policy='monitor',historical_mask=bad_mask,
                         expected_context=ctx,observed_context=ctx)
    check("baseline_failure_is_not_bypassed",no_base['decision']['action']=='a0'
          and no_base['decision']['reason']=='baseline_missing')
    check("selector_still_byte_identical_to_r03",
          (HERE/'selector.py').read_bytes()==(HERE.parent/'r03/selector.py').read_bytes())

    out={'kind':'deterministic_software_checks_not_physical_observations','checks':checks,'count':len(checks),
         'passed':sum(c['passed'] for c in checks),
         'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                          for name in ('offline_checks.py','runner.py','controller.py','selector.py','plan.json')}}
    (HERE/'offline_checks.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'count':len(checks),'passed':out['passed'],'physical_windows_executed':0}))


if __name__=='__main__':main()
