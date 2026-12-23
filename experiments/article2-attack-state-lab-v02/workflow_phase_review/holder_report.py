"""Owner-side /7 to /10 aggregate. No network, captures, task IDs or individual timestamps in the output."""
import argparse
import json
from pathlib import Path
import re
import sys

from .external_gate import JOINT_PROFILES, INCIDENT_PROFILES, OPERATION_PROFILE, prepare, score
from .evaluate import PHASES, anchored, natural, parse, pinned, require


def counts(row):
    return {k: row[k] for k in ('known_phase_ticks','receipts_known','current_correct_count_bounds',
                                'truth_exclusion_count_bounds')}


def aggregate(report):
    """Allowlist counts only. No raw reason strings (which can include owner identifiers)."""
    require(report.get('plan_profile') in JOINT_PROFILES,'expected a joint report')
    result = dict(profile=report['plan_profile'],status=report['status'],
                  independent_incidents_declared=report['represented_incidents'],
                  ordinary_groups=report['represented_control_groups'],
                  known=report['known_phase_ticks'],unknown=report['unknown_phase_ticks'],
                  missing_conditions=len(report['missing']),
                  failed_endpoints=len(report['failed_observed_endpoints']),
                  indeterminate_endpoints=len(report['endpoints_indeterminate_due_to_missing_receipts']),
                  phases={p:counts(dict(report['per_phase'][p]['combined'],
                                        known_phase_ticks=report['per_phase'][p]['known_phase_ticks']))
                          for p in PHASES})
    if report['plan_profile'] in INCIDENT_PROFILES:
        group = report['group_audit']
        fields = ('incident_groups', 'control_groups', 'incident_phase_cells', 'ordinary_cells',
                  'same_scope_cells', 'transition_groups', 'unknown_phase_ticks', 'failed_cells',
                  'unresolved_cells', 'missing_cells')
        if report['plan_profile']==OPERATION_PROFILE:
            fields += ('same_use_cells',)
        require(all(natural(group.get(field)) for field in fields), 'invalid anonymous cell counts')
        result['group_audit'] = {field: group[field] for field in fields}
    if report.get('matched_risk'):
        routine = report['matched_risk']['matched_q0']
        use = routine['same_secondary_use']
        result['ordinary_same_file'] = counts(routine['all'])
        result['ordinary_same_use'] = {p:counts(use['ordinary_by_phase'][p]) for p in ('q3','q5')}
        result['guaranteed_pairs'] = {p:use['guaranteed_disjoint_matches'][p] for p in ('q3','q5')}
        if report['plan_profile'] in INCIDENT_PROFILES:
            units = use['common_support_units']
            fields = ('tasks','operations','snapshots')
            require(all(natural(units[p][k]) for p in ('q0','q3','q5') for k in fields),
                    'invalid support counts')
            result['common_support_units'] = {p:{k:units[p][k] for k in fields} for p in ('q0','q3','q5')}
    if report['plan_profile']==OPERATION_PROFILE and report.get('operation_validation'):
        operation = report['operation_validation']
        fields = ('known_units','registered_versions','labelled_versions','group_phase_cells',
                  'work_disagreements','version_expired_by_delivery')
        require(all(natural(operation.get(k)) for k in fields),'invalid operation totals')
        def compact(cell):
            keys = ('units','receipts_known','missing_predictions','wrong_singletons')
            bounds = ('current_correct_count_bounds','truth_exclusion_count_bounds')
            require(all(natural(cell.get(k)) for k in keys)
                    and all(type(cell.get(k)) is list and len(cell[k])==2 and all(map(natural,cell[k]))
                            for k in bounds),'invalid operation cell')
            return {k:cell[k] for k in (*keys,*bounds)}
        pairs = {p:operation['guaranteed_pairs'][p] for p in ('q3','q5')}
        require(all(map(natural,pairs.values())),'invalid operation matches')
        result['operation_validation'] = dict(
            {k:operation[k] for k in fields}, guaranteed_pairs=pairs,
            per_phase={p:compact(operation['per_phase'][p]) for p in PHASES},
            ordinary_same_use={p:compact(operation['ordinary_same_use'][p]) for p in pairs})
    if report.get('incident_transitions'):
        events = report['incident_transitions']['all']
        result['transitions'] = dict(n=events['transitions'],confirmed=events['combined']['confirmed'])
    return result


def check(root, method, seals):
    root = Path(root).resolve(strict=True)
    require(re.fullmatch(r'[0-9a-f]{40}',method) is not None, 'expected method revision')
    require(len(seals)==6 and all(re.fullmatch(r'[0-9a-f]{64}',s) for s in seals),'missing seals')
    plan = prepare(parse(pinned(anchored(root,'external_plan.json'),seals[0])))
    require(plan['profile'] in JOINT_PROFILES and plan['method_commit']==method,'unregistered method')
    report = score(root,*seals)
    if report.get('status') == 'not_evaluable' and report.get('known_phase_ticks') is None:
        return dict(status='not_evaluable', invalid_submission=True)
    return aggregate(report)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('--method',required=True)
    names = ('plan','manifest','attestation','predictions','receiver','primary-records')
    for name in names:
        parser.add_argument('--'+name+'-sha256',required=True)
    args = parser.parse_args()
    try:
        summary = check(args.folder,args.method,[getattr(args,n.replace('-','_')+'_sha256') for n in names])
    except (ValueError,TypeError,KeyError,IndexError,OSError,AttributeError,OverflowError):
        print(json.dumps(dict(status='not_evaluable',invalid_submission=True)))
        sys.exit(2)
    print(json.dumps(summary,indent=2,allow_nan=False))
