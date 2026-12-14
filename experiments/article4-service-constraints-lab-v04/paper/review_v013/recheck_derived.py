"""Recheck fetched per-episode r07 analysis without executing the service.

This verifies the durable derived records. It does not rerun raw log analysis
or claim a new archive extraction, because the ZIP transport was unavailable.
"""
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[2] / 'r07'
ANALYSIS = BASE / 'analysis_final'
OUT = Path(__file__).resolve().parent / 'derived_recheck.json'

def load(p):
    return json.loads(p.read_text())

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

checks = []
def check(name, value):
    assert value, name
    checks.append(name)

stored_verification = load(BASE / 'archive_verification.json')
for x in stored_verification['checks']:
    check('saved_analysis_hash:' + x['path'], digest(ANALYSIS / x['path']) == x['sha256'])

stages = {}
for p in ANALYSIS.rglob('episodes.json'):
    stages[p.parent.relative_to(ANALYSIS).as_posix()] = load(p)
all_rows = [r for rows in stages.values() for r in rows]
evaluation = [r for name, rows in stages.items() if name.endswith('/evaluation') for r in rows]
check('255 measured windows', len(all_rows) == 255)
check('144 evaluation windows', len(evaluation) == 144)
check('255 unique ids', len({r['id'] for r in all_rows}) == 255)
check('all derived records valid', all(r['valid_data'] and not r['validation_errors'] for r in all_rows))
check('all contexts match', all(r['context_match'] for r in all_rows))
check('no undefined metrics', all(not any(r['undefined_components']) for r in all_rows))
check('actual e=0 throughout', all(r['spent_errors'] == 0 for r in all_rows))

# Recompute quality and forecast comparisons from numbers, rather than flags.
for r in all_rows:
    X, limits = r['X'], r['limits']
    actual_quality = [r['total_errors'] > r['error_budget_total'], X[1] > limits[1], X[2] > limits[2], X[3] > limits[3]]
    check('quality flags:' + r['id'], actual_quality == r['quality_violation_components'] and any(actual_quality) == r['quality_violation'])
    if r['forecast'] is not None:
        comparison = [v > bound for v, bound in zip(X, r['forecast'])]
        check('forecast flags:' + r['id'], comparison == r['forecast_exceedance_components'] and any(comparison) == r['forecast_exceedance'])
check('zero quality violations all stages', not any(r['quality_violation'] for r in all_rows))
check('five evaluation forecast exceedances', sum(r['forecast_exceedance'] for r in evaluation) == 5)
check('four evaluation revocations', sum(r['mask_revoked'] for r in evaluation) == 4)

# Qualification windows are separate from calibration and evaluation.
qualification = {}
for c in (1, 2):
    cname = f'cycle{c:02d}'
    cal, qual, ev = [stages[f'{cname}/{stage}'] for stage in ['calibration', 'qualification', 'evaluation']]
    check(f'{cname} assigned counts', (len(cal), len(qual), len(ev)) == (36, 18, 72))
    summaries = [load(ANALYSIS / cname / stage / 'summary.json') for stage in ['calibration', 'qualification', 'evaluation']]
    for left, right in zip(summaries, summaries[1:]):
        check(f'{cname} chronological:{left["stage"]}', datetime.fromisoformat(left['finished_utc']) < datetime.fromisoformat(right['started_utc']))
    qualification[c] = {}
    for action in ('a0', 'aE', 'aS'):
        q = [r for r in qual if r['action'] == action]
        qualification[c][action] = len(q) == 6 and all(r['context_match'] and not any(r['undefined_components']) and not r['forecast_exceedance'] for r in q)
        check(f'{cname} six passed qualification:{action}', qualification[c][action])
    check(f'{cname} qualified mask agrees', qualification[c] == load(ANALYSIS / cname / 'admission/summary.json')['V_qualified'])

history = defaultdict(list)
for r in evaluation:
    history[(r['cycle'], r['history_key'])].append(r)
for k, rows in history.items():
    rows.sort(key=lambda r:r['trajectory_step'])
    check(f'ordered six steps:{k}', [r['trajectory_step'] for r in rows] == list(range(1,7)))
    for previous, current in zip(rows, rows[1:]):
        check(f'own predecessor:{current["id"]}', current['previous_own_episode_id'] == previous['id'])
        check(f'mask continuation:{current["id"]}', current['V_before'] == previous['V_after'])
        check(f'no reopening within version:{current["id"]}', all(not current['V_after'][a] or current['V_before'][a] for a in ('a0','aE','aS')))

new_readmit = [r for r in evaluation if r['cycle'] == 2 and r['policy'] == 'readmit']
old_cap_effects = [r for r in new_readmit if r['action'] != r['old_cap_shadow_action']]
check('24 new readmit decisions', len(new_readmit) == 24)
check('12 changed by removing old cap', len(old_cap_effects) == 12)
primary = []
for family, target in [('E_more','aE'), ('S_more','aS')]:
    hkey = f'{family}|challenge|readmit'
    old, new = history[(1,hkey)], history[(2,hkey)]
    trigger = [r for r in old if r['action'] == target and r['disturbance']['applied'] and all(x is not None for x in r['X']) and r['X'][3] > r['forecast'][3] and r['mask_revoked']]
    check(f'exact own controlled trigger:{hkey}', len(trigger) == 1)
    t, first = trigger[0], new[0]
    check(f'own initial target qualified:{hkey}', old[0]['V_before'][target])
    check(f'old target remains revoked:{hkey}', not old[-1]['V_after'][target])
    check(f'new target and baseline qualified:{hkey}', qualification[2][target] and qualification[2]['a0'])
    check(f'own old final predecessor:{hkey}', first['previous_own_episode_id'] == old[-1]['id'])
    check(f'new first own target physically selected:{hkey}', first['action'] == target and first['V_effective'][target] and first['context_match'])
    check(f'old cap excludes target and changes action:{hkey}', not first['old_cap_effective_mask'][target] and first['action'] != first['old_cap_shadow_action'])
    check(f'old mask still fixed:{hkey}', first['old_cap_mask'] == old[-1]['V_after'])
    check(f'one bit reopened:{hkey}', sum(first['V_before'][a] and not old[-1]['V_after'][a] for a in ('a0','aE','aS')) == 1)
    primary.append({'history':hkey,'trigger':t['id'],'trigger_X4':t['X'][3],'trigger_U4':t['forecast'][3],
                    'wait_s':t['disturbance']['actual_wait_s'],'first_own_U2':first['id'],
                    'physical_action':first['action'],'old_cap_action':first['old_cap_shadow_action'],
                    'new_readiness_s':first['X'][3],'old_final_episode':old[-1]['id']})

rows_by_policy = []
for cycle in (1,2):
    for policy in ('readmit','no_readmit','keep'):
        rr=[r for r in evaluation if r['cycle']==cycle and r['policy']==policy]
        rows_by_policy.append({'cycle':cycle,'policy':policy,'windows':len(rr),
            'successful':sum(r['successful_operations'] for r in rr),'planned':sum(r['planned_operations'] for r in rr),
            'errors':sum(r['total_errors'] for r in rr),'exceedances':sum(r['forecast_exceedance'] for r in rr),
            'revocations':sum(r['mask_revoked'] for r in rr),'quality_violations':sum(r['quality_violation'] for r in rr),
            'actions':dict(Counter(r['action'] for r in rr)),
            'model_coverages':dict(Counter(str(r['selected_model_coverage']) for r in rr))})

manifest=load(BASE/'evidence_manifest.json')
report={
 'verification_basis':'Recount of durable per-episode analysis JSON from Git, with exact blob SHA and saved analysis SHA256 verification; no raw ZIP replay in this session.',
 'source_commit':'88a6820041ee99d7b57f4459a1cc6585d1117344',
 'passed_checks':len(checks),'analysis_core_files_matching_saved_sha256':33,
 'raw_archive_refetched':False,'raw_archive_reanalyzed_here':False,
 'previous_archive_verification':{k:v for k,v in stored_verification.items() if k!='checks'},
 'windows':len(all_rows),'evaluation_windows':len(evaluation),
 'overall_successful_operations':sum(r['successful_operations'] for r in all_rows),
 'overall_planned_operations':sum(r['planned_operations'] for r in all_rows),
 'evaluation_successful_operations':sum(r['successful_operations'] for r in evaluation),
 'evaluation_planned_operations':sum(r['planned_operations'] for r in evaluation),
 'overall_errors':sum(r['total_errors'] for r in all_rows),
 'evaluation_errors':sum(r['total_errors'] for r in evaluation),
 'quality_violations':sum(r['quality_violation'] for r in all_rows),
 'evaluation_forecast_exceedances':sum(r['forecast_exceedance'] for r in evaluation),
 'evaluation_revocations':sum(r['mask_revoked'] for r in evaluation),
 'strict_primary_positive_histories':len(primary),'strict_primary_planned_histories':2,
 'old_cap_action_effects_U2_readmit':len(old_cap_effects),'U2_readmit_decisions':len(new_readmit),
 'primary_chains':primary,'by_cycle_and_policy':rows_by_policy,
 'evaluation_mutations':sum(r['action']!='a0' for r in evaluation),
 'evaluation_retentions':sum(r['action']=='a0' for r in evaluation),
 'evaluation_old_information_failure_when_affected':sum(r['expected_old_information_invalid'] and not r['old_success'] for r in evaluation),
 'evaluation_old_information_success_when_unaffected':sum(not r['expected_old_information_invalid'] and r['old_success'] for r in evaluation),
 'evaluation_refresh_successes':sum(r['new_success'] for r in evaluation),
 'actual_e_values':dict(Counter(str(r['spent_errors']) for r in all_rows)),
 'warnings':['The previous archive verification is a preserved source record, not a new archive execution.',
             'The two primary histories share one execution environment and are not independent replications.',
             'No physical performance counterfactual is available for old-cap shadow decisions.']
}
OUT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(report,ensure_ascii=False,indent=2))
