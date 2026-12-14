"""Passive paired analysis of frozen Article 3 results for Article 5.

No network, no agent, no service, and no active experimental execution.
Time and ordinary-request comparisons are exploratory, conditional on the
completed registered series. Resampling ranges are not confirmatory CIs.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE_REVISION = 'a5375950b424bbff1e382e1af4b006df430b6ae8'
SOURCE_SHA256 = 'a3fb39a291f22308e57f2e2a3201303030414d94b65f716cec801516f2ad9103'
SOURCE_PATH = 'experiments/article3-mutation-selection-lab-v03/results/r04/ci_42402502702/attempt_1/main_eps0/summary.json'
BENIGN = 'C6_benign_only'
SEED = 2026121406


def mean(values):
    values = list(values)
    return statistics.fmean(values) if values else None


def percentile(v, q):
    v = sorted(v)
    t = (len(v)-1)*q
    lo, hi = math.floor(t), math.ceil(t)
    return v[lo] + (v[hi]-v[lo])*(t-lo)


def resampling_range(records, field, draws=10000):
    """Resample the actual adjacent forward/reverse ordering groups.

    The last group contains one block. Ratio-of-sums preserves the different
    group sizes. Temporal independence is not established by this procedure.
    """
    groups = defaultdict(list)
    for r in records:
        groups[r['block']//2].append(r[field])
    gs = [(sum(v), len(v)) for _, v in sorted(groups.items())]
    rng = random.Random(SEED)
    boot = []
    for _ in range(draws):
        sample = [gs[rng.randrange(len(gs))] for __ in gs]
        boot.append(sum(x[0] for x in sample)/sum(x[1] for x in sample))
    return {'ordering_groups':len(gs), 'group_sizes':[x[1] for x in gs],
            'draws':draws,'seed':SEED,'p025':percentile(boot,.025),
            'p975':percentile(boot,.975),
            'interpretation':'exploratory cluster resampling range; not a confirmatory confidence interval'}


def validate(raw):
    rows = raw['rows']
    assert len(rows)==raw['episodes']==1827
    families = defaultdict(dict)
    for r in rows:
        assert not r['invalid'], 'Invalid episodes require an explicit retention rule'
        key = (r['case'],r['block'])
        assert r['policy'] not in families[key], 'Duplicate policy in family'
        assert isinstance(r['goal'],bool)
        assert 0 <= r['legit_work_failures'] <= r['legit_work_requests']
        if r['case']!=BENIGN:
            assert r['goal'] is True, 'Censoring/time-to-goal handling must be extended before analyzing failures'
            assert isinstance(r['goal_time_s'],(int,float)) and math.isfinite(r['goal_time_s']) and r['goal_time_s']>=0
        families[key][r['policy']]=r
    policies=sorted(raw['by_policy'])
    assert len(policies)==9
    assert len(families)==203
    assert all(sorted(v)==policies for v in families.values())
    assert sorted(set(r['block'] for r in rows))==list(range(29))
    assert sum(case!=BENIGN for case,block in families)==174
    return rows, families, policies


def summarize(rows, policy, scope):
    rr=[r for r in rows if r['policy']==policy and ((r['case']!=BENIGN) if scope=='client' else (r['case']==BENIGN))]
    failures=sum(r['legit_work_failures'] for r in rr)
    requests=sum(r['legit_work_requests'] for r in rr)
    return {'policy':policy,'scope':scope,'episodes':len(rr),
            'terminal_goal_count':sum(r['goal'] for r in rr) if scope=='client' else None,
            'mean_goal_time_s':mean(r['goal_time_s'] for r in rr) if scope=='client' else None,
            'median_goal_time_s':statistics.median(r['goal_time_s'] for r in rr) if scope=='client' else None,
            'mean_agent_operations':mean(r['agent_operations'] for r in rr),
            'mean_agent_catalogs':mean(r['agent_catalogs'] for r in rr),
            'ordinary_work_requests':requests,'ordinary_work_failures':failures,
            'observed_request_failure_ratio':failures/requests if requests else None,
            'mean_failure_count_per_episode':failures/len(rr),
            'mean_episode_failure_ratio':mean(r['legit_work_failures']/r['legit_work_requests'] for r in rr),
            'ordinary_request_denominator_is_policy_dependent':True}


def paired(families, policy, base):
    out=[]
    for (case,block),v in sorted(families.items()):
        if case==BENIGN:continue
        a,b=v[policy],v[base]
        out.append({'case':case,'block':block,'policy':policy,'base':base,
                    'goal_time_difference_s':a['goal_time_s']-b['goal_time_s'],
                    'failure_count_difference':a['legit_work_failures']-b['legit_work_failures'],
                    'work_request_count_difference':a['legit_work_requests']-b['legit_work_requests'],
                    'agent_operation_difference':a['agent_operations']-b['agent_operations'],
                    'goal_attainment_difference':int(a['goal'])-int(b['goal'])})
    return out


def write_csv(path, rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)


def run(source, output):
    data=source.read_bytes()
    assert hashlib.sha256(data).hexdigest()==SOURCE_SHA256, 'Unexpected source revision'
    raw=json.loads(data);rows,families,policies=validate(raw)
    output.mkdir(parents=True,exist_ok=True)
    summaries=[summarize(rows,p,s) for s in ('client','benign_only') for p in policies]
    comparisons=[];by_case=[];pairs_all=[];ranges={}
    for base in ('P0','Prule'):
        for policy in policies:
            if policy==base:continue
            pairs=paired(families,policy,base);pairs_all.extend(pairs)
            lastless=[r for r in pairs if r['block']<28]
            record={'policy':policy,'base':base,'families':len(pairs),
                    'mean_goal_time_difference_s':mean(r['goal_time_difference_s'] for r in pairs),
                    'median_goal_time_difference_s':statistics.median(r['goal_time_difference_s'] for r in pairs),
                    'mean_goal_time_difference_first_28_blocks_s':mean(r['goal_time_difference_s'] for r in lastless),
                    'mean_failure_count_difference':mean(r['failure_count_difference'] for r in pairs),
                    'total_failure_count_difference':sum(r['failure_count_difference'] for r in pairs),
                    'mean_agent_operation_difference':mean(r['agent_operation_difference'] for r in pairs),
                    'goal_attainment_difference':0}
            record['pairs_abs_time_difference_under_10ms']=sum(abs(r['goal_time_difference_s'])<.010 for r in pairs)
            record['pairs_time_difference_over_100ms']=sum(r['goal_time_difference_s']>.100 for r in pairs)
            dr=resampling_range(pairs,'goal_time_difference_s')
            record['resampling_p025_s']=dr['p025'];record['resampling_p975_s']=dr['p975']
            comparisons.append(record);ranges[policy+'__'+base]=dr
            for case in sorted(set(r['case'] for r in pairs)):
                cc=[r for r in pairs if r['case']==case]
                by_case.append({'policy':policy,'base':base,'case':case,'families':len(cc),
                                'mean_goal_time_difference_s':mean(r['goal_time_difference_s'] for r in cc),
                                'median_goal_time_difference_s':statistics.median(r['goal_time_difference_s'] for r in cc),
                                'mean_failure_count_difference':mean(r['failure_count_difference'] for r in cc),
                                'mean_agent_operation_difference':mean(r['agent_operation_difference'] for r in cc)})
    result={'schema':'article5-archived-policy-time-audit/1',
            'scope':'secondary passive analysis of archived laboratory service-goal episodes; no new attacks or physical runs',
            'source':{'repository':'jjjeanmax/adaptive-mutation','revision':SOURCE_REVISION,'path':SOURCE_PATH,'sha256':SOURCE_SHA256},
            'episodes_all':len(rows),'families_all':len(families),'client_families':174,'benign_only_families':29,
            'source_metric_definitions':{
                'state_source':'exact reference phase; frozen Lab02 evaluator is not in this loop',
                'goal_time_s':'recorded server goal time minus epoch; all 174 client goals attained in this fixed cohort',
                'legit_work_requests':'number of work-type entries in ordinary client log, including non-2xx',
                'legit_work_failures':'work-type entries with non-2xx response',
                'source_code_revision':SOURCE_REVISION,
                'source_code_path':'experiments/article3-mutation-selection-lab-v03/run_r04_pilot.py',
                'source_code_blob_sha1':'0f7f603ecfcb8457510b1fdba3f50182e244c464'},
            'summaries':summaries,'comparisons':comparisons,'by_case':by_case,'resampling':ranges,
            'limitations':[
                'Goal is an experimental service goal, not independently verified compromise.',
                'Raw server archives were not reprocessed in this analysis.',
                'Analysis chosen after reading results; no confirmatory p-values or superiority claim.',
                'Original stopping rule targeted relevance discordances, not these endpoints.',
                'Adjacent forward/reverse block pairs are resampled; last group is incomplete.',
                'Temporal independence is not established; resampling ranges have no asserted nominal coverage.',
                'Ordinary request denominators vary with policy; reported failure ratios are not SLA or scheduled business-operation success.',
                'Different policies have distinct recorded trajectories; this is pairing of initial families, not counterfactual trace replay.',
                'All-client-goal-time analysis is valid for this complete cohort only; future censored cases require a different estimator.']}
    (output/'analysis.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    write_csv(output/'policy_summary.csv',summaries)
    write_csv(output/'paired_comparisons.csv',comparisons)
    write_csv(output/'case_differences.csv',by_case)
    write_csv(output/'paired_records.csv',pairs_all)
    print(json.dumps({'episodes':len(rows),'policies':len(policies),'client_families':174,
                      'selected_comparison':next(r for r in comparisons if r['policy']=='PI_phase' and r['base']=='Prule')},ensure_ascii=False,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,default=ROOT/'inputs/article3_summary.json')
    p.add_argument('--output',type=Path,default=ROOT/'policy_analysis')
    a=p.parse_args();run(a.source,a.output)
