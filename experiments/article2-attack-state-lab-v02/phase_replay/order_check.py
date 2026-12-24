"""Passive matched evaluation. No fitting and no threshold search."""
from bisect import bisect_left
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import numpy as np
from scipy.special import softmax

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from phase_replay.order_fit import sha, write, frames, SOURCES
from phase_replay.replay import GRID, PROFILES, targets, metrics, threadpool_limits, runs, stream, check, project
from phase_replay.transitions import summarize
from state_estimator import SequenceStateEstimator
from phase_observations import FEATURES, observe

FROZEN = HERE/'ordered'
PRIOR = LAB.parents[1]/'analyses'/'article_chain_20261221'/'phase_shares81.json'
SEL = '7eb58d934a0ce07676751ecbca3875997c2b70a1ff032cb3b34e23cea38683f5'
SHARES = 'f97435bf6d5f4ea041afc89bf0bcfabc3be0e874983999e9cb2ee80696cd1b89'


def load():
    check(sha(FROZEN/'selection.json') == SEL, 'selection changed')
    selection = json.loads((FROZEN/'selection.json').read_bytes())
    check(sha(LAB/'phase_order.py') == selection['source'], 'projection changed')
    fit = {}
    for key, digest in selection['models'].items():
        file = FROZEN/(key+'.json')
        check(sha(file)==digest, 'model changed')
        params = json.loads(file.read_bytes())
        fit[key] = (SequenceStateEstimator(params), params['settings'])
    check(sha(PRIOR)==SHARES, 'baseline changed')
    baseline = json.loads(PRIOR.read_bytes())
    check(sha(LAB/'phase_observations.py')==baseline['schema'], 'baseline schema changed')
    return fit, baseline


def predict(baseline, models, events):
    x = np.asarray([[row[k] for k in FEATURES] for _,row,_ in project(events, GRID)])
    scores = ((x-baseline['mean'])/baseline['scale']) @ np.array(baseline['weights']).T + baseline['bias']
    predicted = {'shares': (scores.argmax(1), softmax(scores, axis=1))}
    quality = Counter()
    for name,(model, settings) in models.items():
        decisions = [model.score(row, st) for row,st in frames(events, settings)]
        p = np.asarray([d.probabilities for d in decisions])
        predicted[name+'_max'] = (p.argmax(1), p)
        calls = np.asarray([d.possible[0] if len(d.possible) == 1 else 6 for d in decisions])
        predicted[name] = (calls, p)
        if name == 'ordered':
            quality.update(d.reason for d in decisions)
    return predicted, quality


def evaluate(records, baseline, models, r06):
    rows = []
    per_run = []
    reasons = Counter()
    for record in records:
        check(all(record['source_status'][name]=='available' for name in SOURCES), 'source unavailable')
        pred, reasons_i = predict(baseline, models, stream(record))
        reasons.update(reasons_i)
        if r06:
            original = record['online']['methods']['P1-reaction']
            check([x['end_s'] for x in original] == GRID, 'grid')
            p = np.asarray([a['b'] for a in original])
            pred['P1_argmax'] = (p.argmax(1), p)
        # No truth or scenario field has been given to the estimator.
        y, changes = zip(*targets(record, GRID))
        rows.append(dict(y=y, changes=changes, pred=pred, normal=record['scenario']==0))
        per_run.append(dict(run=record['run_id'], family=record['family'],
                            **{k:[int((c==y).sum()), int((c==6).sum())] for k,(c,_) in pred.items()}))
    results = {}
    for k in rows[0]['pred']:
        negative = np.concatenate([r['pred'][k][0] for r in rows if r['normal']])
        aggregate = metrics(rows, k)
        time = summarize([(r['truth'], GRID, row['pred'][k][0]) for r,row in zip(records, rows)])
        check(aggregate['ambiguous']==time['unknown_calls'], 'answer counts')
        per_family = defaultdict(int)
        for row in per_run:
            per_family[row['family']] += row[k][0]-row['shares'][0]
        results[k] = dict(all=aggregate, transitions=time, S0=dict(n=len(negative),
                          false_active=int(((negative>0)&(negative<6)).sum()),
                          unknown=int((negative==6).sum())),
                          family_vs_shares=[sum(int(np.sign(x))==sign for x in per_family.values())
                                            for sign in (1,0,-1)])
    return dict(runs=per_run, reasons=dict(reasons), methods=results)


def cohort(root):
    return [r for r in runs(root,'r05') if r['split']=='test'], runs(root,'r06')


def check_baselines(profile, result):
    previous = json.loads((HERE/'result.json').read_bytes())[profile]['methods']
    for name in ('shares','P1_argmax'):
        if name not in result['methods']:
            continue
        d = result['methods'][name]
        check(previous[name]['all']['confusion'] == d['all']['confusion'], 'baseline')
        check(previous[name]['transition']['correct'] == d['transitions']['transition_correct'],
              'transition convention')


def run(root):
    models, baseline = load()
    test, held = cohort(root)
    results = {}
    for p in ('r05', *PROFILES):
        group = test if p=='r05' else [r for r in held if r['profile']==p]
        check(len(group)==(36 if p=='r05' else 72), 'group')
        result = evaluate(group, baseline, models, p!='r05')
        check_baselines(p, result)
        results[p] = result
        for name, row in result['methods'].items():
            m = row['all']
            tr = row['transitions']
            print(p, name, m['correct'], m['excluded'], m['ambiguous'], round(m['macro_f1'],5),
                  row['S0']['false_active'], tr['hits_250ms'], tr['held_250ms'],
                  sum(v['could_pass'] for v in m['phases'].values()), flush=True)
    return results


def match(a,b):
    if type(b) is dict:
        check(a.keys()==b.keys(), 'different fields')
        for k in b:
            match(a[k],b[k])
    elif type(b) is float:
        check(abs(a-b)<1.e-8, 'metric')
    else:
        check(a==b, 'different results')


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        output = run(Path(sys.argv[1]))
    if len(sys.argv)==3:
        write(Path(sys.argv[2]),output)
    else:
        match(output, json.loads((HERE/'order_result.json').read_bytes()))
