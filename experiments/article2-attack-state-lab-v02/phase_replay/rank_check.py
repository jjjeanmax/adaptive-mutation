"""Paired replay of the two frozen r05 development models."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.order_check import match, cohort
from phase_replay.order_faults import degrade
from phase_replay.rank_fit import sha, write, frames, SOURCES, CODE
from phase_replay.replay import GRID, PROFILES, targets, metrics, threadpool_limits, stream, check
from phase_replay.transitions import summarize
from state_estimator import SequenceStateEstimator

PIN = '606b854e7ed2a32f635d1a68fdb8cef0b3354a4ee29b6d77de13742190d53984'


def load():
    folder = HERE/'ranked'
    manifest = folder/'selection.json'
    check(sha(manifest)==PIN, 'rank configuration changed')
    conf = json.loads(manifest.read_bytes())
    check({s:sha(LAB/s) for s in CODE}==conf['source'], 'source changed')
    heads = {}
    for key, digest in conf['models'].items():
        file = folder/(key+'.json')
        check(sha(file)==digest, 'rank weights changed')
        parameters = json.loads(file.read_bytes())
        check(parameters['settings']==conf['selected']['settings'], 'different projection')
        heads[key] = SequenceStateEstimator(parameters),parameters['settings']
    return heads


def calls_for(model, rows):
    answers = [model.score(x,reason) for x,reason in rows]
    return np.array([a.possible[0] if len(a.possible)==1 else 6 for a in answers]), answers


def reliability(records, name):
    calls, probs = zip(*(r['pred'][name] for r in records))
    x, p = np.concatenate(calls), np.concatenate(probs)
    y = np.concatenate([r['y'] for r in records])
    mask = x!=6
    if not mask.any():
        return dict(n=0, ece=None)
    confidence = p[mask].max(1)
    delta = (x[mask]==y[mask]).astype(float)-confidence
    bins = np.minimum((10*confidence).astype(int),9)
    return dict(n=int(mask.sum()), ece=sum(abs(float(delta[bins==i].sum())) for i in range(10))/mask.sum())


def compare(records, heads, earlier, project=frames):
    samples, per_run = [],[]
    quality = defaultdict(Counter)
    old = {r['run']:r for r in earlier['runs']}
    for r in records:
        check(all(r['source_status'][k]=='available' for k in SOURCES), 'missing source')
        projections = {}
        events = stream(r)
        pred = {}
        for name,(head,settings) in heads.items():
            fingerprint = json.dumps(settings,sort_keys=True)
            if fingerprint not in projections:
                projections[fingerprint] = list(project(events,settings))
            batch = projections[fingerprint]
            calls, decisions = calls_for(head,batch)
            p = np.asarray([a.probabilities for a in decisions])
            pred[name] = calls,p
            pred[name+'_max'] = p.argmax(1),p
            quality[name].update(a.reason for a in decisions)
        y, changes = zip(*targets(r,GRID))
        samples.append(dict(y=y,changes=changes,normal=r['scenario']==0,pred=pred))
        earlier_run = old[r['run_id']]
        check(earlier_run['family']==r['family'], 'wrong comparison')
        per_run.append(dict(run=r['run_id'],family=r['family'],
                            **{k:[int((x==y).sum()),int((x==6).sum())] for k,(x,p) in pred.items()}))
    combined = {}
    for name in samples[0]['pred']:
        stats = metrics(samples,name)
        shifts = summarize([(r['truth'],GRID,s['pred'][name][0]) for r,s in zip(records,samples)])
        negative = np.concatenate([s['pred'][name][0] for s in samples if s['normal']])
        check(shifts['unknown_calls']==stats['ambiguous'], 'unknown count')
        comparisons = {}
        for prior in ('ordered','without_size'):
            k = prior+('_max' if name.endswith('_max') else '')
            diff = Counter()
            for item in per_run:
                diff[item['family']] += item[name][0]-old[item['run']][k][0]
            comparisons[k] = dict(better=sum(x>0 for x in diff.values()),same=sum(x==0 for x in diff.values()),
                                  worse=sum(x<0 for x in diff.values()),net=sum(diff.values()))
        combined[name] = dict(all=stats,transitions=shifts,paired=comparisons,
                              accepted=reliability(samples,name),
                              S0=dict(n=len(negative),false_active=int(((negative>0)&(negative<6)).sum()),
                                      unknown=int((negative==6).sum())))
    return dict(methods=combined,runs=per_run,reasons=dict(quality))


def sensitivity(records,model,settings,project=frames):
    out = {}
    for condition in ('intact','reported_gap','silent_loss','late','payload'):
        confusion = np.zeros((6,7),dtype=int)
        reasons = Counter()
        for r in records:
            observed, flags = degrade(r,condition)
            batch = list(project(observed,settings,sources=flags))
            if condition=='payload':
                check(batch==list(project(stream(r),settings)), 'size dependence')
            calls,answers = calls_for(model,batch)
            reasons.update(a.reason for a in answers)
            y = np.asarray([q for q,_ in targets(r,GRID)])
            np.add.at(confusion,(y,calls),1)
        n = int(confusion.sum())
        ok = int(confusion.trace())
        unknown = int(confusion[:,6].sum())
        check(n==len(records)*len(GRID), 'wrong denominator')
        out[condition] = dict(correct=ok,excluded=n-ok-unknown,ambiguous=unknown,
                              confusion=confusion.tolist(), reasons=dict(reasons))
    check(out['intact']==out['payload'], 'size dependence')
    return out


def evaluate(root):
    heads = load()
    earlier = json.loads((HERE/'order_result.json').read_bytes())
    test, archive = cohort(root)
    result = {}
    for profile in ('r05',*PROFILES):
        records = test if profile=='r05' else [r for r in archive if r['profile']==profile]
        check(len(records)==(36 if profile=='r05' else 72), 'unexpected profile size')
        item = compare(records,heads,earlier[profile])
        for method,s in item['methods'].items():
            stats = s['all']
            print(profile,method,stats['correct'],stats['excluded'],stats['ambiguous'],
                  round(stats['macro_f1'],5),s['transitions']['hits_250ms'],
                  s['transitions']['held_250ms'],flush=True)
        if profile!='r05':
            item['faults'] = sensitivity(records,*heads['ranked'])
            check(item['faults']['intact']['confusion']==item['methods']['ranked']['all']['confusion'],
                  'fault replay mismatch')
        result[profile] = item
    return result


if __name__=='__main__':
    with threadpool_limits(limits=1):
        output = evaluate(Path(sys.argv[1]))
    if len(sys.argv)==3:
        write(Path(sys.argv[2]),output)
    else:
        match(output,json.loads((HERE/'rank_result.json').read_bytes()))
