"""Preregistered comparison in a retrospective archive. Export counts only."""
import argparse
from collections import Counter, defaultdict
from hashlib import file_digest
import json
from math import fsum
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[3] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE.parent/'soc65'), str(LAB)]
from guide import TP, BP, FP, absorb, descriptor, check
from workflow_phase_review.task_prior_activity import prior_counts

SHA = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
DAY = 86400 * 1000000
FILE = HERE/'result.json'
PERIODS = {'all': (0,None), 'day': (0,DAY), 'older': (DAY,None)}


def sample(org):
    return ('fit','fit','fit','control','test')[org % 5]


def bucket(n):
    return sum(n >= cut for cut in (1,2,5,20))


def group_counts(records, keys):
    groups = defaultdict(lambda: [0,0])
    for key, y in records.items():
        groups[key[0],keys[key]][y] += 1
    return groups


def groups_report(groups):
    both = {key: pair for key,pair in groups.items() if min(pair)}
    return dict(groups=len(groups), mixed=len(both), pairs=sum(min(v) for v in both.values()),
                rows=sum(sum(v) for v in both.values()), orgs=len({k[0] for k in both}))


def train(grades, keys):
    stats = defaultdict(lambda: [0,0])
    total = [0,0]
    for key,y in grades.items():
        if sample(key[0]) != 'fit':
            continue
        tab = stats[keys[key]]
        tab[0] += y
        tab[1] += 1
        total[0] += y
        total[1] += 1
    check(total[1] > 0, 'empty reference')
    return dict(stats),total


def estimate(keys, fitted, minimum, fallback):
    result = {}
    for key,signature in keys.items():
        if key not in fallback:
            continue
        hits,n = fitted.get(signature,(0,0))
        result[key] = (hits,n,True) if n >= minimum else (*fallback[key][:2],False)
    return result


def metrics(sub, predictions, reference):
    hist = [[0,0,[]] for _ in range(10)]
    decisions = dict(tp=Counter(),bp=Counter())
    changes, orgs = Counter(),defaultdict(list)
    totals,truth,correct,direct = [],0,0,0
    for key,y in sub.items():
        a,n,known = predictions[key]
        b,m,_ = reference[key]
        p,q = a/n,b/m
        direct += int(known)
        truth += y
        err = (a-n*y)**2 / (n*n)
        totals.append(err)
        orgs[key[0]].append(((a-n*y)**2 * m**2 - (b-m*y)**2 * n**2) / ((m*n)**2))
        cell = hist[min(9,10*a//n)]
        cell[0] += 1
        cell[1] += y
        cell[2].append(p)
        now = (2*a>=n) == bool(y)
        old = (2*b>=m) == bool(y)
        changes['gain' if now and not old else 'loss' if old and not now else 'same'] += 1
        correct += int(now)
        choice = 1 if 20*a>=19*n else 0 if 20*a<=n else None
        decisions['tp' if y else 'bp']['held' if choice is None else
                                       'correct' if y==choice else 'excluded'] += 1
    diff = [round(fsum(v)/len(v),12) for v in orgs.values()]
    n = len(sub)
    rounded = lambda v: round(v,12)
    return dict(n=n, tp=truth, direct=direct, correct_half=correct, gain=changes['gain'],
                loss=changes['loss'], brier=rounded(fsum(totals)/n) if n else None,
                orgs=len(diff), better=sum(x<0 for x in diff), worse=sum(x>0 for x in diff),
                mean_delta=rounded(fsum(diff)/len(diff)) if diff else None,
                decisions={k:[c['correct'],c['excluded'],c['held']] for k,c in decisions.items()},
                ece=rounded(fsum(abs(fsum(v)-t) for _,t,v in hist)/n) if n else None,
                bins=[[c,t,round(fsum(v),9)] for c,t,v in hist])


def analyze(rows, labels):
    check(len(labels)==len(rows) and all(y in (TP,BP,FP) for y in labels.values()),'grades')
    keys = {(o,i):s for o,i,t,s in rows}
    check(keys.keys()==labels.keys(), 'coverage')
    grades = {k:int(y==TP) for k,y in labels.items() if y!=FP}
    plain,total = train(grades,keys)
    dest = {k:(*total,False) for k in grades if sample(k[0])!='fit'}
    ref = estimate(keys,plain,1,dest)
    groups = group_counts(grades,keys)
    mixed = {k for k in grades if min(groups[k[0],keys[k]])}
    profile = {}
    for side in ('fit','control','test'):
        chosen = [k for k in labels if sample(k[0])==side]
        profile[side] = dict(n=len(chosen), orgs=len({k[0] for k in chosen}),
                             grades=dict(Counter(labels[k] for k in chosen)))
    out = dict(parts=profile, counts={'base':groups_report(groups)}, scores={})
    sets = {side:{k:grades[k] for k in dest if sample(k[0])==side}
            for side in ('control','test')}
    sets.update({s+'_mixed':{k:y for k,y in subset.items() if k in mixed}
                 for s,subset in list(sets.items())})

    def add(name,pred):
        out['scores'][name] = {s:metrics(sub,pred,ref) for s,sub in sets.items()}

    add('rate',dest)
    add('base',ref)
    for period,(lag,win) in PERIODS.items():
        counts = prior_counts(rows,lag,window=win)
        for group,fn in (('seen',lambda v:int(v[0]>0)),('match',lambda v:bucket(v[0])),
                         ('volume',lambda v:bucket(v[1]))):
            name = period+'_'+group
            aug = {k:(keys[k],fn(counts[k])) for k in grades}
            out['counts'][name] = groups_report(group_counts(grades,aug))
            fitted,_ = train(grades,aug)
            for minimum in (1,20):
                add(name+'_'+str(minimum),estimate(aug,fitted,minimum,ref))
    return out


def calculate(path):
    def pin():
        with path.open('rb') as f:
            check(file_digest(f,'sha256').hexdigest()==SHA,'unexpected source')
    pin()
    with path.open('r',encoding='utf-8-sig',newline='') as f:
        cases,_=absorb(f,progress=True)
    pin()
    rows = [(o,i,t.when,descriptor(t,6)) for (o,i),t in cases.items()]
    labels = {k:t.grade for k,t in cases.items()}
    del cases
    report = analyze(rows,labels)
    check(report['counts']['base']['pairs']==3671,'baseline did not reproduce')
    return dict(sha256=SHA, **report)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv',type=Path)
    parser.add_argument('--record',action='store_true')
    a=parser.parse_args()
    result=calculate(a.csv)
    if a.record:
        with FILE.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')
    check(result==json.loads(FILE.read_bytes()),'aggregate mismatch')
    print(result['parts'])
