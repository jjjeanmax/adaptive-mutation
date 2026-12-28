"""Train an event-level joint transition model, separately check validation reliability."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture256 as c
from capture256 import a, check, HERE, MODES, verify_or_write
from phase_request_sequence_filter import (ARMS, Estimator, START, GAP, METHOD, SCALE,
                                           encode, previous, masks)

MODEL = HERE/'model257.json'
MODULE = a.LAB/'phase_request_sequence_filter.py'
COLUMNS = tuple(f'{arm}{cut}' for arm in ARMS for cut in (81, 50))


def collect(folder):
    counts = Counter()
    n = 0
    for rec in a.source(folder,'train'):
        labels = a.ARCH.p.targets(rec)
        lines = [None,None]
        for at,j,data,status in c.h.timed(rec):
            if j is None:
                continue
            n += 1
            owner,q = labels[j]
            if owner is None:
                lines = [None,None]
                continue
            v,site,k = data
            check(k > 0)
            q = q if owner else 0
            before = lines[owner]
            prior,last = (START,None) if before is None or at-before[0]>GAP else before[1:]
            symbol = encode(last,METHOD[v],site,k,1 if 200<=status<300 else 2)
            counts[prior,q,*symbol] += 1
            lines[owner] = at,q,site
    check(n == a.N['train'])
    return [list(row)+[ct] for row,ct in sorted(counts.items())]


def inputs(frame):
    states, at, verb, site, kind = frame
    return {tuple(previous(h,at) for h in state) for state in states}, verb, site, kind


def reliability(hist, scores, q):
    """Report Brier loss where all feasible histories agree on a score vector.

    For arm comparisons require a common subset. Tree integer truncation may
    leave a few missing millionths. Renormalize for the diagnostic only.
    """
    hist['coverage']['labelled'] += 1
    if not scores or not all(len(set(rows))==1 for rows in scores):
        return
    hist['coverage']['evaluated'] += 1
    for key,rows in zip(ARMS,scores,strict=True):
        p = rows[0]
        mass = sum(p)
        check(mass > 0)
        error = sum((x-int(j==q)*mass)**2 for j,x in enumerate(p))
        top = max(p)
        bin_id = min(9,top*10//mass)
        hist[key]['brier_sum_e9'] += (10**9*error+mass*mass//2)//(mass*mass)
        if p.count(top) == 1:
            hist[f'{key}/{bin_id}'].update(n=1, correct=int(p[q]==top),
                                              confidence_sum_e6=round(top*SCALE/mass))
        else:
            hist[key]['tie'] += 1


def fit(folder):
    table = collect(folder)
    mdl = Estimator(table,json.loads(c.MODEL.read_bytes()))
    stats = {}
    for mode in MODES:
        hist = defaultdict(Counter)
        cases = defaultdict(Counter)
        for i,rec in enumerate(a.source(folder,'validation')):
            truth = a.ARCH.p.targets(rec)
            for j,frame in c.fit.frames(c.h.timed(rec),i,mode):
                owner,q = truth[j]
                if owner is None:
                    continue
                q = q if owner else 0
                scores = mdl.scores(*inputs(frame))
                reliability(hist,scores,q)
                for name,mask in zip(COLUMNS,masks(scores),strict=True):
                    cases[f'{name}/q{q}'].update(n=1,correct=int(mask==1<<q),
                                                  excluded=int(not mask & (1<<q)))
        stats[mode] = dict(reliability=hist, cells=cases)
        print(mode,hist['coverage'],flush=True)
    return dict(train=mdl.model.counts, table=table, validation=stats,
                script=a.c.digest(Path(__file__)), module=a.c.digest(MODULE),
                control=a.c.digest(c.MODEL), inputs=c.pins(), plan=a.c.digest(HERE/'PLAN257.md'))


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(MODEL,fit(Path(sys.argv[1])),len(sys.argv)==3))
