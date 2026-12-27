"""Retrospective identifiability diagnostic, no prediction output.

Upper bounds deliberately give the decision maker the archive answers when
choosing groups, do not constrain the application deadline, and separately
spend each source budget in full for every target. Failure is conclusive
for this family on these records. Success alone cannot certify a policy.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from score229 import HERE, a, live, check, t, c, verify, load, Q, LOCK
from phase_request_boundary_risk import validate, live_key, lookup
from phase_request_task_intake import METHOD
from phase_request_handler_history import signature
from phase_request_task_counts import rows


def recover(root):
    doc = verify(load())
    _,jobs = c.s.verified()
    base = json.loads(live.f.MODEL.read_bytes())
    spec = json.loads(live.RISK.read_bytes())
    cuts,table = validate(spec)
    model = live.DispatchModel(base)
    for i,rec in enumerate(live.f.m.source(root)):
        refs = t.prior.reference(rec)
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = live.original.batches(rec,i,mode,jobs['jobs'][key])
            obs = live.DispatchQueue(model,live.JOBS)
            idx = 0
            k = key+'/0/4096/'
            previous = doc['records'][k+'dispatch'][0]
            current = doc['records'][k+'boundary'][0]
            for (at,qs,prefix,lanes,done),before,after in zip(groups,previous,current,strict=True):
                sample = live.Admission(live.JOBS,frozenset(q.request for q in qs),
                                        tuple(before[0]),1)
                masks = obs.issue_at(at,qs,prefix,sample,sent=0,decision=2)
                check([list(x) for x in masks]==before[1] and not obs.reason)
                for j,q in enumerate(qs):
                    original = masks[j][0]
                    target = refs[idx][3]
                    idx += 1
                    if original.bit_count()!=1:
                        check(after[1][j][0]==original)
                        yield mode,target,original,original,original,(),()
                        continue
                    if obs.fast_lanes is None:
                        indices = obs._options(obs.pending[j])
                    else:
                        indices = (obs.fast_lanes[j],)
                    short,rich = set(),set()
                    granted,possible,enabled = original,original,original
                    for state in obs.states:
                        for lane in indices:
                            h = state[lane]
                            check(h.updated>=0 or state[1-lane].updated<0)
                            view = rows(h,at)
                            check(model.infer(view,q.method,q.service,q.kind)[0]==original)
                            u = live_key(original,view,METHOD[q.method],q.service,q.kind)
                            short.add(u)
                            rich.add(signature(view,q.method,q.service,q.kind))
                            p,mask = lookup(table,u)
                            if p>=cuts[original.bit_length()-1]:
                                granted |= mask
                            if p>=1:
                                enabled |= mask
                            possible |= mask
                    check(short and granted==after[1][j][0])
                    yield mode,target,original,enabled,possible,frozenset(short),frozenset(rich)
                check(obs.close(done))
            check(len(refs)==idx)


def pack(items,budget):
    """Maximum number of exclusions saved at most budget singleton losses."""
    if budget<0:
        return 0
    best = [0]*(budget+1)
    for cost,value in items:
        if not value:
            continue
        for b in range(budget,cost-1,-1):
            best[b] = max(best[b],best[b-cost]+value)
    return best[-1]


def upper(data,column):
    table = defaultdict(Counter)
    n,correct,errors = Counter(),Counter(),Counter()
    for r in data:
        q,mask = r[1:3]
        n[q] += 1
        correct[q] += mask==1<<q
        errors[q] += not mask & (1<<q)
        if mask.bit_count()==1:
            table[mask.bit_length()-1,r[column]][q] += 1
    budgets = [correct[y]-(4*n[y]+4)//5 for y in Q]
    check(min(budgets)>=0)
    # Optimistic even for overlapping alternatives. Distinct sets of possible
    # histories can independently expand here, unlike the actual predictor.
    maximum = [[pack(((h[p],h[y]) for (src,_),h in table.items() if src==p),
                     budgets[p]) if p!=y else 0 for y in Q] for p in Q]
    residual = [errors[y]-sum(row[y] for row in maximum) for y in Q]
    check(min(residual)>=0)
    return dict(budgets=budgets,groups=len(table),best_savings=maximum,residual=residual,
                impossible=[y for y in Q if 20*residual[y]>n[y]])


def score(root):
    rows = list(recover(root))
    result = {}
    for mode in t.frozen.MODES:
        data = [x for x in rows if x[0]==mode]
        check(len(data)==6088)
        out = {k:upper(data,j) for j,k in [(5,'short'),(6,'full')]}
        for k,pos in [('original',2),('one_percent',3),('all_positive_mass',4)]:
            out[k] = [[len(ys),sum(x[pos]==1<<q for x in ys),
                       sum(not x[pos]&(1<<q) for x in ys)]
                      for q in Q for ys in [[r for r in data if r[1]==q]]]
        result[mode] = out
    return dict(archive=LOCK,script=a.c.digest(Path(__file__)),corporate=None,modes=result)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = score(Path(sys.argv[1]))
    print(c.verify_or_write(HERE/'bound229.json',result,len(sys.argv)==3))
