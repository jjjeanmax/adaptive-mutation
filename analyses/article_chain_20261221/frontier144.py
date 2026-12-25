"""Finite-archive feasibility of simultaneous per-phase targets.

The oracle sees class counts, never gives different estimates to identical
observations, and has no timing constraint. Do not feed it to a detector.
All comparisons are exact. No private prefix or label sequence is exported.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from context143 import canonical, prefixes, p, ref, trial, check, save, digest, HERE

Q = range(6)
MODES = ('full', 'primary', 'aux', 'structure')
WINDOWS = (4, 8, 14, 15, 16, 17, 18, 19, 20, 48)


def signature(hist, call, w, mode):
    check(type(w) is int and w > 0 and mode in MODES and len(call) == 3)
    tail = hist[-w:]
    if mode == 'structure':
        tail = [row[:3] for row in tail]
    elif mode == 'primary':
        tail = [row[:4] for row in tail]
    elif mode == 'aux':
        tail = [row[:3]+row[4:] for row in tail]
    return canonical(tail, call)


def count(rows):
    return [sum(c[q] for c in rows) for q in Q]


def certificate(rows):
    """Prove infeasibility by upper bounds or feasibility by construction.

    The greedy witness is sufficient only. Failure to construct a witness
    is never interpreted as an impossibility proof.
    """
    check(rows and all(len(c)==6 and all(type(n) is int and n>=0 for n in c)
                       and sum(c)>0 for c in rows))
    totals = count(rows)
    check(min(totals)>0)
    need = [(4*n+4)//5 for n in totals]
    cap = [n//20 for n in totals]
    mixed = [c for c in rows if sum(c)>max(c)]
    pure = count([c for c in rows if sum(c)==max(c)])
    upper = [sum(c[q] for c in rows if all(j==q or c[j]<=cap[j] for j in Q)) for q in Q]
    right, errors = pure.copy(), [0]*6
    # Distinct cells may have the same count vector. Use each cell at most once.
    used = set()
    choices = []
    for q in Q:
        order = sorted(enumerate(mixed), key=lambda x:(sum(x[1])-x[1][q], -x[1][q], x[1]))
        for i,c in order:
            if right[q]>=need[q]:
                break
            if (i not in used and c[q] and
                    all(j==q or errors[j]+c[j]<=cap[j] for j in Q)):
                used.add(i)
                choices.append([list(c),q])
                right[q] += c[q]
                for j in Q:
                    if j!=q:
                        errors[j] += c[j]
    check(all(right[i]<=upper[i] and errors[i]<=cap[i] for i in Q))
    state = 'undecided'
    if any(upper[i]<need[i] for i in Q):
        state = 'impossible'
    elif all(right[i]>=need[i] for i in Q):
        state = 'feasible'
    return dict(n=totals, need=need, cap=cap, cells=len(rows), pure=pure,
                mixed=sorted(mixed), upper=upper, verdict=state,
                witness=dict(add=choices, right=right, excluded=errors)
                if state=='feasible' else None)


def crosscheck(groups):
    """Leave a whole run out, returning the support of the other runs.

    No match gives the full set. A label absent in a nonempty support
    is an exclusion, even if the remaining support is not a singleton.
    """
    missing, right, excluded = [0]*6, [0]*6, [0]*6
    for by_run in groups.values():
        common = count(list(by_run.values()))
        for own in by_run.values():
            others = {j for j in Q if common[j]>own[j]}
            for j in Q:
                if not others:
                    missing[j] += own[j]
                elif j not in others:
                    excluded[j] += own[j]
                elif len(others)==1:
                    right[j] += own[j]
    return dict(unseen=missing, right=right, excluded=excluded)


def evaluate(records, w, mode):
    groups = defaultdict(lambda:defaultdict(Counter))
    for run,hist,call,q in records:
        groups[signature(hist,call,w,mode)][run][q] += 1
    cells = [count(list(bucket.values())) for bucket in groups.values()]
    return dict(**certificate(cells), held_out=crosscheck(groups))


def collect(root):
    p.provenance(root)
    records = []
    for i,run in enumerate(p.m.source(root)):
        inputs = p.m.incoming(run)
        extras = {k:(src,bit) for k,src,bit in trial.v.s.a.support(run['events'])}
        check(len(extras)==len(inputs))
        # prefixes yields mutable history lists, copy before advancing.
        before = [(tuple(h[-max(WINDOWS):]),c) for h,c in prefixes(inputs,extras)]
        for (h,c),gold in zip(before,ref.reference(run),strict=True):
            records.append((i,h,c,gold[3]))
    check(i==11 and len(records)==6088)
    results = {}
    for mode in MODES:
        tested = {str(w):evaluate(records,w,mode) for w in WINDOWS}
        minimum = min(w for w in WINDOWS if tested[str(w)]['verdict']=='feasible')
        check(tested[str(minimum-1)]['verdict']=='impossible')
        # With zero exclusions only a pure cell can receive a singleton.
        def exact(w):
            res = tested[str(w)]
            return all(res['pure'][j]>=res['need'][j] for j in Q)
        zero = min(w for w in WINDOWS if exact(w))
        check(not exact(zero-1))
        results[mode] = dict(minimum=minimum, zero_exclusions=zero, windows=tested)
    pins = {f.name:digest(f) for f in (Path(__file__),HERE/'context143.py',HERE/'score138.py',
            HERE/'measure138.py',HERE/'recover141.py',HERE/'request139.py',p.m.PUBLIC)}
    return dict(pins=pins, runs=i+1, inputs=len(records), cases=results)


if __name__=='__main__':
    save('frontier144',collect(Path(sys.argv[1])),sys.argv[2:])
