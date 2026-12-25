"""Sensitivity of the frozen 141 masks to unknown within-tick order.

An agent call sharing a transition stamp may precede or follow that one
transition. Keep the logged order of the calls, so each group has one cut.
Use the archive labels unchanged for 'primary'. 'previous' and mixed cuts
are counterfactual only. Unrelated routine calls always remain q0. Bounds
are sharp per output, metric and phase under this clock-only assumption.
They are not confidence intervals. Different extrema and even different
phases may require mutually incompatible cuts. Neither local SQLite time
series measures the actual archive delivery. Original slack is only an
upper ceiling for timely correct responses on the recorded clock.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from math import prod
from pathlib import Path
import sys
import cost141 as cost
import stream141 as v
from stream141 import HERE, check, digest, p, read, save
from phase_request_history import LIMIT

STREAM = '0ce3dc134d8ac8d7be55020a155bcad95ba3f189454466b891563c30c6fd11ea'
TRACE = '6b614636989c39cffa33bd312f41f8d8958975268aef0e5f9364e066d2cfde59'
NAMES = ('n','right','excluded','slack_right','paired1','paired256')
ZERO = (0,)*len(NAMES)


def plus(a,b):
    return tuple(x+y for x,y in zip(a,b,strict=True))


def contribution(q,mask,slack,short,long):
    right = int(mask==1<<q)
    return (1,right,int(not mask & 1<<q),right*slack,right*short,right*long)


def cuts(group,phase):
    """Each choice assigns a prefix to previous, remaining calls to current."""
    choices = []
    for k in range(len(group)+1):
        total = ZERO
        for j,(before,after,mask,slack,a,b) in enumerate(group):
            q = before if j<k else after
            if phase is None or q==phase:
                total = plus(total,contribution(q,mask,slack,a,b))
        choices.append(total)
    return choices


def passes(row,index):
    return row[0]>0 and row[index]*5>=row[0]*4 and row[2]*20<=row[0]


def describe(fixed,groups,phase):
    # Joint attainable counts within one phase. Neither the denominator
    # nor the two gate numerators are optimized independently for a pass.
    primary = previous = fixed
    possible = {fixed}
    for group in groups:
        options = cuts(group,phase)
        primary,previous = plus(primary,options[0]),plus(previous,options[-1])
        values = set(options)
        if values!={ZERO}:
            possible = {plus(x,y) for x in possible for y in values}
    check(primary in possible and previous in possible)
    # The archive has nonzero support for every phase even without ties.
    check(all(r[0]>0 for r in possible))
    counts,ratios,gates = {},{},{}
    for j,key in enumerate(NAMES):
        vals = [row[j] for row in possible]
        counts[key] = [min(vals),max(vals)]
        if j==0:
            continue
        rates = [Fraction(row[j],row[0]) for row in possible]
        ratios[key] = [str(min(rates)),str(max(rates))]
        if j!=2:
            ok = [passes(row,j) for row in possible]
            gates[key] = dict(primary=passes(primary,j),previous=passes(previous,j),
                              any_cut=any(ok),every_cut=all(ok))
    return dict(primary=dict(zip(NAMES,primary)),previous=dict(zip(NAMES,previous)),
                counts=counts,rates=ratios,gates=gates)


def timing(row):
    control,ready,end = row
    check(0<=ready<=end and end>0 and control>0)
    return ready<min(control,end,LIMIT)


def audit(root):
    p.provenance(root)
    check(digest(HERE/'stream141.json')==STREAM and digest(HERE/'cost141_trace.json')==TRACE)
    frozen = read('stream141')
    tape = read('cost141_trace')
    check(tape['pins']==cost.pins())
    model = p.models()
    fixed = defaultdict(lambda:ZERO)
    grouped = defaultdict(lambda:defaultdict(list))
    stats,transitions = Counter(),defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = v.s.ref.reference(run)
        truth = run['truth']
        n_calls = Counter(x[7] for x in refs if x[5])
        n_moving = Counter(x[7] for x in refs if x[5] and x[3]!=x[4])
        for j,step in enumerate(truth[1:],1):
            edge = f"q{truth[j-1]['state']}_q{step['state']}"
            for cell in (stats,transitions[edge]):
                cell['transitions'] += 1
                cell['within_window'] += int(step['time_s']<run['observation_end_s'])
                cell['with_calls'] += int(n_calls[j]>0)
                cell['calls'] += n_calls[j]
                cell['variable_calls'] += n_moving[j]
                cell['multiple_variable_calls'] += int(n_moving[j]>1)
        for mode in cost.MODES:
            rows = list(v.replay(iter(run['events']),mode,i,len(refs),model))
            check(p.sha256(p.pack(rows)).hexdigest()==frozen['marks'][f'{mode}/{i}'])
            traces = []
            for size in (1,256):
                delivered,times,_ = p.unpack(tape['batches'].pop(f'{size}/{mode}/{i}'))
                check(p.pack(delivered)==p.pack(rows))
                traces.append(times)
            for x,row,a,b in zip(refs,rows,*traces,strict=True):
                at,due,actor,current,prev,tied,_,j,_,end = x
                # Every tied call here has zero slack under either ordering.
                check(at<=due<=end and (not tied or at==end))
                for kind,mask in zip(('cautious','lab'),row[:2],strict=True):
                    name = f'{mode}/{kind}'
                    values = mask,at<due,timing(a),timing(b)
                    if prev!=current:
                        check(tied and actor=='agent')
                        grouped[name][i,j].append((prev,current,*values))
                    else:
                        for phase in (current,None):
                            fixed[name,phase] = plus(fixed[name,phase],contribution(current,*values))
    check(not tape['batches'])
    result = {}
    for name,g in grouped.items():
        check(sum(map(len,g.values()))==stats['variable_calls'])
        for q in (None,*range(6)):
            key = 'all' if q is None else f'q{q}'
            row = describe(fixed[name,q],g.values(),q)
            result[f'{name}/{key}'] = row
            mode,kind = name.split('/')
            baseline = frozen['totals'][f'{mode}/{key}/{kind}']
            check(all(row['primary'][k]==baseline[k] for k in ('n','right','excluded')))
    check(len(result)==len(cost.MODES)*2*7)
    return dict(stream=STREAM,trace=TRACE,summary=stats,transitions=transitions,
                cut_patterns=prod(len(block)+1 for block in grouped['clean/lab'].values()),
                by_phase=result)


if __name__=='__main__':
    save('edge142',audit(Path(sys.argv[1])),sys.argv[2:])
