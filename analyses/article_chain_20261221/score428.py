"""428. Compare the original endpoint with diagnostic matches per job."""
from collections import Counter, defaultdict

import pair428
import score423 as base
from score423 import check, shared, prev, inside, BOUND, require


def compare(b,d,l,c,reset,order,runs,source,table):
    row,ref = runs['T'],runs['A']
    benchmark = base.compare(b,d,l,c,{'1':row,'0':ref},source,table,defaultdict(list))
    actual,control = check(row,(source,table)),check(ref,None)
    pairs = pair428.audit(runs,actual,control)
    out = defaultdict(Counter)
    pending = base.candidates(row,d,defaultdict(Counter),defaultdict(list))
    variant = prev.requests(row,True,defaultdict(Counter))
    signals = prev.pauses(row,d,defaultdict(Counter))
    arrived = {call[2]:row['readings'][call[0]][2]
               for job in row['jobs'][1] for call in job['calls']}
    generation = {call[2]:g for g,job in enumerate(row['jobs'][1],1) for call in job['calls']}
    for rec in (row,ref):
        require([i for i,v in rec['states']]==list(range(1,rec['episodes']+1)))
    states,other = dict(row['states']),dict(ref['states'])
    same = {g for g in states if states[g]==other.get(g)}
    require(1 in same and (not reset or len(same)==min(len(states),len(other))))
    out['jobs'].update(T=len(states),A=len(other),shared=min(len(states),len(other)),
                       same=len(same),callsT=len(actual[1]),callsA=len(control[1]))
    first = {}
    for call in actual[1]:
        if call.sent>=row['stop']:
            break
        first.setdefault(call.idx,call)
        global_twin,job_twin,why = pairs[call.sent]
        out['calls'].update(n=1,full=int(global_twin is not None),job=int(job_twin is not None),
                            matched_state=int(job_twin is not None and generation[call.sent] in same))
        out['reasons'][why] += 1
    for j,(start,q,reason) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event = first.get(j)
        full,twin,why = pairs[event.sent] if event else (None,None,'silent')
        g = generation[event.sent] if event else None
        good = g in same
        out['match/q'+str(q)].update([why])
        if q==0:
            out['zero'][reason] += 1
        for k,tag in enumerate(('effect','effect_loss')):
            e = event
            if e is not None:
                stamp = min(e.ready,arrived[e.sent])
                e = e._replace(placed=stamp,estimates=variant[e.sent][1][k])
            default = signals[j].get((k,1,0))
            added = pending[j].get((tag,0))
            cue = min((z for z in (default,added) if z),default=None,key=lambda z:z[0])
            def score(ev,partner):
                return shared.evaluate(ev,partner,q,deadline,row['origin'],ref['origin'],1,cue)
            v = score(e,full)
            local = score(e,twin)
            earliest = score(e._replace(placed=e.sent) if e else None,full)
            require(v['possible_strict']<=earliest['possible_strict'])
            require(v['strict']<=earliest['strict'])
            # Attribute loss only once for locally timely, correct estimates.
            gap = v['own']-v['strict']
            missed = gap and not v['common']
            dist = dict(job_pair=local['common'],job_strict=local['strict'],
                        same_pair=local['common']*good,same_strict=local['strict']*good,
                        lost=v['strict']*(1-local['strict']),added=(1-v['strict'])*local['strict'],
                        absent=int(missed),clock=gap-int(missed),
                        instant=earliest['strict'],bound=earliest['possible_strict'],
                        added_same=(1-v['strict'])*local['strict']*good,
                        no_call=int(e is None))
            out[f'{tag}/q{q}'].update(**v,**dist)
    for k in ('routine/cautious','routine/cautious_loss'):
        out[k].update(benchmark[k])
    for q in range(6):
        for tag in ('effect','effect_loss'):
            name = f'{tag}/q{q}'
            stats = out[name]
            require(all(stats[k]==v for k,v in benchmark.get(name,{}).items()
                        if k not in ('gained','lost','new_excl','repaired')))
            require(stats['own']==stats['strict']+stats['absent']+stats['clock'])
            require(stats['job_strict']==stats['strict']+stats['added']-stats['lost'])
    return dict(out)


def score(records,source,table):
    blocks=[]
    for b,d,l,c,reset,order,runs in records:
        counts=compare(b,d,l,c,reset,order,runs,source,table)
        blocks.append(dict(dwell=d,level=l,change=c,reset=reset,order=order,counts=counts))
    return dict(blocks=blocks)
