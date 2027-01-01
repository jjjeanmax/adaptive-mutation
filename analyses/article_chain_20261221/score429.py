"""429. Audit pre-request signals independently and account for every transition."""
from bisect import bisect_right
import score428 as before
from phase_rebinding429 import NAMES
from collections import Counter, defaultdict

import pair428
import score423 as base
from score423 import check, shared, prev, inside, BOUND, require


def supplement(row,out):
    expected = ('direct','code','context','version','safe','incident')
    require(NAMES==expected)
    inbox = {(t,i):(r,h,s,a) for t,i,r,h,s,a in row['dispatched']}
    require(len(inbox)==len(row['dispatched']))
    times = [s for s,q,r in row['truth']]
    pending = defaultdict(dict)
    for side,jobs in enumerate(row['jobs']):
        offset = 0
        for job in jobs:
            prior = 0
            for i,(entry,gate,old,aug) in enumerate(zip(
                    job['reset'],job['gate'],job['extra'],job['augment'],strict=True)):
                rank,values,issued = entry
                require(prior<=rank==old[0] and gate[0]<=old[1]<=issued<=gate[-1] and len(values)==2)
                j = bisect_right(times,issued)-1
                exists = j>=0 and issued<row['stop']
                if rank>prior:
                    _,route,_,_,returned,code,masks = job['calls'][rank-1]
                    x,y,received = job['proofs'][rank-1]
                    require(returned<=gate[0])
                    mismatch = x is not None and x==y==aug[0] and x[1]!=route[0]
                    enabled = route[0]!='registry' and received
                key = (job['token'],i)
                if any(any(v) for v in values):
                    r,h,s,at = inbox.pop(key)
                    require((r,h,s)==entry and at>=issued)
                for k,answers in enumerate(values):
                    predicted = [None]*6
                    hidden = bool(k and (offset+rank-1+13)%32<4)
                    if rank>prior and enabled:
                        if not hidden and code==409:
                            predicted[0] = 2
                        if predicted[0] or hidden and mismatch:
                            if masks[k+2]!=1:
                                predicted[1:5] = [predicted[0],2,2 if mismatch else None,3]
                            if masks[k+2]%2==0:
                                predicted[5] = 2
                    require(answers==tuple(predicted))
                    for name,m in zip(NAMES,answers,strict=True):
                        if m is None:
                            continue
                        tag = name+('_loss' if k else '')
                        if not exists:
                            out['outside/'+tag].update(n=1)
                            continue
                        q = row['truth'][j][1] if side else 0
                        end = min(gate[-1],inside(row,j)) if side else min(gate[-1],row['stop'])
                        out[f'raw/{tag}/q{q}'].update(
                            n=1,exact=int(m==1<<q),excluded=int(not m & (1<<q)),
                            routine=int(not side),twin_excluded=int(not m&1),
                            hidden=int(hidden),late=int(at>=end),delay_ns=at-issued)
                        if side and j and times[j]<=gate[0] and at<min(end,times[j]+BOUND):
                            pending[j].setdefault(tag,(at,m))
                prior = rank
            offset += len(job['calls'])
    require(not inbox)
    return pending


def compare(b,d,l,c,reset,order,runs,source,table):
    row,ref = runs['T'],runs['A']
    benchmark = before.compare(b,d,l,c,reset,order,runs,source,table)
    require(not ref['dispatched'] and all(not job['reset'] for jobs in ref['jobs'] for job in jobs))
    actual,control = check(row,(source,table)),check(ref,None)
    pairs = pair428.audit(runs,actual,control)
    out = defaultdict(Counter)
    extra = supplement(row,out)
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
            for name in NAMES:
                key = name+('_loss' if k else '')
                change = extra[j].get(key)
                signal = cue or change
                w = shared.evaluate(e,full,q,deadline,row['origin'],ref['origin'],1,signal)
                diagnostic = shared.evaluate(e,twin,q,deadline,row['origin'],ref['origin'],1,signal)
                used = int(not cue and w['early'])
                delta = dict(gained=int(w['strict']>v['strict']),lost=int(w['strict']<v['strict']),
                             new_excl=int(w['excluded']>v['excluded']),
                             repaired=int(w['excluded']<v['excluded']),used=used,
                             job_strict=diagnostic['strict'],absent=int(w['own'] and not w['common']),
                             clock=int(w['own'] and w['common'] and not w['strict']))
                out[f'{key}/q{q}'].update(**w,**delta)
                if q==1:
                    out[f'origin/{key}/{reason}'].update(**w,**delta)
                if not used:
                    require(w==v)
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
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,reset=reset,order=order,counts=counts))
    return dict(blocks=blocks)
