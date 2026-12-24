"""Passive state actually held between receipts. Exact sums on the stored time scale."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score101 as prior
from score101 import (HERE, HORIZON, START, DUE, sha, read, require, stats, CONDITIONS,
                      MODES, records, check_reference, clock, verify, guarded)

GRIDS = ('initial','plus50','plus100','plus150','dense')
LABELS = ('correct','wrong','unknown','expired','nothing')
# Preserve every decimal place of the input after conversion to nanoseconds.
SCALE = 10**20


def ticks(value):
    out = value*SCALE
    require(out==int(out),'precision loss')
    return int(out)


def intervals(ts,qs,horizon):
    require(len(ts)==len(qs)>0 and 0<=ts[0]<horizon and
            all(a<b for a,b in zip(ts,ts[1:])) and all(q in range(6) for q in qs),
            'intervals')
    return [(ticks(a),ticks(min(b,horizon)),q) for a,b,q in zip(
            ts,ts[1:]+[horizon],qs,strict=True) if a<horizon]


def accept(rows,horizon,diagnostics):
    """Retire an older observation even if the latest answer is uncertain."""
    received = []
    top = -1
    for done,cut,q in sorted(rows,key=lambda r:(r[0],-r[1])):
        require(done>=cut>=0 and q in range(7),'receipt')
        if done>=horizon:
            diagnostics['outside'] += 1
        elif cut<=top:
            diagnostics['superseded'] += 1
        else:
            top = cut
            received.append((done*SCALE,cut*SCALE,q))
            diagnostics['applied'] += 1
    return received


def observe(spans,rows,totals,phase,transitions,horizon=HORIZON):
    stop = horizon*SCALE
    due = DUE*SCALE
    require(spans[-1][1]==stop and all(a<b for (a,b,_) in spans),'coverage')
    bounds = [a for a,_,q in spans]
    start = bounds[0]
    totals['unlabelled'] += start
    active = accept(rows,horizon,totals)
    cuts = sorted(cut*SCALE for _,cut,_ in rows)
    require(all(a<b for a,b in zip(cuts,cuts[1:])),'duplicate request')
    arrival = [t for t,_,_ in active]
    totals['nothing'] += max(0,(arrival[0] if active else stop)-start)
    # Intersect the successive intervals held by the consumer with each true span.
    seen = 0
    j = -1
    for a,b,q in spans:
        count = phase[q]
        left = a
        count['n'] += b-a
        while left<b:
            while j+1<len(active) and arrival[j+1]<=left:
                j += 1
            right = min(b,arrival[j+1]) if j+1<len(active) else b
            stale = False
            if j<0:
                state = 'nothing'
            else:
                at,cut,call = active[j]
                if left>=cut+due:
                    state = 'expired'
                else:
                    right = min(right,cut+due)
                    state = 'unknown' if call==6 else 'correct' if call==q else 'wrong'
                    if state=='wrong' and start<=at<a:
                        stale = spans[bisect_right(bounds,at)-1][2]==call
            require(right>left,'empty interval')
            n = right-left
            count[state] += n
            count['previously_correct'] += n if stale else 0
            seen += n
            left = right
    require(seen==stop-start,'unassigned elapsed time')
    for (begin,_,old),(a,b,q) in zip(spans,spans[1:]):
        idx = bisect_left(arrival,a)-1
        before = bisect_left(cuts,a)-1
        held = (idx>=0 and before>=0 and active[idx][1]==cuts[before]>begin and
                cuts[before]+due>=a and active[idx][2]==old)
        hit = False
        for h in range(idx+1,len(active)):
            at,cut,v = active[h]
            if at>=b or at>a+due:
                break
            if v==q and a<cut and at<cut+due:
                hit = True
                break
        for bucket in ['all',f'q{old}{q}']:
            transitions.setdefault(bucket,Counter()).update(n=1,hit=int(hit),paired=int(held and hit))


def result(totals,phase,transitions):
    counts = sum(phase,Counter())
    require(counts['nothing']==totals['nothing'],'initial time')
    for row in [counts,*phase]:
        require(row['n']==sum(row[k] for k in LABELS)
                and row['previously_correct']<=row['wrong'],'duration balance')
    def export(row):
        return {k:format(Decimal(row[k])/SCALE,'f') for k in ('n',*LABELS,'previously_correct')}
    return dict(observed_ns=export(counts),phase_ns=[export(row) for row in phase],
                unlabelled_ns=format(Decimal(totals['unlabelled'])/SCALE,'f'),
                arrivals={k:totals[k] for k in ('outside','applied','superseded')},
                transitions=transitions)


def run(folder):
    truth = records(folder,'r06')
    data = read('score101_result')['details']
    groups = {m:{name:(Counter(),[Counter() for q in range(6)],{}) for name in GRIDS}
              for m in MODES}
    for mode in CONDITIONS:
        rows,prior_digest = check_reference(mode)
        trace = read(mode+'101_clock')
        require(trace['prior']==prior_digest and data[mode]['trace']==sha(HERE/(mode+'101_clock.json')),
                'unverified clock')
        seen = set()
        for (uid,log),(other,raw,hashes) in zip(rows[36:],trace['runs'][36:],strict=True):
            require(uid==other and uid not in seen,'record')
            seen.add(uid)
            p,ts,qs,normal = truth[uid]
            spans = intervals(ts,qs,HORIZON)
            schedule = clock(raw)
            for m in MODES:
                outputs = verify(log,schedule,m,hashes[m])
                emitted = [(end,cut,guarded(call,cut,end,False))
                           for cut,_,_,call,_,_,end in outputs]
                for i,name in enumerate(GRIDS):
                    observe(spans,emitted if name=='dense' else emitted[i::4],*groups[m][name])
        require(seen==set(truth),'r06')
        print(mode,'verified',flush=True)
    results = {m:{k:result(*args) for k,args in grids.items()} for m,grids in groups.items()}
    for m,grids in results.items():
        for i,(name,record) in enumerate(grids.items()):
            num = 477 if name=='dense' else (120 if not i else 119)
            require(sum(record['arrivals'].values())==1296*num and
                    record['transitions']['all']['n']==15564 and
                    Decimal(record['observed_ns']['n'])+Decimal(record['unlabelled_ns'])==1296*HORIZON,
                    'coverage')
            if name!='dense':
                comparison=read('score101_result')['totals'][m]['transitions'][i]
                require(record['transitions']['all']['hit']==comparison['all']['hit'],'transition clock')
    return results


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 48
        output = run(Path(folder))
    stats.write('duration101_result',output,args)
    for m,grids in output.items():
        for g in ('initial','dense'):
            print(m,g,grids[g]['transitions']['all'],grids[g]['observed_ns'])
