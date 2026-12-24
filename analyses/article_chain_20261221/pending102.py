"""Recount the two sides of each archived r06 transition on the series 101 clock.

The original definition requires the answer to the very last request before
the transition to have arrived before that boundary. The receiver diagnostic
also counts a still valid, correct older answer when that last request has
not yet returned. Both require the old request strictly inside the old phase.
The test on the new side is identical. Times are ns. No new clocks are sampled.
"""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import duration101 as archive
from duration101 import HORIZON, DUE, require

SCHEDULES = {'initial':4,'dense':1}
OUTCOMES = ('strict','pending','miss')


def effective(rows,horizon):
    """Keep deliveries with no newer request delivered as early.

    Rows are (request cut, completion time, guarded decision, offset in ticks),
    in increasing request order. Traversing backwards breaks ties in favour
    of the newer request, also when the newer answer is uncertain.
    """
    result = []
    earliest = horizon
    newer = None
    for cut,done,q,offset in reversed(rows):
        require(0<=cut<=done and (newer is None or cut<newer) and
                q in range(7) and offset in range(3),'invalid request sequence')
        newer = cut
        if done < earliest:
            result.append((cut,done,q))
            earliest = done
    return result[::-1]


def analyze(ts,qs,rows,horizon=HORIZON):
    require(len(ts)==len(qs)>0 and 0<=ts[0]<horizon and
            all(a<b for a,b in zip(ts,ts[1:])) and all(q in range(6) for q in qs),
            'reference intervals')
    active = effective(rows,horizon)
    cuts = [row[0] for row in rows]
    arrivals = [row[1] for row in active]
    for k in range(1,len(ts)):
        a = ts[k]
        if a>=horizon:
            break
        b = min(ts[k+1],horizon) if k+1<len(ts) else horizon
        prev,now = qs[k-1:k+1]
        last_cut = bisect_left(cuts,a)-1
        last_rx = bisect_left(arrivals,a)-1
        # A status expiring exactly at a remains valid on the left limit a-.
        held = (last_rx>=0 and active[last_rx][0]>ts[k-1] and
                active[last_rx][0]+DUE>=a and active[last_rx][2]==prev)
        strict = held and active[last_rx][0]==cuts[last_cut]
        pending = held and rows[last_cut][1]>=a
        require(held==strict+pending,'inconsistent last requested and last received')
        hit = False
        for j in range(last_rx+1,len(active)):
            cut,at,q = active[j]
            if at>=b or at>a+DUE:
                break
            if q==now and a<cut and at<cut+DUE:
                hit = True
                break
        results = Counter(n=1,hit=int(hit),held_before=int(held),strict_before=int(strict),
                          pending_before=int(pending),strict_pair=int(strict and hit),
                          held_pair=int(held and hit),pending_pair=int(pending and hit),
                          at_boundary=int(pending and rows[last_cut][1]==a))
        if pending and hit:
            results['pending_offset_'+str(rows[last_cut][3])] += 1
        category = 'strict' if strict and hit else 'pending' if pending and hit else 'miss'
        yield f'q{prev}{now}',category,results


def validate(row):
    require(row['held_before']==row['strict_before']+row['pending_before'] and
            row['held_pair']==row['strict_pair']+row['pending_pair'] and
            row['held_pair']<=min(row['held_before'],row['hit']) and
            row['pending_pair']==sum(row['pending_offset_'+str(i)] for i in range(3)),
            'pending balance')


def summarize(folder):
    truth = archive.records(folder,'r06')
    previous = archive.read('duration101_result')
    details = archive.read('score101_result')['details']
    totals = {m:{name:{'all':Counter()} for name in SCHEDULES} for m in archive.MODES}
    modes = {m:{} for m in archive.MODES}
    cross = {m:{a:Counter(dict.fromkeys(OUTCOMES,0)) for a in OUTCOMES} for m in archive.MODES}
    clocks = {}
    for cond in archive.CONDITIONS:
        rows,pin = archive.check_reference(cond)
        measured = archive.read(cond+'101_clock')
        clocks[cond] = archive.sha(HERE/(cond+'101_clock.json'))
        require(pin==measured['prior'] and clocks[cond]==details[cond]['trace'],'clock provenance')
        seen = set()
        for m in archive.MODES:
            modes[m][cond] = {name:Counter() for name in SCHEDULES}
        for (uid,log),(other,raw,hashes) in zip(rows[36:],measured['runs'][36:],strict=True):
            require(uid==other and uid not in seen,'record mismatch')
            seen.add(uid)
            _,ts,qs,_ = truth[uid]
            observed = archive.clock(raw)
            for m in archive.MODES:
                seq = archive.verify(log,observed,m,hashes[m])
                labels = {}
                for name,step in SCHEDULES.items():
                    filtered = [(cut,done,archive.guarded(q,cut,done,False),offset)
                                for cut,offset,_,q,_,_,done in seq[::step]]
                    labels[name] = []
                    for pair,label,c in analyze(ts,qs,filtered):
                        labels[name].append(label)
                        totals[m][name]['all'].update(c)
                        totals[m][name].setdefault(pair,Counter()).update(c)
                        modes[m][cond][name].update(c)
                for a,b in zip(labels['initial'],labels['dense'],strict=True):
                    cross[m][a][b] += 1
        require(seen==set(truth),'r06 population')
        print(cond,'verified',flush=True)
    output = {}
    for m,grids in totals.items():
        for name,counts in grids.items():
            ref = previous[m][name]['transitions']
            require(counts.keys()==ref.keys() and counts['all']['n']==15564,'transition groups')
            for pair,c in counts.items():
                validate(c)
                require((c['n'],c['hit'],c['strict_pair'])==
                        (ref[pair]['n'],ref[pair]['hit'],ref[pair]['paired']),'series 101 recount')
        for key in ('strict','pending'):
            require(cross[m][key].total()==grids['initial']['all'][key+'_pair'] and
                    sum(row[key] for row in cross[m].values())==grids['dense']['all'][key+'_pair'],
                    'transition matrix')
        require(sum(row.total() for row in cross[m].values())==15564,'population')
        output[m] = dict(schedules=grids,initial_to_dense=cross[m],by_condition=modes[m])
    return dict(methods=output,clocks=clocks)


if __name__=='__main__':
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 48
        result = summarize(Path(folder))
    archive.stats.write('pending102_result',result,flags)
    for method,record in result['methods'].items():
        for name,summary in record['schedules'].items():
            print(method,name,dict(summary['all']))
