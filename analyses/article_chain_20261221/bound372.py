"""Post-hoc optimistic upper bounds, not a threshold or deployable decision."""
from bisect import bisect_right
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture372 import capture, digest, require, raw


def upper(hist, phases, wins, streaks):
    # Allow ANY set of bins, selected retrospectively on the evaluation data.
    # Dropping the q0 constraint makes the upper bound more permissive.
    cap = sum(v[1] for v in hist.values())//20
    dp = [0]*(cap+1)
    for d,cell in hist.items():
        charge,gain = cell[1],cell[2]
        for j in range(cap,charge-1,-1):
            dp[j] = max(dp[j],dp[j-charge]+gain)
    # A bin that alone marks more than 5% of all q1 intervals can never
    # occur in a feasible union. Relax joint overlap between allowed bins.
    allowance = phases[1]//20
    possible = {d for d in hist if len(streaks[d])<=allowance}
    result = dict(cells=len(hist),events=sum(sum(c.values()) for c in hist.values()),
                  q1_events=sum(v[1] for v in hist.values()),q1_intervals=phases[1],
                  q2_intervals=phases[2],required=(4*phases[2]+4)//5,
                  available=sum(v[2] for v in hist.values()),
                  cap=cap,any_subset=dp[-1],interval_cap=allowance,
                  interval_relaxed=sum(hist[d][2] for d in possible),
                  unique_positive_intervals=len(wins))
    require(result['available']==len(wins))
    return result


def bounds():
    seal = json.loads((HERE/'seal372.json').read_bytes())
    rows = capture(seal['training'])
    require(digest(rows)==seal['observations'])
    tables = defaultdict(lambda:defaultdict(Counter))
    phases = defaultdict(Counter)
    periods = defaultdict(lambda:defaultdict(set))
    wins = defaultdict(set)
    for (key,_,_,record),row in zip(rows,raw('r06'),strict=True):
        require(digest(row['run_id'])==key)
        truth = row['truth']
        starts = [e['time_s'] for e in truth]
        horizon = row['observation_end_s']
        for view,items in zip(('full','loss'),record,strict=True):
            for delay in (1,30):
                for profile in ('all',row['profile']):
                    tag = f'{view}/{delay}/{profile}'
                    phases[tag].update(e['state'] for e in truth[1:] if e['time_s']<horizon)
                    for t,k,depth,*_ in items:
                        at = t+delay/1000
                        if at>=horizon:
                            continue
                        idx = bisect_right(starts,at)-1
                        q = truth[idx]['state'] if k else 0
                        d = min(depth,32)
                        tables[tag][d][q] += 1
                        if q==1:
                            periods[tag][d].add((key,idx))
                        if q==2:
                            wins[tag].add((key,idx))
    result = {k:upper(h,phases[k],wins[k],periods[k]) for k,h in tables.items()}
    for tag in ('full/1','full/30','loss/1','loss/30'):
        keys = [tag+'/'+s for s in ('higher_legit','nominal','slower_agent')]
        # Even a separate model per profile cannot beat this sum.
        for k in keys:
            require(result[k]['required']>0)
    return result


if __name__=='__main__':
    dest = HERE/'bound372.json'
    result = bounds()
    if dest.exists():
        require(json.loads(dest.read_bytes())==result)
    else:
        with dest.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    print(result['full/1/all'])
