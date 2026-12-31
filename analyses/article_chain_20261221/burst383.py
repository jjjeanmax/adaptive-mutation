"""Additional sensitivity analysis on already frozen forecasts (post hoc).

One cyclic loss pattern per global direct HTTP stream, including unattributed
registrations. The same offset is used in each record. No change to training.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from window383 import (selected, originals, digest, MS, model, ref, replay, require,
                       verify_or_write)


def main():
    source = json.loads((HERE/'seal383b.json').read_bytes())['blocks']
    compare = json.loads((HERE/'results383b.json').read_bytes())['groups']
    records = {e['id']:e for e in selected()}
    params = model()
    bins = {s:defaultdict(Counter) for s in range(-2,32)}
    for pin,(key,row) in zip(source, originals(records),strict=True):
        predictions = replay(row,params)
        require(digest(predictions)==pin)
        times = [r['time_s'] for r in row['truth']]
        horizon = row['observation_end_s']
        direct = ref.direct(row)
        links = ref.compatibility(direct,row['clients'])
        calls = {}
        for index,(i,options) in enumerate(predictions.items()):
            if links[i][0]!='agent':
                continue
            t = direct[i]['received_s']
            j = bisect_right(times,t)-1
            calls.setdefault(j,(t,index,options[-1]))
        for j,t in enumerate(times):
            if not j or t>=horizon:
                continue
            q = row['truth'][j]['state']
            deadline = min(t+.25,horizon,times[j+1] if j+1<len(times) else horizon)
            for shift,summary in bins.items():
                group = summary[str(q)]
                group['n'] += 1
                if j not in calls:
                    continue
                at,index,option = calls[j]
                hidden = shift==-2 or (shift>=0 and (index-shift)%32<4)
                if hidden:
                    answer = option.choose(None,complete=True)
                else:
                    answer = option.envelope(1,MS)
                phase,lane = answer
                if at<deadline:
                    group['lost_in_window'] += hidden
                    group['phase'] += phase==1<<q
                    group['joint'] += phase==1<<q and lane==1
                    group['exclusion'] += not phase & 1<<q
    for shift,arm in ((-2,'absent'),(-1,'clock')):
        for q,group in bins[shift].items():
            ref_q = compare['actual_q'+q][arm]
            require(group['joint']==ref_q.get('joint_0',0) and group['n']==ref_q['n'])
            require(group['phase']==ref_q.get('phase_0',0))
    table = []
    for shift in range(32):
        data = bins[shift]
        per_q = [data[str(q)]['joint'] for q in range(6)]
        table.append(dict(offset=shift,joint=per_q,total=sum(per_q),
                          correct=sum(d['phase'] for d in data.values()),
                          excluded=sum(d['exclusion'] for d in data.values()),
                          hidden=sum(d['lost_in_window'] for d in data.values()),
                          passes_active=all(5*data[str(q)]['joint']>=4*data[str(q)]['n']
                                            and 20*data[str(q)]['exclusion']<=data[str(q)]['n']
                                            for q in range(1,6))))
    for q in range(6):
        require(sum(item['joint'][q] for item in table)==28*bins[-1][str(q)]['joint'])
    require(sum(item['hidden'] for item in table)==208*4)
    require(sum(item['correct'] for item in table)==200*28+42*4)
    verify_or_write('burst383.json',dict(offsets=table))
    print(sum(t['passes_active'] for t in table))
    for k in ('total','correct','excluded','hidden'):
        print(k,min(t[k] for t in table),max(t[k] for t in table))
    for q in range(6):
        v = [t['joint'][q] for t in table]
        print(q,min(v),max(v),sum(x*5>=4*bins[-1][str(q)]['n'] for x in v))


if __name__=='__main__':
    main()
