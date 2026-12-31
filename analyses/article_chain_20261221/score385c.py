"""Paired comparisons after fixation. No new clock measurements."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385c import (HERE, LANES, LOSSES, ARMS, series, digest, check, replay,
                         external, trials, store, ALL)
from score385b import pack, count, MS


def grade(row, projections, stats, budgets):
    series_end=row['stop']
    events=[(t,q) for t,q in row['ref'] if t < series_end]
    times=[t for t,q in events]
    jobs=iter(projections)
    used=set()
    deadlines=[min(t+250*MS,end) for t,end in zip(times,times[1:]+[series_end])]
    for lane,group in enumerate(LANES):
        rank=0
        for job in row[group]:
            packet=next(jobs)
            prior=job['start']
            for i,c in enumerate(job['calls']):
                t=c['send']
                if t>=series_end:
                    break
                j=bisect_right(times,t)-1
                check(j>=0 and prior<c['admit']<=c['enter']<=c['ready']<t)
                q=events[j][1] if lane else 0
                first=bool(lane and j>0 and j not in used and times[j]<t<deadlines[j])
                if first:
                    used.add(j)
                early=prior+MS<c['admit']
                prior=c['receipt']
                prior_code=c['answer'][1][0]
                check(packet[0][i][3]==(ALL if prior_code==6 else 1<<prior_code))
                for k,answers in zip(LOSSES,packet,strict=True):
                    batch=answers[i]
                    if not batch[-1]:
                        budgets['overflow']+=1
                    budgets['max_states']=max(budgets['max_states'],batch[-1])
                    if k>=0:
                        check(batch[2] | packet[0][i][2] == batch[2])
                        check(batch[1] | packet[0][i][1] == batch[1])
                    for arm,mask in zip(ARMS,batch[:-1],strict=True):
                        table=stats[k][arm]
                        count(table,'all',q,mask)
                        count(table,'q'+str(q),q,mask)
                        if not lane:
                            count(table,'routine',q,mask)
                        if first:
                            count(table,'first',q,mask)
                            count(table,'first'+str(q),q,mask)
                            count(table,'prepared_first',q,mask if early else ALL)
                rank+=1
    check(next(jobs,None) is None)
    for j,(at,q) in enumerate(events):
        if not j or j in used:
            continue
        for group in stats.values():
            for table in group.values():
                for label in ('first','first'+str(q),'prepared_first'):
                    count(table,label,q,ALL)


def main():
    seal=json.loads((HERE/'seal385c.json').read_bytes())
    past=json.loads((HERE/'results385b.json').read_bytes())
    run=replay()
    tables={k:{a:defaultdict(Counter) for a in ARMS} for k in LOSSES}
    budgets=Counter()
    for r,pin in zip(series('316c'),seal['series'],strict=True):
        predictions=list(trials(r,run))
        check(digest(predictions)==pin)
        grade(r,predictions,tables,budgets)
    additional=external(run)
    check(digest(additional)==seal['controls'])
    for name,pairs in additional.items():
        for batch in pairs:
            for a,mask in zip(ARMS,batch[:-1],strict=True):
                count(tables[-1][a],name,0,mask)
                if name in ('full','lost','resumed'):
                    count(tables[-1][a],name+'_q3',3,mask)
    result=dict(seal=digest(seal),columns=past['columns'],clean={},burst={},bounds=dict(budgets))
    print(budgets)
    for a in ARMS:
        first=result['clean'][a]={key:pack(v) for key,v in tables[-1][a].items()}
        if a in ('old','refuse'):
            kind='old' if a=='old' else 'runs_routine'
            for k in ('all','first','routine','prepared_first'):
                check(first[k]==past['clean'][kind][k])
        block=result['burst'][a]={k:[pack(tables[j][a][k]) for j in range(32)]
            for k in ('all','first','routine','prepared_first',*('first'+str(q) for q in range(6)))}
        if a=='refuse':
            check(block==past['burst']['runs_routine'])
        for key in ('all','first'):
            print(a,key,first[key],[min(x[i] for x in block[key]) for i in [1,2]],
                  [max(x[i] for x in block[key]) for i in [1,2]])
    for a in ('old','mixed','guard'):
        t=result['clean'][a]
        print(a,[(k,t[k][:3]) for k in additional])
    store('results385c.json',result)


if __name__=='__main__':
    main()
