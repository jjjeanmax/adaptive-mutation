"""Paired, position-wise comparison of two sealed replays. See PLAN385D."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385d import (HERE, ALL, NEW, ARMS, series, digest, check, trials,
                         external, factory, previous, store)
from capture385c import LANES, LOSSES
from score385b import pack, count, add, MS

BASE = (2,6,6,7)
DELTA = ('gain','loss','new_exclusion','removed_exclusion','changed')


def compare(v, prior, mask, q):
    bit=1<<q
    v['gain']+=int(mask==bit and prior!=bit)
    v['loss']+=int(mask!=bit and prior==bit)
    v['new_exclusion']+=int(bool(prior&bit) and not (mask&bit))
    v['removed_exclusion']+=int(not (prior&bit) and bool(mask&bit))
    v['changed']+=int(prior!=mask)


def grade(row, projections, older, stats, diff, bounds):
    end=row['stop']
    events=[(t,q) for t,q in row['ref'] if t<end]
    times=[t for t,q in events]
    jobs=iter(zip(projections,older,strict=True))
    used=set()
    stops=times[1:]+[end]
    for lane,group in enumerate(LANES):
        for job in row[group]:
            packet,old=next(jobs)
            prior=job['start']
            for i,c in enumerate(job['calls']):
                t=c['send']
                if t>=end:
                    break
                j=bisect_right(times,t)-1
                check(j>=0 and prior<c['admit']<=c['enter']<=c['ready']<t)
                q=events[j][1] if lane else 0
                first=bool(lane and j>0 and j not in used and times[j]<t<min(stops[j],times[j]+250*MS))
                if first:
                    used.add(j)
                early=prior+MS<c['admit']
                prior=c['receipt']
                for k,answers,before in zip(LOSSES,packet,old,strict=True):
                    batch=answers[i]
                    check(batch[-1]>0 and batch[0] | packet[0][i][0]==batch[0])
                    bounds['max_states']=max(bounds['max_states'],batch[-1])
                    if not before[i][-1]:
                        bounds['previous_overflow']+=1
                    for a,b,mask in zip(NEW,BASE,batch[:-1],strict=True):
                        if k<0:
                            check(mask==before[i][b])
                        add(stats[k][a],mask,q,first,early,not lane)
                        if k>=0:
                            compare(diff[k][a]['all'],before[i][b],mask,q)
                            if first:
                                compare(diff[k][a]['first'],before[i][b],mask,q)
    check(next(jobs,None) is None)
    for j,(at,q) in enumerate(events):
        if not j or j in used:
            continue
        for group in stats.values():
            for table in group.values():
                for label in ('first','first'+str(q),'prepared_first','prepared_first'+str(q)):
                    count(table,label,q,ALL)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def main():
    seal,old=load('seal385d'),load('seal385c')
    past=load('results385c')
    check(digest(old)==past['seal'])
    run,lang,fallback,_=factory()
    check(lang.bound==seal['bound'] and fallback.size==seal['nodes'])
    base=previous.replay()
    tables={k:{a:defaultdict(Counter) for a in NEW} for k in LOSSES}
    diff={k:{a:defaultdict(Counter) for a in NEW} for k in LOSSES}
    bounds=Counter()
    for r,pin,ref in zip(series('316c'),seal['series'],old['series'],strict=True):
        predictions,prior=list(trials(r,run)),list(trials(r,base))
        check(digest(predictions)==pin and digest(prior)==ref)
        grade(r,predictions,prior,tables,diff,bounds)
    check(bounds['previous_overflow']==past['bounds']['overflow'])
    additional,controls=external(run),external(base)
    check(digest(additional)==seal['controls'] and digest(controls)==old['controls'])
    for name,pairs in additional.items():
        for batch,ref in zip(pairs,controls[name],strict=True):
            for a,b,mask in zip(NEW,BASE,batch[:-1],strict=True):
                if name!='lost':
                    check(ref[b]==mask)
                count(tables[-1][a],name,0,mask)
                if name in ('full','lost','resumed'):
                    count(tables[-1][a],name+'_q3',3,mask)
    result=dict(seal=digest(seal),prior=digest(old),columns=past['columns'],
                clean={},burst={},bounds=dict(bounds),change={},delta_columns=list(DELTA))
    print(bounds)
    for a,b in zip(NEW,BASE,strict=True):
        baseline=ARMS[b]
        first=result['clean'][a]={key:pack(v) for key,v in tables[-1][a].items()}
        for key,row in past['clean'][baseline].items():
            if key not in ('lost','lost_q3'):
                check(first[key]==row)
        keys=(*past['burst'][baseline],*('q'+str(q) for q in range(6)))
        block=result['burst'][a]={k:[pack(tables[j][a][k]) for j in range(32)] for k in keys}
        change=result['change'][a]={'baseline':baseline}
        for key in ('all','first'):
            data=change[key]=[[diff[j][a][key][c] for c in DELTA] for j in range(32)]
            for d,x,y in zip(data,block[key],past['burst'][baseline][key],strict=True):
                check(x[0]==y[0] and x[1]-y[1]==d[0]-d[1] and x[2]-y[2]==d[2]-d[3])
            print(a,key,first[key],min(x[1] for x in block[key]),max(x[1] for x in block[key]),
                  [sum(col) for col in zip(*data)])
    store('results385d.json',result)


if __name__=='__main__':
    main()
