"""Retrospective error attribution using reference times only after scoring."""
from bisect import bisect_left
from collections import Counter
from pathlib import Path
import sys
from cadence85 import P,HERE,GRID,DENSE,PROFILES,PHASES,read,runs,check,timeline,write,ns

FILES = {'ordered':P/'delivery_trace.json','background':P/'background_trace.json',
         'pace':HERE/'pace86_trace.json'}


def age_table(records,path):
    out = {p:[{band:Counter() for band in ['early','middle','late']} for _ in PHASES] for p in PROFILES}
    for r,(rid,obs) in zip(records,read(path)['runs'],strict=True):
        check(r['run_id']==rid,'run')
        data = timeline(r,GRID,obs)
        spans = data['segments']
        changes = [a for a,_,_ in spans]
        receipts = sorted(ns(e['received_s']) for e in r['events'])
        for t,call,true in zip(data['cuts'],data['calls'],data['labels'],strict=True):
            i = bisect_left(changes,t)-1
            start,q,stop = spans[i]
            check(q==true and start<t<=stop,'truth mismatch')
            age = t-start
            band = 'early' if age<=200_000_000 else 'middle' if age<=800_000_000 else 'late'
            prev = spans[i-1][1] if i>0 else None
            info = out[r['profile']][q][band]
            empty = bisect_left(receipts,t)==bisect_left(receipts,start)
            info['total'] += 1
            info['just_changed'] += int(prev is not None)
            info['no_arrival'] += int(empty)
            info['correct'] += int(q==call)
            info['unknown'] += int(call==6)
            info['wrong'] += int(call not in (q,6))
            info['wrong_no_arrival'] += int(empty and call not in (q,6))
            info['previous_phase'] += int(call==prev)
    for p,rows in out.items():
        check(sum(c['total'] for row in rows for c in row.values())==8640,'denominator')
    return out


def price(records,name):
    a,b = [read(HERE/(prefix+name+'85.json'))['runs'] for prefix in ('','stable_')]
    result = Counter()
    for r,(rid,old),(rid2,new) in zip(records,a,b,strict=True):
        check(r['run_id']==rid==rid2,'pair')
        data = timeline(r,DENSE,old)
        spans = data['segments']
        changes = [x[0] for x in spans]
        receipts = sorted(ns(e['received_s']) for e in r['events'])
        last = None
        for i,(t,q,x,(_,y)) in enumerate(zip(data['cuts'],data['labels'],data['calls'],new,strict=True)):
            first = data['cuts'][i-1] if i else 0
            fresh = bisect_left(receipts,t)>bisect_left(receipts,first)
            if x!=6:
                last = (i,x,q) if fresh else None
            if x==y:
                continue
            check(x==6 and y<6 and last and 0<i-last[0]<4 and last[1]==y,'no support')
            result['resolved'] += 1
            result['no_new_event'] += int(not fresh)
            if y!=q:
                result['wrong'] += 1
                result['wrong_without_new_event'] += int(not fresh)
                result['already_wrong_when_saved'] += int(last[1]!=last[2])
                start = changes[bisect_left(changes,t)-1]
                result['within_200ms_of_onset'] += int(t-start<=200_000_000)
    return result


if __name__=='__main__':
    records = runs(Path(sys.argv[1]),'r06')
    dest = HERE/'lag86.json'
    result = dict(ages={name:age_table(records,path) for name,path in FILES.items()},
                  persistence={m:price(records,m) for m in ['ordered','background']})
    if sys.argv[2:]==['--write']:
        write(dest,result)
    else:
        check(read(dest)==result,'changed result')
    print(result['persistence'])
    for name,g in result['ages'].items():
        for p,rows in g.items():
            print(name,p,[(k,sum(row['early'][k] for row in rows),
                           sum(c[k] for row in rows for c in row.values()))
                          for k in ('wrong','previous_phase','wrong_no_arrival')])
