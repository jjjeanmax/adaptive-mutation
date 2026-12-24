"""Account for every changed q0 call and check the two legacy split conventions."""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score112 as v
from score112 import ALL, RULES, stats, read, p, s, require


def borders(events):
    times = [e['received_s'] for e in events]
    require(all(x<=y for x,y in zip(times,times[1:])),'out of order')
    return sum(bisect_left(times,i*.05)!=bisect_left(times,i/20) for i in range(4,481))


def classify(cut, ref, events):
    ts,qs = ref
    i = bisect_left(ts,cut)-1
    require(i>=0 and qs[i]==0,'q0 only')
    prev = 'start' if not i else 'after_q'+str(qs[i-1])
    age = cut-ts[i]
    recent = 'first_100' if age<=100_000_000 else 'first_250' if age<=s.DUE else 'later'
    # Evidence in the current q0 interval need not be from the same performer.
    seen = any(ts[i]<=round(e['occurred_s']*1e9)<cut and e['received_s']<cut/1e9
               for e in events)
    return prev,recent,seen


def audit(rows, expected):
    counts = Counter()
    alarms = {m:set() for m in RULES}
    for r,events,_,calls in rows:
        counts['streams'] += 1
        counts['differing_cuts'] += borders(events)
        if r['scenario']==0:
            for m in RULES:
                if any(c[4] not in (0,6) for c in calls[m]):
                    alarms[m].add(r['run_id'])
            require(calls['confirm']==calls['pulse'],'routine changed')
        ref = stats.reference(r)
        for old,new in zip(calls['confirm'],calls['pulse'],strict=True):
            if old == new:
                continue
            table = [Counter() for _ in range(6)]
            label,_,a = s.assess(table,ref,old,0)
            _,_,b = s.assess(table,ref,new,0)
            if label!=0:
                continue
            counts[f'{a}_to_{b}'] += 1
            if new[4]!=5:
                continue
            prev,when,seen = classify(new[0],ref,events)
            counts[prev] += 1
            counts[when] += 1
            counts['has_event' if seen else 'no_event'] += 1
            if a!='wrong':
                counts['new_error'] += 1
                counts['new_'+prev] += 1
                counts['new_'+when] += 1
                counts['new_has_event' if seen else 'new_no_event'] += 1
    require(counts['streams']==216 and alarms['confirm']==alarms['pulse'],'missing or mismatched streams')
    for m in RULES:
        require(len(alarms[m])==expected[m]['total']['alerts']['alarm'],'alerts')
    delta = (expected['pulse']['total']['phase'][0]['wrong']-
             expected['confirm']['total']['phase'][0]['wrong'])
    require(counts['new_error']==delta,'q0 accounting')
    return counts


def summarize(root):
    data = read('score112_result')
    runs = {m:audit(v.replays(root,m),data[m]['results']) for m in ALL}
    training = [r for r in p.runs(root,'r05') if r['split']=='train']
    return dict(schedules=runs, total=sum(runs.values(),Counter()),
                train_differing_cuts=sum(borders(r['events']) for r in training))


if __name__=='__main__':
    folder,*flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        report = summarize(Path(folder))
    print(report['total'],report['train_differing_cuts'])
    stats.write('audit112_result',report,flags)
