"""Audit raw choices, receipts and deadlines, without launching replicas."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import json
import sys
import capture300 as trial
from capture300 import check, HERE

OUT = HERE/'scores300.json'
POLICIES = dict(fixed=[0,0,0,0], direct=[0,0,1,1], queue=[0,1,0,1],joint=[0,1,1,1])
VOID = 'unknown'


def audit(row):
    r = dict(zip(trial.COLUMNS,row,strict=True))
    b,k = r['block'],r['mechanism']
    normal = r['mode']=='complete'
    stale = r['mode']=='switch'
    equal = r['mode']=='equal'
    plan = b%2
    actual = plan
    check(r['plan']==plan and r['actual']==actual and max(r['gap1'],r['gap2'])>0)
    check(0<=r['sent']<=r['switched']<=r['ready']<=r['queued'])
    check(0<=r['replica']<=r['posted'] and r['observed']<=r['reply']<=r['pushed'])
    check(len(r['copies'])==4 and sorted(x[0] for x in r['copies'])==[0,1,2,3])
    start = r['replica']
    for j,selected,value,read_at in r['copies']:
        check(start<=read_at<=r['posted'] and read_at<=r['observed'])
        start = read_at
        target = plan ^ (0 if equal else POLICIES[k][j])
        check(selected==target and value==2*b+7+6*target)
    fourth = 2*b+4+(0 if equal else 1+b%7)
    # Sum of actual three pairs and both pages, then the selected fifth entry.
    check(r['sum']==9*b+30+fourth*r['size']+2*b+7+6*actual)
    trial_choice = k if normal or stale else VOID
    check(r['choice']==trial_choice)
    check(r['diagonal']==('same' if k=='fixed' else 'changed') if normal or stale
          else r['diagonal']==VOID)
    captured = r['applied'] is not None
    if captured:
        check(r['ready']<=r['pushed']<=r['applied']<=r['queued'])
    else:
        check(r['pushed']>=r['queued'])
    check(r['accepted']==(k if captured and normal else VOID))
    current = k if not stale else trial.KINDS[(trial.KINDS.index(k)+1)%4]
    correct = r['accepted']==current
    usable = captured and r['applied'] < min(250000000,r['queued'])
    strict = usable and r['applied'] < min(r['gap1'],r['gap2'])
    counters = dict(n=1,identified=r['choice']==current,issued=r['choice']!=VOID,
                    late_or_missing=not usable,arrived=usable,accepted=r['accepted']!=VOID,
                    wrong=r['accepted'] not in (current,VOID),unknown=r['accepted']==VOID,
                    timely=correct and usable,strict=correct and strict,
                    stale_caught=stale and captured and r['accepted']==VOID,
                    monitor_ready=r['reply']<min(r['queued'],250000000),
                    monitor_strict=r['reply']<min(r['gap1'],r['gap2'],r['queued'],250000000))
    times = dict(gap=min(r['gap1'],r['gap2']),send=r['sent'],received=r['pushed'],
                 request=r['queued'],decision=r['reply'],copies=r['posted']-r['replica'])
    return r,counters,times


def projection():
    import combine299b as old
    model = old.cap.base.f.model()
    n = 0
    for _,(extra,step,pause),stream,sub,_ in old.logical():
        if extra=='HJ' and step<=250000000:
            output = list(old.b.issued(iter(stream),model))
            check(output[-1]==8)
            n += 1
    check(n==12)
    return n


def summarize():
    rows = trial.read()
    stats = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    groups = defaultdict(list)
    for row,(idx,mode,size,block,k,_,_) in zip(rows,trial.jobs(False),strict=True):
        check(row[:4]==[idx,mode,size,block] and row[5]==k)
        r,counters,values = audit(row)
        for tag in (f'{mode}/{size}',f'{mode}/{size}/{k}'):
            stats[tag].update(counters)
        for tag,t in values.items():
            times[f'{mode}/{size}'][tag].append(t)
        if mode=='complete':
            groups[size,block].append(r)
    bounds = defaultdict(Counter)
    for (size,block),sample in groups.items():
        check(len(sample)==4 and {r['mechanism'] for r in sample}==set(POLICIES))
        check(len({(r['actual'],r['sum']) for r in sample})==1)
        for arm in ('actual','diagonal','all'):
            seen = set()
            for r in sample:
                seen.add(r['actual'] if arm=='actual' else
                         r['diagonal'] if arm=='diagonal' else r['choice'])
            bounds[str(size)].update({arm:len(seen)})
    return dict(counts=stats,upper=bounds,projected=projection(),
                median_ns={u:{k:median(z) for k,z in v.items()} for u,v in times.items()},
                inputs=trial.pins(),packet=trial.sha256(trial.DEST.read_bytes().strip()).hexdigest())


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    doc = summarize()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    check(json.loads(OUT.read_bytes())==doc)
    print(doc['upper'])
    for k in ('complete/512','complete/262144'):
        print(k,dict(doc['counts'][k]),doc['median_ns'][k])
