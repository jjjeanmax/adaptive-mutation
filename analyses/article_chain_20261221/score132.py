"""Join the two locked schedules to interval labels, keeping the application grid fixed."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from pathlib import Path
import sys
import json

import measure132 as a
import r04control132 as fixed
from measure132 import z, RULES, STEP, MS, HERE, OFFSETS, require, sha
from stale117 import visible, DUE
from oldscore122 import counts, describe, outcome
from matched120 import prior, x
from family122 import differences

LEADS = ('lead25','lead10')
FIELDS = ('guaranteed','end_fresh','timely','answer_before_return')


def queue(offset,last,codes,costs,pad):
    require(type(pad) is int and pad>=0,'extra time')
    free = 0
    out = []
    for tick,row,cost in zip(a.ticks(last,offset),codes,costs,strict=True):
        cut = tick*STEP-offset
        require(type(cost) is int and cost>0,'duration')
        free = max(cut,free)+cost+pad
        if not (offset and tick==4):
            out.append((cut,free,row))
    require(len(out)==last-4,'schedule')
    return out


def restore(root,archive,mode,extra=False):
    corrected = archive=='r04' and mode=='bursts' and not extra
    stem = fixed.STEM if corrected else archive+'_'+mode+'132_trace'
    path = HERE/(stem+'.json')
    doc = z.read(stem)
    pins = json.loads((HERE/'pins132.json').read_bytes())
    require(sha(path)==pins[path.name] and doc['meta']==(
        fixed.pins() if corrected else a.pins(archive,mode)),'source or code changed')
    count,last = a.SIZES[archive]
    inputs = fixed.inputs(root) if corrected else a.inputs(root,archive,mode)
    all_rows = []
    for data,entries in zip(inputs,doc['runs'],strict=True):
        rows = [a.unpack(entry,data,off) for off,entry in zip(OFFSETS,entries,strict=True)]
        all_rows.append(rows)
    require(len(all_rows)==count,'missing record')
    records = a.o.earlier.read(root) if archive=='r04' else a.runs(root,'r06')
    return list(zip(records,all_rows,strict=True)),last,pins[path.name]


def intervals(ref,calls,stop):
    """Sum held q0 strictly during a q3 interval. Unknown also supersedes q0."""
    ts,qs = ref
    exposed = set()
    duration = 0
    for i,(cut,at,label) in enumerate(calls):
        if label or at>=stop:
            continue
        right = min(cut+DUE,stop,calls[i+1][1] if i+1<len(calls) else stop)
        j = bisect_right(ts,at)-1
        while j<len(ts) and ts[j]<right:
            end = min(right,ts[j+1]) if j+1<len(ts) else right
            start = max(at,ts[j])
            if qs[j]==3 and end>start:
                exposed.add(j)
                duration += end-start
            j += 1
    return exposed,duration


def match(record,timelines,output):
    items = x.ref.reads(record)
    targets = {q:x.ref.pairs(items,0,q) for q in x.TARGETS}
    if not any(targets.values()):
        return
    times = [x.clock(t['time_s']) for t in record['truth']]
    clients = x.returns_for(record,items)
    for phase,pairs in targets.items():
        for left,right in pairs:
            require(left.signature==right.signature and left.phase==0 and right.phase==phase
                    and left.role=='legit' and right.role=='agent','pair')
            key = record['run_id'],left.event,right.event
            for name,calls in timelines.items():
                seq = [(c,d,None,0,y) for c,d,y in calls]
                cuts = [c*x.SCALE for c,_,_ in calls]
                good = set(FIELDS)
                for item in (left,right):
                    at,until = x.reference(record,item,times)
                    found = prior.view(record,item,seq)
                    i = bisect_right(cuts,at)
                    found.update(timely=False,answer_before_return=False)
                    if i<len(seq):
                        cut,ready,_,_,label = seq[i]
                        found.update(timely=label==item.phase and ready*x.SCALE<until and ready<cut+DUE,
                                     answer_before_return=ready*x.SCALE<clients[item.event])
                    good.intersection_update(k for k in FIELDS if found[k])
                table = output[phase][name]
                require(key not in table,'pair reuse')
                table[key] = good


def summary_pairs(tables):
    out = {}
    for q,n in ((3,26),(5,7)):
        items = tables[q]
        ids = sorted(items['renew'])
        require(len(ids)==n and all(set(t)==set(ids) for t in items.values()),'paired denominator')
        out[str(q)] = dict(n=n,seal=a.sha256(a.pack(ids)).hexdigest(),
                           hits={k:{field:[i for i,key in enumerate(ids) if field in t[key]]
                                   for field in FIELDS} for k,t in items.items()})
    return out


def account(ref,calls,grid,stop,table,transitions):
    ts,qs = ref
    found = set()
    for i,(cut,at,q) in enumerate(calls):
        j = bisect_left(ts,cut)-1
        limit = min(ts[j+1],stop) if j+1<len(ts) else stop
        ready = at<cut+DUE
        table['request'][i%4][qs[j]][outcome(q,qs[j],ready and at<limit)]+=1
        if at>=stop:
            continue
        k = bisect_right(ts,at)-1
        table['receipt'][i%4][qs[k]][outcome(q,qs[k],ready)]+=1
        if k and q==qs[k] and ts[k]<cut and ready and at-ts[k]<=DUE:
            found.add(k)
    for i in range(1,len(qs)):
        if ts[i]<stop:
            for tag in ('all','q'+str(qs[i-1])+'_q'+str(qs[i])):
                transitions[tag].update(n=1,timely=int(i in found))
    states = []
    for i,(use,item) in enumerate(zip(grid,visible(calls,grid),strict=True)):
        j = bisect_right(ts,use)-1
        label = 'absent' if not item else outcome(item[2],qs[j],True)
        table['application'][i%4][qs[j]][label]+=1
        states.append(label)
    return states


def evaluate(data,last,archive,pad):
    stop = last*STEP
    grid = tuple(k*STEP+STEP//2 for k in range(4,last))
    stats = defaultdict(lambda:defaultdict(counts))
    transitions = defaultdict(lambda:defaultdict(Counter))
    alarms = defaultdict(set)
    families = defaultdict(lambda:defaultdict(Counter))
    intervals_hit = defaultdict(set)
    durations = Counter()
    pairs = {q:{k:{} for k in RULES} for q in (3,5)}
    clock = []
    after = Counter()
    matrices = defaultdict(Counter)
    n = len(data)
    for i,(record,series) in enumerate(data):
        ref = ts,qs = z.stats.reference(record)
        profile = record.get('profile','all') if archive=='r06' else 'all'
        family = profile,record['family']
        entries = queue(series[0],last,*series[1],pad)
        times = [at-cut for cut,at,_ in entries]
        clock.extend(times)
        after.update(too_late=sum(at>=stop for _,at,_ in entries),
                     past_use=sum(at>use for (_,at,_),use in zip(entries,grid,strict=True)))
        timelines = {}
        views = {}
        for j,k in enumerate(RULES):
            calls = [(cut,at,row[j]) for cut,at,row in entries]
            timelines[k] = calls
            views[k] = account(ref,calls,grid,stop,stats[k][profile],transitions[k])
            families[k][family].update(views[k])
            if record['scenario']==0 and any(q not in (0,6) for _,_,q in calls):
                alarms[k].add(i)
            covered,duration = intervals(ref,calls,stop)
            intervals_hit[k].update((i,v) for v in covered)
            durations[k] += duration
        if archive=='r06':
            match(record,timelines,pairs)
        for k in ('strict','fresh'):
            matrices[k].update(a0+'/'+b for a0,b in zip(views[k],views['guarded'],strict=True))
    out = {}
    for k in RULES:
        blocks = {p:describe(t) for p,t in stats[k].items()}
        passed = {field:sum(len(b[field]['passed']) for b in blocks.values())
                  for field in ('request','receipt','application')}
        totals = {field:sum((b[field]['total'] for b in blocks.values()),Counter())
                  for field in passed}
        require(totals['application'].total()==totals['request'].total()==n*len(grid)
                and totals['receipt'].total()+after['too_late']==n*len(grid),'schedule coverage')
        if archive=='r06':
            require(transitions[k]['all']['n']==2594 and transitions[k]['q3_q0']['n']==102
                    and len(blocks)==3 and len(families[k])==108,'r06 populations')
        out[k]=dict(totals=totals,profiles=blocks,passed=passed,alarms=len(alarms[k]),
                    all_passed=sum(len(b['all_passed']) for b in blocks.values()),
                    transitions=transitions[k],exposures=len(intervals_hit[k]),
                    added_exposures=len(intervals_hit[k]-intervals_hit['renew']),
                    duration_q0_in_q3_ns=str(durations[k]))
    main = out['guarded']
    hits = main['transitions']['q3_q0']['timely']
    tests = dict(all_groups=main['all_passed']==len(stats['guarded'])*6,
                 no_added_exposures=main['added_exposures']==0,
                 duration=durations['guarded']<=durations['renew'])
    if archive=='r06':
        tests['returns'] = hits>=82 and hits>out['renew']['transitions']['q3_q0']['timely']
    diff = {}
    for base in ('renew','ten','fresh','strict'):
        diff[base] = differences(tuple(families['guarded'][fid][k]-control[k]
                                 for k in ('correct','wrong')) for fid,control in families[base].items())
        if base=='strict':
            continue
        tests['correct_vs_'+base]=diff[base]['correct']>0
        tests['errors_vs_'+base]=diff[base]['wrong']<=0
        tests['alarms_vs_'+base]=not (alarms['guarded']-alarms[base])
        if base!='renew':
            tests['groups_vs_'+base] = any(main['passed'][t]>out[base]['passed'][t]
                                            for t in main['passed'])
    clock.sort()
    size = len(clock)
    timing = dict(after,n=size,median_ns=clock[size//2-1:size//2+1],
                  p95_ns=clock[(size*95-1)//100],max_ns=clock[-1],
                  expired=sum(t>=DUE for t in clock))
    return dict(results=out,delay=timing,criteria=tests,passed=all(tests.values()),
                families=diff,changes=matrices,normal=sum(r['scenario']==0 for r,_ in data),
                pairs=summary_pairs(pairs) if archive=='r06' else {})


def score(root,archive,mode,extra=False):
    data,last,pin = restore(root,archive,mode,extra)
    report = dict(archive=archive,mode=mode,off_plan=extra,sha256=pin)
    for i,name in enumerate(LEADS):
        series = [(record,(OFFSETS[i],row[i])) for record,row in data]
        report[name] = {label:evaluate(series,last,archive,pad) for label,pad in
                        (('measured',0),('delay5',5*MS))}
    return report


if __name__ == '__main__':
    folder,archive,mode,*flags = sys.argv[1:]
    require(archive in a.SIZES and mode in a.m.MODES,'arguments')
    with localcontext() as ctx:
        ctx.prec = 60
        output = score(Path(folder),archive,mode)
        if archive=='r04' and mode=='bursts':
            output['different_mask'] = score(Path(folder),archive,mode,True)
        z.stats.write(archive+'_'+mode+'132_result',output,flags)
        print(archive,mode,[(k,output[k]['measured']['passed']) for k in LEADS])
