"""Compare every rule on a shared queue. Only the scorer reads reference intervals."""
from bisect import bisect_right
from collections import Counter,defaultdict
from decimal import localcontext
from pathlib import Path
import sys
import measure134 as m
from measure134 import a,z,sha,pack,require,HERE
import score132 as s
import score133 as prior


def join(folder,archive,mode):
    name=archive+'_'+mode+'134_trace'
    pin=z.read('pins134')[name+'.json']
    require(sha(HERE/(name+'.json'))==pin,'archive seal')
    raw=z.read(name)
    require(raw['meta']==m.pins(archive,mode),'broken link')
    series=[]
    n,last=m.SIZES[archive]
    for args,saved in zip(m.inputs(folder,archive,mode),raw['runs'],strict=True):
        series.append(m.restore(saved,*args))
    require(len(series)==n,'population')
    if archive=='r05':
        rows=m.val.fit.f.partition(folder,'test')
    else:
        rows=a.o.earlier.read(folder) if archive=='r04' else a.runs(folder,'r06')
    return list(zip(rows,series,strict=True)),last,pin


def evaluate(items,last,archive,pad,*,rules=None,compare=None):
    stop=last*a.STEP
    grid=tuple(t*a.STEP+a.STEP//2 for t in range(4,last))
    groups=defaultdict(lambda:defaultdict(s.counts))
    trans=defaultdict(lambda:defaultdict(Counter))
    exposures,alarms=defaultdict(set),defaultdict(set)
    duration=Counter()
    families=defaultdict(lambda:defaultdict(Counter))
    changes=defaultdict(Counter)
    if rules is None:
        rules=('strict',*m.RULES) if archive=='r05' else m.NAMES
    require(len(set(rules))==len(rules) and {'combined','strict'}<=set(rules),'rule names')
    if compare is not None:
        require('prior' in rules,'comparison missing')
    pairs={q:{k:{} for k in rules} for q in (3,5)}
    clock=[]
    total=Counter()
    for i,(r,stream) in enumerate(items):
        ref=ts,qs=z.stats.reference(r)
        profile=r['profile'] if archive=='r06' else 'all'
        sample=profile,r['family']
        entries=s.queue(m.SHIFT,last,*stream,pad)
        require(all(len(y)==len(rules) for _,_,y in entries),'rule count')
        clock.extend(b-c for c,b,_ in entries)
        total.update(too_late=sum(b>=stop for _,b,_ in entries),
                     past_use=sum(b>t for (_,b,_),t in zip(entries,grid,strict=True)))
        lines={}
        views={}
        for j,k in enumerate(rules):
            calls=[(t,b,y[j]) for t,b,y in entries]
            lines[k]=calls
            views[k]=s.account(ref,calls,grid,stop,groups[k][profile],trans[k])
            families[sample][k].update(views[k])
            if r['scenario']==0 and any(v not in (0,6) for _,_,v in calls):
                alarms[k].add(i)
            covered,d=s.intervals(ref,calls,stop)
            exposures[k].update((i,v) for v in covered)
            duration[k]+=d
        if archive=='r06':
            s.match(r,lines,pairs)
        for t,x,y in zip(grid,views['strict'],views['combined'],strict=True):
            if x!=y:
                changes[profile+'/q'+str(qs[bisect_right(ts,t)-1])][x+'/'+y]+=1
        if compare is not None:
            for t,x,y in zip(grid,views['prior'],views['combined'],strict=True):
                if x!=y:
                    compare[profile+'/q'+str(qs[bisect_right(ts,t)-1])][x+'/'+y]+=1
    n=len(clock)
    require(n==len(grid)*len(items) and len(families)*2==len(items),'coverage')
    output={}
    for k in rules:
        blocks={profile:s.describe(x) for profile,x in groups[k].items()}
        passed={t:sum(len(b[t]['passed']) for b in blocks.values())
                for t in ('application','request','receipt')}
        totals={t:sum((b[t]['total'] for b in blocks.values()),Counter()) for t in passed}
        require(totals['application'].total()==totals['request'].total()==n and
                totals['receipt'].total()+total['too_late']==n,'counts')
        if archive!='r05':
            require(trans[k]['all']['n']==(2594 if archive=='r06' else 270)
                    and trans[k]['q3_q0']['n']==(102 if archive=='r06' else 12),'transitions')
        output[k]=dict(totals=totals,profiles=blocks,passed=passed,alarms=len(alarms[k]),
                       all_passed=sum(len(b['all_passed']) for b in blocks.values()),
                       transitions=trans[k],exposures=len(exposures[k]),
                       new_vs_strict=len(exposures[k]-exposures['strict']),
                       new_alarms=len(alarms[k]-alarms['strict']),duration_ns=str(duration[k]))
    added={k:s.differences(tuple(entry['combined'][field]-entry[k][field] for field in ('correct','wrong'))
                           for entry in families.values()) for k in rules}
    if archive=='r05':
        g=output['combined']
        checks=dict(groups=g['all_passed']==6,correct_strict=added['strict']['correct']>=0,
                    wrong_strict=added['strict']['wrong']<=0,alarms_strict=g['new_alarms']==0,
                    exposure_strict=g['new_vs_strict']==0,duration_strict=duration['combined']<=duration['strict'])
    else:
        def alias(d):
            return dict(d,episode=d['combined'])
        checks=prior.gate(archive,alias(output),added,alias(exposures),alias(alarms))
    clock.sort()
    total.update(n=n,max_ns=clock[-1],p95_ns=clock[(n*95-1)//100],expired=sum(t>=s.DUE for t in clock))
    return dict(results=output,delay=dict(total),criteria=checks,passed=all(checks.values()),
                median_pair_ns=clock[n//2-1:n//2+1],families=added,changes=changes,
                normal=sum(r['scenario']==0 for r,_ in items),pairs=prior.matched(pairs) if archive=='r06' else {})


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']) and mode in a.m.MODES,'arguments')
    with localcontext() as ctx:
        ctx.prec=60
        for archive in m.SIZES:
            data,last,pin=join(Path(folder),archive,mode)
            doc=dict(archive=archive,mode=mode,sha256=pin)
            for key,pad in [('measured',0),('delay5',5000000)]:
                doc[key]=evaluate(data,last,archive,pad)
                print(archive,mode,key,doc[key]['passed'],doc[key]['results']['combined']['all_passed'],flush=True)
            z.stats.write(archive+'_'+mode+'134_result',doc,flags)
