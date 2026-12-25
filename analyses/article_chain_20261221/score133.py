"""Join the sealed supplementary answers, checking all historical inputs first."""
from bisect import bisect_right
from collections import Counter,defaultdict
from decimal import localcontext
from pathlib import Path
import sys
import measure133 as m
from measure133 import a,z,sha,pack,RULES,require,HERE
import score132 as s


def join(folder,archive,mode):
    name=archive+'_'+mode+'133_trace'
    pin=z.read('pins133')[name+'.json']
    require(sha(HERE/(name+'.json'))==pin,'archive seal')
    raw=z.read(name)
    require(raw['meta']==m.pins(archive,mode),'broken link')
    series=[]
    n,last=a.SIZES[archive]
    for args,saved in zip(m.inputs(folder,archive,mode),raw['runs'],strict=True):
        series.append(m.restore(saved,*args))
    require(len(series)==n,'population')
    rows=a.o.earlier.read(folder) if archive=='r04' else a.runs(folder,'r06')
    return list(zip(rows,series,strict=True)),last,pin


def gate(archive,results,added,active,alarms):
    g=results['episode']
    r=g['transitions']['q3_q0']
    checks=dict(groups=g['all_passed']==(18 if archive=='r06' else 6))
    if archive=='r06':
        checks['returns']=r['timely']>=82 and r['timely']>results['renew']['transitions']['q3_q0']['timely']
    for rule in ('strict','renew','ten','fresh'):
        checks['correct_'+rule]=added[rule]['correct']>=(0 if rule=='strict' else 1)
        checks['wrong_'+rule]=added[rule]['wrong']<=0
        checks['alarms_'+rule]=not (alarms['episode']-alarms[rule])
        if rule in ('strict','renew'):
            checks['exposure_'+rule]=not (active['episode']-active[rule])
            checks['duration_'+rule]=s.Decimal(g['duration_ns'])<=s.Decimal(results[rule]['duration_ns'])
        if rule in ('ten','fresh'):
            checks['groups_'+rule]=any(g['passed'][t]>results[rule]['passed'][t] for t in g['passed'])
    return checks


def matched(groups):
    output={}
    for q,n in [(3,26),(5,7)]:
        keys=sorted(groups[q]['renew'])
        require(len(keys)==n and all(set(t)==set(keys) for t in groups[q].values()),'matched cohort')
        output[str(q)]=dict(n=n,seal=m.sha256(pack(keys)).hexdigest(),
            hits={k:{field:[i for i,key in enumerate(keys) if field in t[key]] for field in s.FIELDS}
                  for k,t in groups[q].items()})
    return output


def evaluate(items,last,archive,pad):
    stop=last*a.STEP
    grid=tuple(t*a.STEP+a.STEP//2 for t in range(4,last))
    groups=defaultdict(lambda:defaultdict(s.counts))
    trans=defaultdict(lambda:defaultdict(Counter))
    exposures,alarms=defaultdict(set),defaultdict(set)
    duration=Counter()
    families=defaultdict(lambda:defaultdict(Counter))
    changes=defaultdict(Counter)
    pairs={q:{k:{} for k in RULES} for q in (3,5)}
    clock=[]
    delay=Counter()
    for i,(r,stream) in enumerate(items):
        ref=ts,qs=z.stats.reference(r)
        profile=r['profile'] if archive=='r06' else 'all'
        sample=profile,r['family']
        entries=s.queue(m.SHIFT,last,*stream,pad)
        clock.extend(b-c for c,b,_ in entries)
        delay.update(too_late=sum(b>=stop for _,b,_ in entries),
                     past_use=sum(b>t for (_,b,_),t in zip(entries,grid,strict=True)))
        lines={}
        views={}
        for j,k in enumerate(RULES):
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
        for t,x,y in zip(grid,views['strict'],views['episode'],strict=True):
            if x!=y:
                changes[profile+'/q'+str(qs[bisect_right(ts,t)-1])][x+'/'+y]+=1
    n=len(clock)
    require(n==len(grid)*len(items),'clock coverage')
    output={}
    for k in RULES:
        blocks={profile:s.describe(x) for profile,x in groups[k].items()}
        passed={t:sum(len(b[t]['passed']) for b in blocks.values())
                for t in ('application','request','receipt')}
        totals={t:sum((b[t]['total'] for b in blocks.values()),Counter()) for t in passed}
        require(totals['application'].total()==totals['request'].total()==n and
                totals['receipt'].total()+delay['too_late']==n,'counts')
        require(trans[k]['all']['n']==(2594 if archive=='r06' else 270)
                and trans[k]['q3_q0']['n']==(102 if archive=='r06' else 12),'transitions')
        output[k]=dict(totals=totals,profiles=blocks,passed=passed,alarms=len(alarms[k]),
                       all_passed=sum(len(b['all_passed']) for b in blocks.values()),
                       transitions=trans[k],exposures=len(exposures[k]),
                       new_vs_strict=len(exposures[k]-exposures['strict']),
                       new_alarms=len(alarms[k]-alarms['strict']),duration_ns=str(duration[k]))
    added={k:s.differences(tuple(entry['episode'][field]-entry[k][field] for field in ('correct','wrong'))
                           for entry in families.values()) for k in RULES[:4]}
    checks=gate(archive,output,added,exposures,alarms)
    clock.sort()
    delay.update(n=n,max_ns=clock[-1],p95_ns=clock[(n*95-1)//100],expired=sum(t>=s.DUE for t in clock))
    return dict(results=output,delay=dict(delay),criteria=checks,passed=all(checks.values()),
                median_pair_ns=clock[n//2-1:n//2+1],families=added,changes=changes,
                normal=sum(r['scenario']==0 for r,_ in items),pairs=matched(pairs) if archive=='r06' else {})


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']) and mode in a.m.MODES,'arguments')
    with localcontext() as ctx:
        ctx.prec=60
        for archive in a.SIZES:
            data,last,pin=join(Path(folder),archive,mode)
            doc=dict(archive=archive,mode=mode,sha256=pin)
            for key,pad in [('measured',0),('delay5',5000000)]:
                doc[key]=evaluate(data,last,archive,pad)
                print(archive,mode,key,doc[key]['passed'],doc[key]['results']['episode']['all_passed'],flush=True)
            z.stats.write(archive+'_'+mode+'133_result',doc,flags)
