"""Join the sealed codes to interval truth only after reconstructing the shared clocks."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
import measure121 as m
from measure121 import z,require,sha,HERE,ALL,STEP
from stale117 import GRID,visible,DUE
import matched120 as pairs


def restore(root,mode):
    trace=z.read(mode+'121_trace')
    require(trace['mode']==mode and trace['weights']==m.PIN and trace['files']==m.binding(mode)
            and len(trace['runs'])==216,'inputs')
    costs=[]
    fresh=[]
    for (r,agree,messages,raw),saved in zip(m.streams(root,mode),trace['runs'],strict=True):
        codes,extra=m.decode(saved[1]),m.decode(saved[2])
        require(len(codes)==len(extra)==len(raw)==477 and all(type(t) is int and t>0 for t in extra)
                and all(len(row)==len(m.NAMES) and all(type(q) is int and 0<=q<=6 for q in row)
                        for row in codes),'output shape')
        updated=[[v[0]+t,v[0]+t,*v[1:]] for v,t in zip(raw,extra)]
        _,times,_=z.s.timed([r[:6] for r in updated])
        costs.extend(extra)
        answers={k:[] for k in ALL}
        for i,((tick,_,packet,renew,ten,ok),outputs) in enumerate(zip(messages,codes,strict=True)):
            require(ok or all(x==6 for x in outputs),'empty input')
            if any(part is None for part in packet['parts']):
                require(outputs==[6,6,ten,ten,ten],'fallback')
            for name,q in zip(ALL,(agree[i][4],renew,ten,*outputs),strict=True):
                off=agree[i][3] if name=='agree' else 0
                t=tick*STEP
                at=times[i+off]
                answers[name].append((t,at,z.s.old.guarded(q,t,at,i+off==476),off,q))
        fresh.append((r,answers,updated,messages))
    costs.sort()
    n=len(costs)
    require(n==103032,'population')
    return fresh,dict(n=n,median=costs[n//2-1:n//2+1],p95=costs[(95*n-1)//100],maximum=max(costs))


def match(record,answers,messages,tables):
    x=pairs.x
    items=x.ref.reads(record)
    targets={q:x.ref.pairs(items,0,q) for q in x.TARGETS}
    if not any(targets.values()):
        return
    times=[x.clock(t['time_s']) for t in record['truth']]
    clients=x.returns_for(record,items)
    projected=x.projected(record,[row[1] for row in messages])
    for q,paired in targets.items():
        for a,b in paired:
            uid=(record['run_id'],a.event,b.event)
            require(a.signature==b.signature and a.phase==0 and b.phase==q and
                    a.role=='legit' and b.role=='agent','pair')
            for name,seq in answers.items():
                table=tables[q][name]
                require(uid not in table,'pair reuse')
                rows=[]
                for item in (a,b):
                    at,limit=x.reference(record,item,times)
                    early=pairs.prior.view(record,item,seq)
                    later=x.inspect(item,at,limit,clients[item.event],projected.get(item.event),seq)
                    require(not later['query_before_return'],'client timing')
                    rows.append(dict(early,**later))
                table[uid]=pairs.both(rows)


def diagnostics(group):
    alarms={k:set() for k in ALL}
    detail={k:[Counter() for q in range(6)] for k in ALL}
    changes={k:Counter() for k in ALL}
    transitions={k:[Counter() for q in range(6)] for k in ALL}
    for r,answers,_ in group:
        ref=z.stats.reference(r)
        ts,qs=ref
        indexes=[bisect_right(ts,use)-1 for use in GRID]
        old=None
        for name,calls in answers.items():
            if r['scenario']==0 and any(q not in (0,6) for _,_,_,_,q in calls):
                alarms[name].add(r['run_id'])
            for (_,q),lag in z.score.transitions(ref,calls).items():
                transitions[name][q].update(n=1,timely=int(z.score.hit(lag)))
            states=[]
            for use,i,item in zip(GRID,indexes,visible([(t,a,q) for t,a,_,_,q in calls],GRID),strict=True):
                expected=qs[i]
                outcome=('absent' if not item else 'correct' if item[2]==expected
                         else 'unknown' if item[2]==6 else 'wrong')
                states.append(outcome)
                if r['profile']=='slower_agent' and use-ts[i]<DUE:
                    row=detail[name][expected]
                    row[outcome]+=1
                    if outcome=='wrong':
                        row['as_'+str(item[2])]+=1
            if name=='ten':
                old=states
            if old is not None:
                changes[name].update(a+'_'+b for a,b in zip(old,states) if a!=b)
    return {k:dict(first_250_slow=detail[k],transitions=transitions[k],changes_vs_ten=changes[k],
                   new_alarms_vs_ten=len(alarms[k]-alarms['ten'])) for k in ALL}


def gate(results,exposure,details):
    main,ten=results['mix'],results['ten']
    base=z.score.gate(dict(results,cadence=main),dict(exposure,cadence=exposure['mix']))
    a,b=main['grid']['total'],ten['grid']['total']
    base['conditions'].update(more_correct_vs_ten=a['correct']>b['correct'],
                 no_more_wrong_vs_ten=a['wrong']<=b['wrong'],
                 no_new_alarms_vs_ten=not details['mix']['new_alarms_vs_ten'],
                 more_groups_vs_ten=main['grid']['passed']>ten['grid']['passed'] or
                 sum(main['passed'])>sum(ten['passed']))
    base['passed']=all(base['conditions'].values())
    return base


def analyze(folder,mode):
    fresh,timing=restore(folder,mode)
    group=[(r,calls,raw) for r,calls,raw,_ in fresh]
    exposure=z.score.risk.aggregate(group,ALL)['total']
    results=z.score.evaluate(group,ALL,0,exposure)
    details=diagnostics(group)
    paired={q:{k:{} for k in ALL} for q in pairs.x.TARGETS}
    for r,calls,_,messages in fresh:
        match(r,calls,messages,paired)
    for k,item in results.items():
        d=details[k]
        require(sum(x['n'] for x in d['transitions'])==2594 and
                sum(v[t] for v in d['first_250_slow']
                    for t in ('correct','wrong','absent','unknown'))==4331,'grid')
        if k in m.NAMES:
            for src,dst in (('correct','correct'),('wrong','wrong'),('uncertain','unknown'),('absent','absent')):
                delta=item['grid']['total'][src]-results['ten']['grid']['total'][src]
                require(delta==sum(v*(int(b==dst)-int(a==dst))
                        for event,v in d['changes_vs_ten'].items() for a,b in [event.split('_')]),'changes')
    return dict(trace=sha(HERE/(mode+'121_trace.json')),extra_ns=timing,results=results,diagnostics=details,
                exposure=exposure,gate=gate(results,exposure,details)),paired


def tally(one,two):
    """Same paired criteria as 120, applied only to the eight codes timed here."""
    ids=one['ten'].keys()
    require(all(table.keys()==set(ALL) and all(t.keys()==ids for t in table.values())
                for table in (one,two)),'pair membership')
    out={}
    for field in pairs.FIELDS:
        def successes(table,k):
            return {uid for uid in ids if table[k][uid][field]}
        a={k:successes(one,k) for k in ALL}
        b={k:successes(two,k) for k in ALL}
        ref=a['renew'] & b['renew']
        out[field]={k:dict(single=len(a[k]),bursts=len(b[k]),joint=len(a[k]&b[k]),
                          gained=len((a[k]&b[k])-ref),lost=len(ref-(a[k]&b[k]))) for k in ALL}
    return out


def summary(folder):
    result=dict(retrospective=True,pairs={},modes={})
    tables=[]
    for mode in m.MODES:
        item,matched=analyze(folder,mode)
        tables.append(matched)
        result['modes'][mode]=item
        print(mode,item['gate'],flush=True)
    for q,n in ((3,26),(5,7)):
        ids=tables[0][q]['ten'].keys()
        require(len(ids)==n and all(t.keys()==ids for byq in tables for t in byq[q].values()),'cohort')
        result['pairs']['q0_q'+str(q)]=dict(n=n,metrics=tally(tables[0][q],tables[1][q]))
    return result


if __name__=='__main__':
    folder,*args=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=summary(Path(folder))
    z.stats.write('summary121',result,args)
