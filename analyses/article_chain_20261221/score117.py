"""Independent event pairing, sealed request verification and paired phase evaluation."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure117 as m
from verify114 import packets, validate
from score115 import b, s, stats, read, require, study, clocks, reference
from stale117 import visible, classify, GRID, summarize
from visible111 import _timeline


def identify(events, clients, end, mode):
    """Enumerate pairs in event order, resolving collisions before checking flow records."""
    cutoff=end-(250_000_000 if mode=='slow' else 150_000_000)
    obs=sorted((round(e['occurred_s']*1e9),j,e) for j,e in enumerate(events)
               if e['source']=='http' and 'local_ref' in e and e['status']//100==2)
    flows=[round(e['occurred_s']*1e9) for e in events if e['source']=='flow']
    candidates=set()
    for i,(right,_,r) in enumerate(obs):
        if right<cutoff or r['method'] not in ('GET','POST'):
            continue
        left=[t for t,_,l in obs[:i] if right-3_000_000<=t<right and
              l['method']==r['method'] and l['local_ref'][0]!=r['local_ref'][0]]
        if len(left)!=1 or (mode!='no_flow' and sum(left[0]<=t<=right for t in flows)!=1):
            continue
        q={'GET':5,'POST':4}[r['method']]
        if mode!='no_client':
            links=[(u,lane) for _,u,lane,z in clients if z==r['status'] and right<=u<=right+10_000_000]
            if len(links)!=1:
                continue
            t,who=links[0]
            prev=[u for _,u,lane,z in clients if who==lane and t-50_000_000<=u<t]
            if mode!='no_history' and len(prev)!=5-q:
                continue
        candidates.add(q)
    if len(candidates)==1:
        q=candidates.pop()
        if mode not in ('only4','only5') or mode=='only'+str(q):
            return q
    return None


def selector(batches,aux,rows):
    cache={}
    def choose(log,i,mode):
        if mode=='agree':
            return reference(log,i,mode)
        k,q=reference(log,i,'confirm')
        if mode=='confirm' or not rows[i][-1] or i==len(log)-1:
            return k,q
        known=set(log[i][3:5])-{6}
        if len(known)!=1 or (k==i and mode!='dispute'):
            return k,q
        channel={'instant':'zero','loss':'loss','slow':'slow'}.get(mode,'regular')
        key=i,channel,mode if mode in ('no_flow','no_client','no_history') else 'pair'
        if key not in cache:
            lo=max(0,i-6)
            events=[e for group in batches[lo:i+1] for e in group]
            clients=[c for a in aux[lo:i+1] for c in a[channel]]
            cache[key]=identify(events,clients,(i+4)*s.STEP,mode if mode not in ('only4','only5') else 'pair')
        tag=cache[key]
        if tag and k>i and tag in known and mode!=('only4' if tag==5 else 'only5'):
            return i,tag
        if tag and k==i and mode=='dispute' and 6 in log[i][3:5] and q==tag-1 and q in known:
            return i,6
        return k,q
    return choose


def checked(folder,mode):
    trace=read(mode+'117_trace')
    prev=read(mode+'115_trace')
    require(mode in m.CONDITIONS and trace['mode']==mode and
            trace['files']=={k:m.sha(m.HERE/k) for k in m.FILES},'plan or code drift')
    require(read('verify115_result')[mode]['trace']==m.sha(m.HERE/(mode+'115_trace.json')),
            'previous score audit')
    for n,(stream,saved,old) in enumerate(zip(m.streams(folder,mode),trace['runs'],prev['runs'],strict=True)):
        r,events,scope,aux=stream
        uid,expected,stamp,raw,pins=saved
        batches=[batch for _,batch in b.slices(events,b.GRID)]
        require(uid==r['run_id'] and expected==scope and packets(n,batches,aux)==stamp
                and saved[:3]==old[:3] and set(pins)==set(m.RULES),'input binding')
        rows=s.p.decode(raw)
        validate(rows)
        require([v[2:] for v in rows]==[v[2:] for v in s.p.decode(old[3])],'model evidence drift')
        log,rx,_=s.timed([z[:6] for z in rows])
        choose=selector(batches,aux,rows)
        require(all(pins[k]==old[4][k] for k in ('agree','confirm')),'base drift')
        calls={k:s.old.replay(log,rx,k,pins[k],selector=choose) for k in m.RULES}
        require(rx==clocks(rows)['total'],'timing')
        yield r,calls,rx,clocks(rows)['parsed'],scope


def transitions(ref,calls):
    """Count only accepted and still valid replies, for requests within the new phase."""
    ts,qs=ref
    held=_timeline(calls)[0]
    first={}
    for at,i,q in held:
        cut=(i+4)*s.STEP
        j=bisect_right(ts,at)-1
        if j>0 and ts[j]<cut and at<cut+s.DUE and qs[j]==q:
            first.setdefault(j,at-ts[j])
    return {(j,q):first.get(j) for j,q in enumerate(qs) if j>0 and ts[j]<s.STOP}


def record(ref,calls,profile,dest):
    observed=[(cut,t,q) for cut,t,_,_,q in calls]
    seen=list(visible(observed,GRID))
    outcomes=[]
    ts,qs=ref
    for i,(t,v) in enumerate(zip(GRID,seen,strict=True)):
        q=qs[bisect_right(ts,t)-1]
        state=classify(ref,t,v)[0]
        dest[profile,q,i%4][state]+=1
        outcomes.append(state)
    return outcomes


def gate(rule,base,new_alarms):
    failed=lambda row:{tuple(r[:2]) for r in row['failed']}
    hit=[rule['phase'][q]['hit']-base['phase'][q]['hit'] for q in (4,5)]
    tests=dict(more_hit=sum(hit)>0, neither_lost=min(hit)>=0,
               no_new_routine_alarm=new_alarms==0,
               no_more_grid_errors=rule['grid']['total']['wrong']<=base['grid']['total']['wrong'],
               retain_groups=not (failed(rule)-failed(base)))
    for q in (0,3):
        tests[f'no_more_q{q}_errors']=rule['phase'][q]['wrong']<=base['phase'][q]['wrong']
    return dict(passed=all(tests.values()),criteria=tests,extra_alerts=new_alarms,
                absolute=not rule['failed'],application=rule['grid']['passed']==18)

def score(folder,mode):
    group=[]
    grid={k:defaultdict(Counter) for k in m.RULES}
    changes={k:Counter() for k in m.RULES}
    intervals={k:[Counter() for _ in range(6)] for k in m.RULES}
    alarms={k:set() for k in m.RULES}
    counts=Counter()
    for r,calls,rx,parsed,scope in checked(folder,mode):
        ref=stats.reference(r)
        profile,normal=r['profile'],r['scenario']==0
        group.append((profile,normal,ref,calls,parsed))
        counts.update(streams=1,cuts=len(rx),responses=len(rx)*len(m.RULES),raw=scope[0],lost=scope[1],
                      late_input=scope[2])
        base=calls['confirm']
        accepted=transitions(ref,base)
        ordinary=record(ref,base,profile,grid['confirm'])
        for k,rows in calls.items():
            if normal and any(q not in (0,6) for _,_,_,_,q in rows):
                alarms[k].add(r['run_id'])
            outcomes=ordinary if k=='confirm' else record(ref,rows,profile,grid[k])
            c=changes[k]
            for a,z in zip(ordinary,outcomes,strict=True):
                if a!=z:
                    c[a+'/'+z]+=1
            for key,lag in transitions(ref,rows).items():
                q=key[1]
                tally=intervals[k][q]
                before=accepted[key]
                prior=before is not None and before<=s.DUE
                hit=lag is not None and lag<=s.DUE
                tally.update(n=1,hit=int(hit),added=int(hit and not prior),lost=int(not hit and prior),
                             late=int(lag is not None and not hit),missing=int(lag is None))
            for prev,now in zip(base,rows,strict=True):
                if prev!=now:
                    c['amended']+=1
                    c['earlier']+=now[1]<prev[1]
                    c['replaced']+=now[4]!=prev[4]
                    if k!='agree':
                        require(now[3]==0 and (now[4] in (4,5) and prev[3]>0 or
                                k=='dispute' and now[4]==6 and prev[3]==0),'illegal edit')
        if len(group)%72==0:
            print(mode,len(group),flush=True)
    require(len(group)==216,'population')
    results={}
    for k in m.RULES:
        item=study.score(group,k,'total')
        item.pop('changes')
        item['changes_vs_confirm']=changes[k]
        item['transitions']=intervals[k]
        extra=summarize(grid[k])
        extra['total']=sum(grid[k].values(),Counter())
        extra['phase']=[sum((c for (_,j,_),c in grid[k].items() if j==q),Counter()) for q in range(6)]
        item['grid']=extra
        require(item['alerts']['alarm']==len(alarms[k]),'alarm')
        require(sum(c['n'] for c in intervals[k])==2594,'intervals')
        results[k]=item
    checks={k:gate(item,results['confirm'],len(alarms[k]-alarms['confirm']))
            for k,item in results.items() if k not in ('agree','confirm')}
    return dict(trace=m.sha(m.HERE/(mode+'117_trace.json')),counts=counts,results=results,checks=checks)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        stats.write(mode+'117_result',score(Path(folder),mode),flags)
