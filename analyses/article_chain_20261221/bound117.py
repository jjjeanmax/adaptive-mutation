"""Paired sensitivity on sealed clocks. Recompute the decision without exposing any labels."""
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score117 import (m,s,stats,read,require,study,clocks,transitions,record,summarize,
                      gate,selector,packets,validate)
from owner117 import Archive, prefixes, ns
from phase_pair_binding import BoundPair,MODES,links,records
from phase_schedule import Estimate

RULES=('confirm','pair',*MODES)


def collect(rows,batches,aux,base,original):
    """Run the actual scheduler and compare it with a subset of the committed advances."""
    engines={k:BoundPair(k) for k in MODES}
    proposed={k:[None]*len(rows) for k in MODES}
    emitted=defaultdict(list)
    for i,(_,_,_,offset,q) in enumerate(base):
        emitted[i+offset].append(Estimate(i+4,q,'observed' if q!=6 else 'uncertain'))
    candidates={}
    for i,((_,_,x,y,p4,p5,observable),batch,group,(cut,all_links)) in enumerate(
            zip(rows[:-1],batches[:-1],aux[:-1],prefixes(batches,aux),strict=True)):
        require(i<476 and cut==(i+4)*s.STEP,'cut')
        fresh=[dict(e,occurred_ns=ns(e['occurred_s'])) for e in batch]
        flags=dict(observed=bool(observable),available=True,up=True,final=False)
        for k,obj in engines.items():
            ready=obj.apply(('s','t'),i+4,x,y,emitted[i],fresh,group['regular'],**flags)
            for request,q,_ in ready:
                require(proposed[k][request-4] is None,'duplicate response')
                proposed[k][request-4]=(i,q)
        if all_links:
            lo=max(0,i-6)
            logs=list(records(dict(e,occurred_ns=ns(e['occurred_s']))
                              for batch0 in batches[lo:i+1] for e in batch0))
            clients=[c[1:] for group0 in aux[lo:i+1] for c in group0['regular']]
            subset=list(links(logs,clients,cut))
            require(Counter(all_links)==Counter(z[0] for z in subset),'original candidate mismatch')
            candidates[i]=subset
    require(i==475,'tick coverage')
    for k,obj in engines.items():
        ready=obj.apply(('s','t'),480,*rows[-1][2:4],emitted[476],[],[],observed=bool(rows[-1][-1]),
                        available=True,up=True,final=True)
        for request,q,_ in ready:
            require(proposed[k][request-4] is None,'duplicate terminal reply')
            proposed[k][request-4]=(476,q)
        require(not obj.entries and not obj.primary.entries,'open history')
        for i,(before,fast,got) in enumerate(zip(base,original,proposed[k],strict=True)):
            keep=any(equal if k=='equal' else unique for _,equal,unique in candidates.get(i,()))
            if k=='entry' and any(fast[-1] in row[2:4] for row in rows[max(0,i-10):i]):
                keep=False
            want=fast if keep else before
            require(got==(i+want[3],want[-1]),'scheduler disagreement')
    return candidates,proposed


def provenance(archive,candidates,proposed,orig,base,out):
    distinct=defaultdict(dict)
    for i,entries in candidates.items():
        cut=(i+4)*s.STEP
        labels={}
        for chain,eq,unique in entries:
            labels[chain]=archive.verify(chain,cut)
        for k in ('pair','equal','unique'):
            for chain,eq,unique in entries:
                if k=='pair' or (eq if k=='equal' else unique):
                    distinct[k][chain]=labels[chain]
        if orig[i]==base[i]:
            continue
        for k in ('pair',*MODES):
            if k!='pair' and proposed[k][i][0]!=i:
                continue
            tags=[labels[ch] for ch,eq,un in entries if k=='pair' or (eq if k=='equal' else un)]
            require(tags,'missing support')
            out[k].update(advances=1,cross=int(any('cross_client' in t for t in tags)),
                          wrong_link=int(any('wrong_forwarding' in t or 'wrong_return' in t for t in tags)),
                          hidden=int(any('hidden_competitor' in t for t in tags)),
                          genuine=int(any('resolved_both_agent' in t for t in tags)))
    for k,bucket in distinct.items():
        out[k].update(chains=len(bucket),mixed=sum('cross_client' in t for t in bucket.values()),
                      inconsistent=sum('wrong_forwarding' in t or 'wrong_return' in t for t in bucket.values()),
                      routine=sum('resolved_both_legit' in t for t in bucket.values()))


def schedules(evidence,rx):
    output={}
    for mode,codes in evidence.items():
        result=[]
        for i,(j,q) in enumerate(codes):
            cut=(i+4)*s.STEP
            at=rx[j]
            result.append((cut,at,s.old.guarded(q,cut,at,j==476),j-i,q))
        output[mode]=result
    return output


def evaluate(cohort):
    out={}
    alarms=defaultdict(set)
    for name in RULES:
        grid=defaultdict(Counter)
        periods=[Counter() for q in range(6)]
        for idx,(profile,normal,ref,calls,_) in enumerate(cohort):
            record(ref,calls[name],profile,grid)
            if normal and any(w[-1] not in (0,6) for w in calls[name]):
                alarms[name].add(idx)
            baseline=transitions(ref,calls['confirm'])
            for key,lag in transitions(ref,calls[name]).items():
                a=baseline[key]
                prior=a is not None and a<=s.DUE
                hit=lag is not None and lag<=s.DUE
                periods[key[1]].update(n=1,hit=int(hit),added=int(hit and not prior),lost=int(not hit and prior))
        data=study.score(cohort,name,'total')
        data.pop('changes')
        data['grid']=summarize(grid)
        data['grid']['total']=sum(grid.values(),Counter())
        data['transitions']=periods
        out[name]=data
        data['conditions']=gate(data,out['confirm'],len(alarms[name]-alarms['confirm']))
        data['gain_without_loss']=all(periods[q]['added'] and not periods[q]['lost'] for q in (4,5))
    return out

def audit(folder,mode):
    trace=read(mode+'117_trace')
    prev=read(mode+'117_result')
    pin=m.sha(m.HERE/(mode+'117_trace.json'))
    require(trace['mode']==mode and prev['trace']==pin and
            trace['files']=={k:m.sha(m.HERE/k) for k in m.FILES},'record drift')
    counts={k:Counter() for k in RULES[1:]}
    cohorts={'recorded':[],'extra5':[]}
    for n,(stream,saved) in enumerate(zip(m.streams(folder,mode),trace['runs'],strict=True)):
        r,events,scope,aux=stream
        uid,expected,stamp,raw,pins=saved
        batches=[batch for _,batch in m.slices(events,m.GRID)]
        require(uid==r['run_id'] and expected==scope and packets(n,batches,aux)==stamp,'input')
        rows=s.p.decode(raw)
        validate(rows)
        log,rx,_=s.timed([z[:6] for z in rows])
        choose=selector(batches,aux,rows)
        a,z=(s.old.replay(log,rx,k,pins[k],selector=choose) for k in RULES[:2])
        candidates,edits=collect(rows,batches,aux,a,z)
        signals={k:[(i+x[3],x[4]) for i,x in enumerate(v)] for k,v in zip(RULES[:2],(a,z))}
        signals.update(edits)
        delayed=clocks([[pt,total+5_000_000,*rest] for pt,total,*rest in rows])['total']
        forecasts={'recorded':schedules(signals,rx),'extra5':schedules(signals,delayed)}
        # Only the offline reviewer can see raw references and caller roles.
        provenance(Archive(r,events),candidates,edits,z,a,counts)
        ref=stats.reference(r)
        for k,c in cohorts.items():
            c.append((r['profile'],r['scenario']==0,ref,forecasts[k],None))
        if (n+1)%72==0:
            print(mode,n+1,flush=True)
    require(n==215,'streams')
    scores={k:evaluate(v) for k,v in cohorts.items()}
    for k in RULES[:2]:
        expected=prev['results'][k]
        current=scores['recorded'][k]
        require(all(expected[f]==current[f] for f in ('totals','phase','cells','failed','passed','visible','alerts'))
                and current['grid']['cells']==expected['grid']['cells'],'reproduction')
    checks={k:(v['entry']['conditions']['passed'] and v['entry']['gain_without_loss']
               and not counts['entry']['wrong_link']) for k,v in scores.items()}
    return dict(trace=pin,provenance=counts,results=scores,passed=checks)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        stats.write(mode+'117_bound',audit(Path(folder),mode),flags)
