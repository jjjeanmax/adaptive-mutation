"""Passive availability of observations after interval changes on the 115/116 clocks."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from decimal import Decimal,localcontext
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify115 as v
from join115 import MS,owner,ns,require,stats,read
from support116 import possibilities
from lease116 import GRID,STEP
from lag115 import exact

STOP=24_000*MS
CUTS=tuple(i*STEP for i in range(4,481))


def packets(root,mode):
    """Recover the two anonymous input clocks and verify the 115 wire digests."""
    trace=read(mode+'115_trace')
    j=v.MODES.index(mode)
    loss,delay,drops=(Random(seed+j) for seed in (1152026,1153026,1154026))
    require(trace['mode']==mode and trace['files']=={k:v.sha(v.HERE/k) for k in v.b.FILES},
            'protocol drift')
    for n,(r,saved) in enumerate(zip(owner.runs(root,'r06'),trace['runs'],strict=True)):
        uid,scope,digest,raw,_=saved
        batches,counts=v.server(r['events'],mode,loss,delay)
        aux,_=v.clients(r['clients'],drops)
        require(r['run_id']==uid and counts==scope and v.packets(n,batches,aux)==digest,
                'wrong stream or digest')
        rows=v.p.decode(raw)
        v.validate(rows)
        done=[]
        t=0
        for cut,z in zip(CUTS,rows,strict=True):
            t=max(t,cut)+z[1]
            done.append(t)
        yield r,batches,aux,done


def intervals(ref):
    ts,qs=ref
    require(len(ts)==len(qs) and ts==sorted(set(ts)) and 0<=ts[0]<CUTS[0],'reference')
    for i,(start,stop,q) in enumerate(zip(ts,[*ts[1:],STOP],qs,strict=True)):
        if start>=STOP:
            continue
        require(q in range(6) and (i==0 or q!=qs[i-1]),'bad interval')
        yield i,start,min(stop,STOP),q


def windows(start,stop):
    """First stand-alone request, first use, first valid pair and every use."""
    first=bisect_right(CUTS,start)
    if first<len(CUTS) and CUTS[first]<=stop:
        yield 'first_request',first,CUTS[first]
    a,z=bisect_left(GRID,start),bisect_left(GRID,stop)
    if a<z:
        yield 'first_use',a,GRID[a]
        joint=max(first,a)
        if joint<z:
            yield 'first_joint',joint,GRID[joint]
        for j in range(a,z):
            yield 'all_uses',j,GRID[j]


def clocks(r,batches,aux):
    """Group anonymous records by origin, before attaching either actor."""
    stamps={ns(c['time_s']):exact(c['time_s']) for c in r['clients']}
    require(len(stamps)==len(r['clients']),'client timestamp collision')
    records=[]
    for i,(batch,group,t) in enumerate(zip(batches,aux,CUTS,strict=True)):
        for e in batch:
            born,arrive=exact(e['occurred_s']),exact(e['received_s'])
            require(born<=arrive<t and (i==0 or arrive>=CUTS[i-1]),'HTTP or side-channel clock')
            records.append((born,arrive,i,e['source'],ns(e['occurred_s'])))
        for arrive,stamp,_,_ in group['regular']:
            require(stamp+STEP==arrive<t and (i==0 or arrive>=CUTS[i-1]),'return clock')
            records.append((stamps[stamp],arrive,i,'client',stamp))
    return records


def partition(rows,start,stop):
    """Only records that arrived strictly before stop are eligible."""
    fresh=[]
    previous=[]
    for born,at,i,kind,key in rows:
        if start<=at<stop:
            (fresh if born>=start else previous).append((at,i,kind,key))
    return fresh,previous


def roles(r):
    """Offline only. Match all feasible direct records to their return on one client."""
    possible=possibilities(r)
    direct=owner.direct(r)
    labels={}
    times={}
    for c in r['clients']:
        t=ns(c['time_s'])
        labels['client',t]='client_'+c['actor']
        candidates={choice[t] for choice in possible[t]}
        times[t]=tuple(exact(direct[i]['occurred_s']) for i in candidates)
    callers=defaultdict(set)
    for t,block in possible.items():
        for choice in block:
            callers[choice[t]].add(labels['client',t][7:])
    for i,e in enumerate(r['events']):
        if e['source']!='http':
            continue
        key='http',ns(e['occurred_s'])
        require(key not in labels,'HTTP timestamp collision')
        if i not in direct:
            labels[key]='internal'
        else:
            require(callers[i],'unknown direct')
            labels[key]='direct_'+(next(iter(callers[i])) if len(callers[i])==1 else 'ambiguous')
    return labels,times


def earliest(fresh,previous,start,lookup):
    """First input availability by type. The original source channels never see tags."""
    labels,times=lookup
    first={}
    for at,i,kind,key in fresh:
        tag=labels[kind,key] if kind in ('http','client') else kind
        tags=['any',tag]
        if kind=='client':
            # A recently registered return can describe an older service operation.
            if all(t>=start for t in times[key]):
                tags.append('same_'+tag)
            elif all(t<start for t in times[key]):
                tags.append('old_return')
            else:
                tags.append('uncertain_return')
        for k in tags:
            first[k]=min(first.get(k,(at,i)),(at,i))
    if previous:
        first['inflight']=min((at,i) for at,i,_,_ in previous)
    return first


def count(first,until,done=None):
    """Times are strict for observations. A packet completed exactly at use is available."""
    tags={k for k,(at,i) in first.items() if at<until and (done is None or done[i]<=until)}
    data=Counter(n=1)
    data.update(tags)
    data['none']=int('any' not in tags)
    data['prior_only']=int('inflight' in tags and 'any' not in tags)
    data['unassigned_only']=int('any' in tags and not any(k.startswith(('client_','direct_')) for k in tags))
    for role,other in (('agent','legit'),('legit','agent')):
        own=bool({'client_'+role,'direct_'+role}&tags)
        counterpart=bool({'client_'+other,'direct_'+other}&tags)
        data['no_'+role]=int(not own)
        data['none_even_ambiguous_'+role]=int(not own and 'direct_ambiguous' not in tags)
        data['no_same_'+role]=int(not ({'same_client_'+role,'direct_'+role}&tags))
        data['other_present_no_'+role]=int(not own and counterpart)
        data['without_return_'+role]=int('client_'+role not in tags)
    return data


def original(r,ref,lookup):
    """Zero-delay, no-loss upper bound on the same recorded occurrences, not on accuracy."""
    labels,_=lookup
    pool=[(exact(e['occurred_s']),labels.get(('http',ns(e['occurred_s'])))
           if e['source']=='http' else e['source']) for e in r['events']]
    pool.extend((exact(c['time_s']),'client_'+c['actor']) for c in r['clients'])
    pool.sort()
    ts=[t for t,k in pool]
    for i,start,stop,q in intervals(ref):
        if not i:
            continue
        x=Counter(n=1)
        for ms in (50,100,150,200,250):
            lo,hi=bisect_left(ts,start),bisect_left(ts,min(stop,start+ms*MS))
            tags={k for t,k in pool[lo:hi]}
            own=bool({'client_agent','direct_agent'}&tags)
            x[f'no_agent_{ms}']+=not own
            x[f'none_even_ambiguous_agent_{ms}']+=not own and 'direct_ambiguous' not in tags
            x[f'no_legit_{ms}']+=not ({'client_legit','direct_legit'}&tags)
        yield q,x


def accumulate(dest,first,start,stop,done):
    dest['coverage']['intervals']+=1
    dest['end'].update(count(first,stop))
    for delta in (50,100,150,200,250):
        bound=start+delta*MS
        dest['coverage'][f'shorter_{delta}']+=int(stop<bound)
        dest[f'by{delta}'].update(count(first,min(stop,bound)))
    for k,i,t in windows(start,stop):
        dest['coverage'][k]+=1
        if k=='first_request':
            dest[k].update(count(first,t))
            continue
        cut=CUTS[i]
        dest['coverage'][k+'_cut_before_or_equal']+=int(cut<=start)
        dest[k+'_cut'].update(count(first,cut))
        dest[k].update(count(first,t))
        dest[k+'_processed'].update(count(first,t,done))


def merged(by_key):
    out=defaultdict(Counter)
    for row in by_key:
        for key,c in row.items():
            out[key].update(c)
    return dict(out)


def compact(row):
    """Keep the per-edge appendix small. Full channel counts are in the pooled tables."""
    fields=('n','none','no_agent','no_legit','other_present_no_agent','other_present_no_legit',
            'none_even_ambiguous_agent','none_even_ambiguous_legit','no_same_agent','no_same_legit',
            'without_return_agent','without_return_legit','prior_only')
    return {k:{name:c[name] for name in fields} for k,c in row.items()
            if k in ('first_use','first_use_cut','first_request','by250','end')}


def audit(root,mode):
    name=mode+'115_trace.json'
    pin=v.sha(v.HERE/name)
    known=read('cause116_result')[mode]
    require(pin==known['trace'],'trace reference')
    data=defaultdict(lambda:defaultdict(Counter))
    streams=Counter()
    raw=defaultdict(Counter)
    for r,batches,aux,done in packets(root,mode):
        ref=stats.reference(r)
        ts,qs=ref
        records=clocks(r,batches,aux)
        rows=[(i,start,stop,q,*partition(records,start,stop)) for i,start,stop,q in intervals(ref)]
        lookup=roles(r)
        for target,c in original(r,ref,lookup):
            raw[f'q{target}'].update(c)
            if target>=2:
                raw['q2_through_q5'].update(c)
        streams['total']+=1
        streams['with_change']+=len(rows)>1
        streams['after_stop_boundaries']+=sum(t>=STOP for t in ts)
        for i,start,stop,q,fresh,old in rows:
            key='initial' if i==0 else f'q{qs[i-1]}_q{q}'
            first=earliest(fresh,old,start,lookup)
            accumulate(data[key],first,start,stop,done)
    all_rows=merged(data.values())
    require(streams['total']==216 and all_rows['all_uses']['n']==known['n']==216*len(GRID)
            and v.sha(v.HERE/name)==pin,'population or trace')
    initial=data.pop('initial')
    switches=merged(data.values())
    for row in (all_rows,switches,initial):
        for k in ('first_use','first_joint','all_uses'):
            for key in ('none','no_agent','no_legit'):
                require(row[k][key]<=row[k+'_cut'][key]<=row[k+'_processed'][key],'delivery order')
    def targets(sequence):
        return merged(row for k,row in data.items() if int(k[-1]) in sequence)
    require(sum(c['n'] for k,c in raw.items() if k!='q2_through_q5')==switches['coverage']['intervals'],
            'raw transitions')
    return dict(trace=pin,streams=streams,original=raw,all_intervals=all_rows,transitions=switches,
                into_active=targets(range(1,6)),into_q2_through_q5=targets(range(2,6)),
                into_q0=targets([0]),
                initial=compact(initial),edges={k:compact(vv) for k,vv in data.items()},
                into={f'q{q}':compact(targets([q])) for q in range(6)})


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result={mode:audit(Path(folder),mode) for mode in v.MODES}
        require(result['single']['original']==result['bursts']['original'],'different source')
        stats.write('latency117_result',result,flags)
