"""Retrospective audit of all linked advances. The replay has no role or truth inputs."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import ownership108 as owner
from score115 import b,chooser,s,read,require,stats
from verify115 import packets,validate

MS=1_000_000
ROLES=('consistent','ambiguous','other_actor','other_return','internal')
EXTRAS=('lost_http','late_http','late_client','direct_http','internal_http')


def ns(t):
    return round(t*1_000_000_000)


def frozen(root,mode,trace):
    """Check inputs and both answer streams before looking at original associations."""
    require(mode==trace['mode'] and trace['files']=={k:b.sha(b.HERE/k) for k in b.FILES},
            'protocol drift')
    for n,(stream,saved) in enumerate(zip(b.streams(root,mode),trace['runs'],strict=True)):
        r,events,scope,aux=stream
        uid,expected,stamp,raw,pins=saved
        batches=[batch for _,batch in b.slices(events,b.GRID)]
        require(uid==r['run_id'] and scope==expected and stamp==packets(n,batches,aux),
                'record identity')
        rows=s.p.decode(raw)
        validate(rows)
        log,rx,_=s.timed([z[:6] for z in rows])
        select=chooser(batches,aux,rows,log)
        base,new=(s.old.replay(log,rx,m,pins[m],selector=select) for m in ('confirm','linked'))
        yield r,events,batches,aux,base,new


def paths(http,clients,end):
    """Enumerate *all* eligible lane tails from the delivered prefix, with both endpoints."""
    groups=defaultdict(list)
    by_return=defaultdict(list)
    by_http=Counter()
    for at,t,lane,z in clients:
        require(t+50*MS==at<end,'regular client prefix')
        groups[lane].append((t,z))
        for u,verb,status,ref in http:
            if z==status and t-10*MS<=u<=t:
                by_return[t].append((u,verb,ref))
                by_http[u]+=1
    out=defaultdict(list)
    for lane in groups.values():
        lane.sort()
        if end-lane[-1][0]>100*MS:
            continue
        for q,n,verb in ((2,2,'POST'),(3,3,'GET')):
            tail=lane[-n:]
            if len(tail)!=n or any(not 50*MS<=y[0]-x[0]<=250*MS for x,y in zip(tail,tail[1:])):
                continue
            if not all((z in (401,403) if q==2 else z//100==2) for _,z in tail):
                continue
            picks=[by_return[t][0] for t,_ in tail if len(by_return[t])==1]
            if len(picks)!=n or any(by_http[u]!=1 or v!=verb or ref is None for u,v,ref in picks):
                continue
            if len({ref[0] for _,_,ref in picks})==1 and len({ref[1] for _,_,ref in picks})==(1 if q==2 else 3):
                out[q].append(tuple((t,u) for (t,_),(u,_,_) in zip(tail,picks)))
    return dict(out)


def selected(batches,aux,i,q):
    end=(i+4)*b.STEP
    lo=max(0,i-15)
    http=[(ns(e['occurred_s']),e['method'],e['status'],e.get('local_ref'))
          for batch in batches[lo:i+1] for e in batch
          if e['source']=='http' and ns(e['occurred_s'])>=end-710*MS]
    clients=[c for a in aux[lo:i+1] for c in a['regular'] if c[1]>=end-710*MS]
    options=paths(http,clients,end)
    require(set(options)=={q},'accelerated without sole phase support')
    return options[q]


class Journal:
    """Offline reconstruction using only the current stream. No phase labels are read."""
    def __init__(self,r,events):
        self.http={ns(e['occurred_s']):(i,e) for i,e in enumerate(r['events']) if e['source']=='http'}
        self.returns={ns(c['time_s']):c for c in r['clients']}
        require(len(self.http)==sum(e['source']=='http' for e in r['events']) and
                len(self.returns)==len(r['clients']),'ambiguous raw timestamp')
        self.arrival={}
        for e in events:
            if e['source']=='http':
                u=ns(e['occurred_s'])
                _,orig=self.http[u]
                require(u not in self.arrival and all(e[k]==orig[k] for k in ('status','method','occurred_s')),
                        'cannot recover original HTTP')
                self.arrival[u]=e['received_s']
        self.roles=owner.compatibility(owner.direct(r),r['clients'])
        self.previous={}
        last={}
        for t,c in sorted(self.returns.items()):
            self.previous[t]=last.get(c['actor'],float('-inf'))
            last[c['actor']]=c['time_s']

    def link(self,t,u,cut):
        """Keep time-window uniqueness separate from compatibility with direct returns."""
        idx,e=self.http[u]
        c=self.returns[t]
        z=c['status']
        require(e['status']==z and 0<=t-u<=10*MS and t+50*MS<cut and
                self.arrival[u]<cut/1e9,'selected link not in prefix')
        if idx not in self.roles:
            role='internal'
        else:
            actor=self.roles[idx][0]
            if actor=='ambiguous':
                role='ambiguous'
            elif actor!=c['actor']:
                role='other_actor'
            elif not self.previous[t]<e['received_s']<c['time_s']:
                role='other_return'
            else:
                role='consistent'
        extras=set()
        for v,(j,f) in self.http.items():
            if v!=u and t-10*MS<=v<=t and f['status']==z:
                require(v not in self.arrival or self.arrival[v]>=cut/1e9,'visible HTTP alternative')
                extras.add('lost_http' if v not in self.arrival else 'late_http')
                extras.add('direct_http' if j in self.roles else 'internal_http')
        for v,f in self.returns.items():
            if v!=t and u<=v<=u+10*MS and f['status']==z:
                require(v+50*MS>=cut,'visible client alternative')
                extras.add('late_client')
        return role,extras


def assess(journal,options,q,cut):
    """One unit per accelerated decision. Inspect every supporting chain if lanes tie."""
    c=Counter(n=1,chains=len(options),multi_lane=int(len(options)>1))
    records=Counter()
    categories=set()
    reasons=set()
    for seq in options:
        service=[journal.http[u][1] for t,u in seq]
        require(len(seq)==q and len({journal.returns[t]['actor'] for t,u in seq})==1 and
                len({e['target'] for e in service})==1 and
                len({e['path'] for e in service})==(1 if q==2 else 3) and
                all(e['method']==('POST' if q==2 else 'GET') for e in service),'original shape')
        good=unique=True
        for t,u in seq:
            role,extras=journal.link(t,u,cut)
            categories.add(role)
            reasons.update(extras)
            records['n']+=1
            records[role]+=1
            records['unique']+=not extras
            records.update(extras)
            good &= role=='consistent'
            unique &= not extras
        c['consistent_chains']+=good
        c['unique_chains']+=unique
        c['unique_and_consistent_chains']+=good and unique
    c['all_consistent']=int(categories=={'consistent'})
    c['all_unique']=int(not reasons)
    c['unique_and_consistent']=int(not reasons and categories=={'consistent'})
    c.update(reasons)
    c.update('has_'+key for key in categories if key!='consistent')
    return c,records


def audit(root,mode):
    name=mode+'115_trace'
    pin=b.sha(b.HERE/(name+'.json'))
    out={q:dict(decisions=Counter(dict.fromkeys([*EXTRAS,*('has_'+v for v in ROLES[1:])],0)),
                links=Counter(dict.fromkeys((*ROLES,*EXTRAS),0))) for q in (2,3)}
    counts=Counter()
    for r,events,batches,aux,base,new in frozen(root,mode,read(name)):
        counts['streams']+=1
        journal=Journal(r,events)
        seen=defaultdict(set)
        for i,(before,after) in enumerate(zip(base,new,strict=True)):
            counts['requests']+=1
            if before==after:
                continue
            cut,at,_,off,q=after
            require(cut==before[0]==(i+4)*b.STEP and off==0 and before[3] in (1,2)
                    and q in (2,3) and at<before[1],'not an advance')
            options=selected(batches,aux,i,q)
            c,links=assess(journal,options,q,cut)
            c['advance_'+str(before[3])]+=1
            out[q]['decisions'].update(c)
            out[q]['links'].update(links)
            counts['advanced']+=1
            for seq in options:
                seen[q].update(seq)
        counts['streams_with_advance']+=bool(seen)
        for q,edges in seen.items():
            out[q]['decisions']['streams']+=1
            out[q]['links']['distinct']+=len(edges)
    require(counts['streams']==216 and counts['requests']==216*477 and pin==b.sha(b.HERE/(name+'.json')),
            'population or trace')
    require(counts['advanced']==sum(row['decisions']['n'] for row in out.values()),'denominator')
    for q,row in out.items():
        links=row['links']
        require(sum(links[k] for k in ROLES)==links['n']==q*row['decisions']['chains'],
                'link counts')
    return dict(trace=pin,counts=counts,q2=out[2],q3=out[3])


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    result={mode:audit(Path(folder),mode) for mode in ('single','bursts')}
    for mode,data in result.items():
        print(mode,data['counts'])
    stats.write('join115_result',result,flags)
