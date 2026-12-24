"""Audit pair's input support and recovered provenance. No prediction scores or controller."""
from collections import Counter,defaultdict
from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure115 as b
from join115 import MS,ns,owner,read,require,stats
from support116 import possibilities
from verify115 import packets
from phase_service_pair import support
from score115 import s,reference

PHASES=(4,5)


def project(e,full=False):
    """The actual prefix has anonymous local service numbers, no raw target or actor."""
    if e['source']=='flow':
        return ns(e['occurred_s']),'flow',None,None
    if e['source']=='http' and e['method'] in ('GET','POST') and 200<=e['status']<300:
        return (ns(e['occurred_s']),e['method'],e['status'],
                e['target'] if full else e['local_ref'][0])
    return None


def candidates(events,clients,right):
    t,verb,z,service=right
    left=[u for u,m,_,other in events if m==verb and service!=other and t-3*MS<=u<t]
    flows=[u for u,m,_,_ in events if m=='flow' and left[0]<=u<=t] if len(left)==1 else []
    returns=[(u,lane) for u,lane,status in clients if status==z and t<=u<=t+10*MS]
    return left,flows,returns


def extract(events,clients,cut):
    """All active tuples, before any phase conflict resolution or model gate."""
    out=[]
    for right in events:
        t,verb,_,_=right
        if verb=='flow' or t<cut-150*MS:
            continue
        left,flows,returns=candidates(events,clients,right)
        if len(left)!=1 or len(flows)!=1 or len(returns)!=1:
            continue
        r,lane=returns[0]
        before=[u for u,c,_ in clients if lane==c and r-50*MS<=u<r]
        if len(before)==int(verb=='POST'):
            out.append((4 if verb=='POST' else 5,left[0],flows[0],t,r))
    return out


def prefixes(batches,aux):
    logs=[]
    clients=[]
    for i,(batch,group) in enumerate(zip(batches,aux,strict=True)):
        if i==476:  # Closing packet clears the service pair history.
            continue
        cut=(i+4)*b.STEP
        edge=cut-6*b.STEP
        logs.extend(x for e in batch if (x:=project(e)) is not None)
        logs=[x for x in logs if x[0]>=edge]
        for at,t,c,z in group['regular']:
            require(t+50*MS==at<cut,'regular channel')
            clients.append((t,c,z))
        clients=[x for x in clients if x[0]>=edge]
        found=extract(logs,clients,cut)
        phases={chain[0] for chain in found}
        expected=next(iter(phases)) if len(phases)==1 else None
        require(expected==support(logs,clients,cut,'pair'),'independent selector mismatch')
        yield cut,found


def relay(e):
    if e['source']!='http' or e['target']=='peer' or e['status']==409:
        return False
    return (e['method']=='POST' and e['path']=='/relay' or
            e['method']=='GET' and e['path'].startswith('/relay/'))


def compatible(inner,outer):
    if not relay(outer) or inner['source']!='http' or inner['target']!='peer':
        return False
    if any(inner[k]!=outer[k] for k in ('method','status','bytes')):
        return False
    return inner['path']==('/session' if outer['method']=='POST'
                           else '/records/'+outer['path'].rsplit('/',1)[-1])


def forwarding(raw):
    """All order-preserving assignments within concurrent blocks of relayed requests.

    One inner HTTP, then a size-matched flow, then an outer HTTP with the same
    payload size, method, status and route mapping. Order within overlapping
    calls is not guessed. Sealed blocks cannot use later records.
    """
    branch=[({}, {})]
    result={}
    for i,e in enumerate(raw):
        if e['source']=='http' and e['target']=='peer':
            branch=[({**p,i:None},done) for p,done in branch]
        elif e['source']=='flow':
            branch=[({**p,k:i},done) for p,done in branch for k,v in p.items()
                    if v is None and raw[k]['bytes']==e['bytes']]
        elif relay(e):
            branch=[({u:t for u,t in p.items() if u!=k},{**done,i:(k,v)})
                    for p,done in branch for k,v in p.items()
                    if v is not None and compatible(raw[k],e)]
        else:
            continue
        require(branch,'incompatible relay log')
        if not branch[0][0]:
            for key in branch[0][1]:
                result[key]={done[key] for _,done in branch}
            branch=[({}, {})]
    require(not branch[0][0],'unfinished relay log')
    return result


class Archive:
    """Offline evidence only. No roles, targets, or hidden candidates enter extract()."""
    def __init__(self,r,events):
        self.raw=r['events']
        self.ids={ns(e['occurred_s']):i for i,e in enumerate(self.raw)}
        self.ret={ns(c['time_s']):c['actor'] for c in r['clients']}
        require(len(self.ids)==len(self.raw) and len(self.ret)==len(r['clients'])
                and list(self.ids)==sorted(self.ids),'ambiguous or unordered clock')
        self.http=[x for e in self.raw if (x:=project(e,True)) is not None]
        self.clients=[(ns(c['time_s']),c['actor'],c['status']) for c in r['clients']]
        self.arrival={ns(e['occurred_s']):e['received_s'] for e in events}
        self.blocks=possibilities(r)
        self.roles=owner.compatibility(owner.direct(r),r['clients'])
        self.relay=forwarding(self.raw)
        self.parents=defaultdict(set)
        for parent,links in self.relay.items():
            for link in links:
                self.parents[link].add(parent)

    def verify(self,chain,cut):
        q,a,f,z,r=chain
        i,j,k=(self.ids[t] for t in (a,f,z))
        first,transfer,last=(self.raw[index] for index in (i,j,k))
        actor=self.ret[r]
        require(first['target']!=last['target'] and i<j<k and transfer['source']=='flow'
                and all(self.arrival[t]<cut/1e9 for t in (a,f,z)) and r+50*MS<cut,'selected prefix')
        out={'return_'+actor,'distinct_service'}
        if first['target']=='peer':
            out.add('first_internal')
        if relay(last):
            out.add('last_relay')
        if k not in self.roles:
            out.add('last_internal')
        else:
            role=self.roles[k][0]
            out.add('direct_'+role)
            candidates_k={path[r] for path in self.blocks[r]}
            out.add('wrong_return' if k not in candidates_k else
                    'ambiguous_return' if len(candidates_k)>1 else 'resolved_'+actor)
        alternatives=self.relay.get(k,set())
        if (i,j) not in alternatives:
            out.add('wrong_forwarding')
            parents=self.parents[i,j]
            if len(parents)==1:
                real=next(iter(parents))
                parent_role=self.roles[real][0]
                out.add('original_'+parent_role)
                if parent_role!='ambiguous' and parent_role!=actor:
                    out.add('cross_client')
                when=ns(self.raw[real]['occurred_s'])
                out.add('original_lost' if when not in self.arrival else
                        'original_late' if self.arrival[when]>=cut/1e9 else 'original_visible')
            else:
                out.add('original_uncertain')
        elif len(alternatives)>1:
            out.add('ambiguous_forwarding')
        else:
            out.add('resolved_forwarding')
            if 'resolved_'+actor in out:
                out.add('resolved_both_'+actor)
        left,_,replies=candidates(self.http,self.clients,project(last,True))
        flows=[u for u,m,_,_ in self.http if m=='flow' and a<=u<=z]
        require(a in left and (r,actor) in replies and f in flows,'not in full archive')
        for field,items,chosen in (('left',left,a),('flow',flows,f)):
            for u in items:
                if u==chosen:
                    continue
                require(u not in self.arrival or self.arrival[u]>=cut/1e9,'visible competitor')
                out.add(field+'_lost' if u not in self.arrival else field+'_late')
        for u,_ in replies:
            if u!=r:
                require(u+50*MS>=cut,'visible client alternative')
                out.add('client_late')
        before=sum(1 for u,c,_ in self.clients if c==actor and r-50*MS<=u<r)
        require(before==int(q==4),'client history drift')
        if len(left)==len(replies)==len(flows)==1:
            out.add('full_unique')
        else:
            out.add('hidden_competitor')
        # A reverse match is not required in the protocol. Check it separately.
        for u,verb,status,_ in self.http:
            if (verb!='flow' and self.ids[u] in self.roles and u!=z and
                    status==last['status'] and r-10*MS<=u<=r):
                out.add('additional_direct')
                out.add('reverse_lost' if u not in self.arrival else
                        'reverse_late' if self.arrival[u]>=cut/1e9 else 'reverse_visible')
        return out


def groups():
    return dict(chains=Counter(),ticks=Counter(),records=Counter(),accelerated=Counter())


def accelerated(schedule,saved,pins):
    """Reconstruct the accelerated requests before joining any offline labels."""
    rows=s.p.decode(saved[3])
    log,_,_=s.timed([z[:6] for z in rows])
    base=[list(reference(log,i,'confirm')) for i in range(len(rows))]
    require(sha256(b.pack(base)).hexdigest()==saved[4]['confirm']==pins['confirm'],'base seal')
    revised=base.copy()
    advances={}
    for i,(cut,found) in enumerate(schedule):
        labels={chain[0] for chain in found}
        if not rows[i][-1] or len(labels)!=1 or base[i][0]==i:
            continue
        if labels==set(rows[i][2:4])-{6}:
            q=next(iter(labels))
            revised[i]=[i,q]
            advances[cut]=q
    require(sha256(b.pack(revised)).hexdigest()==pins['pair'],'pair seal')
    return advances


def summarize(schedule,archive,advances=None,ref=None):
    result={q:groups() for q in PHASES}
    advances={} if advances is None else advances
    chains=defaultdict(dict)
    counts=Counter()
    for cut,found in schedule:
        counts['ticks']+=1
        if not found:
            continue
        counts['ticks_with_chain']+=1
        phases={z[0] for z in found}
        counts['conflict']+=len(phases)>1
        for q in phases:
            active=[chain for chain in found if chain[0]==q]
            dest=result[q]['ticks']
            dest.update(n=1,support=int(len(phases)==1),multiple=int(len(active)>1),
                        occurrences=len(active))
            tags=set()
            for chain in active:
                if chain not in chains[q]:
                    chains[q][chain]=archive.verify(chain,cut)
                tags.update(chains[q][chain])
            dest.update(tags)
            if len(phases)==1:
                dest['all_inconsistent']+=all('wrong_forwarding' in chains[q][x] for x in active)
                for actor in owner.ACTORS:
                    dest['supported_'+actor]+=any('resolved_both_'+actor in chains[q][x] for x in active)
            if cut in advances:
                require(phases=={advances[cut]},'conflict')
                t=bisect_left(ref[0],cut)-1
                require(t>=0,'reference')
                status='right' if q==ref[1][t] else 'wrong'
                changed=result[q]['accelerated']
                changed.update(n=1)
                changed[status]+=1
                flags=set()
                if 'cross_client' in tags:
                    flags.add('cross')
                    if 'hidden_competitor' in tags:
                        flags.add('cross_and_hidden')
                    if all('cross_client' in chains[q][x] for x in active):
                        flags.add('cross_only')
                if 'cross_client' in tags or 'hidden_competitor' in tags:
                    flags.add('cross_or_hidden')
                for key in ('hidden_competitor','resolved_both_agent','resolved_both_legit'):
                    if key in tags:
                        flags.add(key)
                for k in flags:
                    changed[k]+=1
                    changed[k+'_'+status]+=1
                counts['accelerated']+=1
    for q,items in chains.items():
        dest=result[q]['chains']
        for values in items.values():
            dest.update(values)
        dest.update(n=len(items),streams=int(bool(items)))
        dest['cross_and_hidden']+=sum({'cross_client','hidden_competitor'}<=z for z in items.values())
        for key in ('resolved_both_agent','resolved_both_legit','wrong_forwarding','cross_client'):
            dest['streams_'+key]+=any(key in z for z in items.values())
        dest['streams_both_roles']+=bool(dest['streams_resolved_both_agent'] and
                                          dest['streams_resolved_both_legit'])
        records=result[q]['records']
        for i,k in enumerate(('left_http','flow','right_http','client'),1):
            records[k]=len({z[i] for z in items})
        records['http_union']=len({u for z in items for u in (z[1],z[3])})
        records['same_return_multiple_chains']=sum(n>1 for n in Counter(z[4] for z in items).values())
    require(counts['accelerated']==len(advances),'advance count')
    return result,counts


def audit(root,mode):
    name=mode+'115_trace'
    pin=b.sha(b.HERE/(name+'.json'))
    trace=read(name)
    series=read(mode+'117_trace')
    require(series['mode']==mode and len(series['runs'])==216,'pair trace')
    require(pin==read('verify115_result')[mode]['trace'] and trace['mode']==mode,'wrong trace')
    counts=Counter()
    groups_by_q={q:groups() for q in PHASES}
    digest=sha256()
    for n,(stream,saved) in enumerate(zip(b.streams(root,mode),trace['runs'],strict=True)):
        rec,events,scope,aux=stream
        batches=[group for _,group in b.slices(events,b.GRID)]
        stamp=packets(n,batches,aux)
        require(rec['run_id']==saved[0] and scope==saved[1] and stamp==saved[2],'input mismatch')
        digest.update(bytes.fromhex(stamp))
        schedule=list(prefixes(batches,aux))
        latest=series['runs'][n]
        require(latest[:3]==saved[:3] and [z[2:] for z in s.p.decode(latest[3])]==
                [z[2:] for z in s.p.decode(saved[3])],'model inputs')
        selected=accelerated(schedule,saved,latest[4])
        archive=Archive(rec,events)
        result,summary=summarize(schedule,archive,selected,stats.reference(rec))
        counts.update(summary)
        counts['streams']+=1
        for q,data in result.items():
            for kind,c in data.items():
                groups_by_q[q][kind].update(c)
    require(counts['ticks']==216*476 and counts['streams']==216 and
            digest.hexdigest()==read('verify115_result')[mode]['inputs_sha256'],'coverage')
    result_path=b.HERE/(mode+'117_result.json')
    if result_path.exists():
        edits=read(mode+'117_result')['results']['pair']['changes_vs_confirm']
        require(edits['amended']==counts['accelerated']==edits['earlier'],'accelerations')
    return dict(trace=pin,pair_trace=b.sha(b.HERE/(mode+'117_trace.json')),
                inputs=digest.hexdigest(),counts=counts,
                q4=groups_by_q[4],q5=groups_by_q[5])


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    result={mode:audit(Path(folder),mode) for mode in b.CONDITIONS}
    stats.write('owner117_result',result,flags)
