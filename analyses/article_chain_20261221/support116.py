"""Within-stream support of the two linked patterns. Retrospective labels only."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from itertools import product
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from join115 import MS,owner,b,frozen,ns,read,require,stats
from verify115 import server,clients

ROLES=owner.ACTORS
RAW='status short long paced method service shape resolved_shape paced_method paced_service paced_shape resolved_paced_shape'.split()
LIVE=('latest candidate one_http both_unique method service shape signal resolved_signal '
      'ambiguous_signal incompatible_signal signal_in_q0').split()
PAIR='one action shape paced_shape'.split()
TICKS=tuple(k*b.STEP for k in range(4,481))


def possibilities(r):
    """Enumerate assignments per closed block. Preserve dependencies within a block."""
    raw=owner.direct(r)
    allowed=owner.compatibility(raw,r['clients'])
    timeline=[(e['received_s'],i,None) for i,e in raw.items()]
    timeline.extend((c['time_s'],None,c) for c in r['clients'])
    branches=[({}, {})]
    edges={}
    for at,i,c in sorted(timeline,key=lambda z:z[0]):
        if c is None:
            branches=[({**busy,actor:i},done) for busy,done in branches
                      for actor in ROLES if actor not in busy and allowed[i][0] in ('ambiguous',actor)]
        else:
            actor=c['actor']
            branches=[({k:v for k,v in busy.items() if k!=actor},{**done,ns(at):busy[actor]})
                      for busy,done in branches if actor in busy and raw[busy[actor]]['status']==c['status']]
            require(branches,'no valid assignments')
            if not branches[0][0]:
                block=[done for busy,done in branches]
                for t in block[0]:
                    edges[t]=block
                branches=[({}, {})]
    require(len(edges)==len(r['clients'])==len(raw),'ambiguous times or unclosed block')
    return edges


def options(edges,times):
    """Only combine independent closed blocks, never individual marginal choices."""
    groups=defaultdict(list)
    for t in times:
        groups[id(edges[t])].append(t)
    choices=[{tuple(assignment[t] for t in ts) for assignment in edges[ts[0]]}
             for ts in groups.values()]
    require([t for ts in groups.values() for t in ts]==list(times),'block interleaving')
    return [sum(seq,()) for seq in product(*choices)]


def action(q,events):
    if not all(e['method']==('POST' if q==2 else 'GET') for e in events):
        return 0
    if len({e['target'] for e in events})!=1:
        return 1
    return 3 if len({e['path'] for e in events})==(1 if q==2 else 3) else 2


def raw_chains(r,edges):
    """Sliding consecutive returns before 24 s, including those not observable on the grid."""
    line=defaultdict(list)
    counts=defaultdict(Counter)
    pairs=defaultdict(Counter)
    paced={}
    for x in sorted(r['clients'],key=lambda x:x['time_s']):
        if x['time_s']>=24:
            continue
        actor=x['actor']
        line[actor].append((ns(x['time_s']),x['status']))
        q=2 if x['status'] in (401,403) else 3 if x['status']//100==2 else None
        if not q:
            continue
        def fingerprint(ids):
            return tuple(tuple(r['events'][i][k] for k in ('target','path','method','status','bytes')) for i in ids)
        last=options(edges,[line[actor][-1][0]])
        if len(last)==1 and action(q,[r['events'][last[0][0]]]):
            pairs[q,actor,'one'][fingerprint(last[0])]+=1
        tail=line[actor][-q:]
        if len(tail)!=q or not all((z in (401,403) if q==2 else z//100==2) for _,z in tail):
            continue
        ts=tuple(t for t,_ in tail)
        gaps=[y-x for x,y in zip(ts,ts[1:])]
        fast=min(gaps)<50*MS
        slow=max(gaps)>250*MS
        ok=not (fast or slow)
        paths=options(edges,ts)
        best=max(action(q,[r['events'][i] for i in ids]) for ids in paths)
        c=counts[q,actor]
        c.update(status=1,short=int(fast),long=int(slow),paced=int(ok))
        for i,k in enumerate(('method','service','shape'),1):
            c[k]+=best>=i
            c['paced_'+k]+=ok and best>=i
        if len(paths)==1 and best:
            key=fingerprint(paths[0])
            pairs[q,actor,'action'][key]+=1
            if best==3:
                pairs[q,actor,'shape'][key]+=1
                c['resolved_shape']+=1
                if ok:
                    pairs[q,actor,'paced_shape'][key]+=1
                    c['resolved_paced_shape']+=1
        if ok:
            paced[ts]=(q,actor,paths)
    matches={(q,key):sum((pairs[q,'agent',key]&pairs[q,'legit',key]).values())
             for q in (2,3) for key in PAIR}
    return counts,matches,paced


def prefix(http,replies,tail,q):
    """All candidates first, including internal replies and other methods and lanes."""
    rows=[[e for e in http if e['status']==z and t-10*MS<=ns(e['occurred_s'])<=t]
          for _,t,lane,z in tail]
    if not all(rows):
        return 0,[]
    if not all(len(row)==1 for row in rows):
        return 1,[]
    picked=[row[0] for row in rows]
    if any(sum(z==e['status'] and 0<=t-ns(e['occurred_s'])<=10*MS for _,t,lane,z in replies)!=1
           for e in picked):
        return 2,[]
    local=[dict(method=e['method'],target=e['local_ref'][0],path=e['local_ref'][1]) for e in picked]
    return 3+action(q,local),picked


def delivered(r,eligible,batches,aux,advances=None):
    """A regular return can be the latest fresh one at at most one cut."""
    ids={ns(e['occurred_s']):j for j,e in enumerate(r['events']) if e['source']=='http'}
    require(len(ids)==sum(e['source']=='http' for e in r['events']),'HTTP timestamp collision')
    roles={ns(x['time_s']):x['actor'] for x in r['clients']}
    pending=defaultdict(list)
    for ts in eligible:
        i=bisect_right(TICKS,ts[-1]+50*MS)
        if i<len(TICKS) and TICKS[i]-ts[-1]<=100*MS:
            pending[i].append(ts)
    counts=defaultdict(Counter)
    votes=defaultdict(Counter)
    ts_ref,qs=stats.reference(r)
    supported={}
    for i,ends in pending.items():
        end=TICKS[i]
        start=max(i-15,0)
        replies=[z for a in aux[start:i+1] for z in a['regular'] if z[1]>=end-710*MS]
        http=[e for group in batches[start:i+1] for e in group if e['source']=='http'
              and ns(e['occurred_s'])>=end-710*MS]
        found=[]
        for ts in ends:
            q,actor,paths=eligible[ts]
            last=[z for z in replies if z[1]==ts[-1]]
            require(len(last)==1 and roles[last[0][1]]==actor and last[0][0]<end,'regular timing')
            tail=[z for z in replies if z[2]==last[0][2]][-q:]
            if tuple(z[1] for z in tail)!=ts:
                continue
            c=counts[q,actor]
            code,picked=prefix(http,replies,tail,q)
            c.update(LIVE[:1+code])
            if code==6:
                chosen=tuple(ids[ns(e['occurred_s'])] for e in picked)
                found.append((q,actor,len(paths)==1 and chosen==paths[0],chosen in paths))
        if len({x[0] for x in found})!=1:
            continue
        phase=qs[bisect_left(ts_ref,end)-1]
        q=found[0][0]
        votes[q][phase]+=1
        for _,actor,resolved,compatible in found:
            c=counts[q,actor]
            c.update(signal=1,resolved_signal=int(resolved),signal_in_q0=int(phase==0))
            c['ambiguous_signal']+=compatible and not resolved
            c['incompatible_signal']+=not compatible
        supported[i]=found
    if advances is not None:
        for i,q in advances.items():
            require(i in supported and len(supported[i])==1 and supported[i][0][0]==q,'advance support')
            _,actor,resolved,_=supported[i][0]
            c=counts[q,actor]
            c['advance']+=1
            c['resolved_advance']+=resolved
            c['advance_in_q0']+=qs[bisect_left(ts_ref,TICKS[i])-1]==0
    return counts,votes


def tally(out,items,keys):
    """Sum chain counts and the number of distinct contributing streams separately."""
    for q in (2,3):
        for role in ROLES:
            target=out.setdefault(f'q{q}_{role}',{})
            for key in keys:
                z=items[q,role][key]
                row=target.setdefault(key,[0,0])
                row[0]+=z
                row[1]+=int(z>0)


def history(group,r):
    raw,pairs,paced=raw_chains(r,possibilities(r))
    tally(group.setdefault('raw',{}),raw,RAW)
    for (q,k),v in pairs.items():
        x=group.setdefault('matched',{}).setdefault(f'q{q}_'+k,[0,0])
        x[0]+=v
        x[1]+=int(v>0)
    group['streams']=group.get('streams',0)+1
    return paced


def audit(root):
    data={}
    sims={m:(Random(1152026+i),Random(1153026+i)) for i,m in enumerate(b.CONDITIONS)}
    training=defaultdict(Counter)
    for r in owner.runs(root,'r05'):
        key='r05_'+r['split']
        group=data.setdefault(key,{})
        eligible=history(group,r)
        raw,_,_=b.transform(r,'clean')
        clean=[e for _,e in b.slices(b.attach(raw,[r],1.),b.GRID)]
        aux,_=clients(r['clients'],Random(9))
        for mode in ('original',*b.CONDITIONS):
            batches=clean if mode=='original' else server(r['events'],mode,*sims[mode])[0]
            counts,votes=delivered(r,eligible,batches,aux)
            tally(group.setdefault(mode,{}),counts,LIVE)
            if r['split']=='train' and mode=='original':
                for q,v in votes.items():
                    training[q].update(v)
    baseline=read('train115_result')
    for q in (2,3):
        require([training[q][i] for i in range(6)]==baseline[f'linked{q}'],'original TRAIN signals')
    group=data['r06']={}
    earlier=read('join115_result')
    remembered={}
    for mode in b.CONDITIONS:
        name=mode+'115_trace'
        pin=b.sha(b.HERE/(name+'.json'))
        require(pin==earlier[mode]['trace'],'trace drift')
        for r,_,batches,aux,base,new in frozen(root,mode,read(name)):
            if mode=='single':
                remembered[r['run_id']]=history(group,r)
            advances={i:z[4] for i,(before,z) in enumerate(zip(base,new,strict=True)) if before!=z}
            counts,_=delivered(r,remembered[r['run_id']],batches,aux,advances)
            tally(group.setdefault(mode,{}),counts,LIVE+['advance','resolved_advance','advance_in_q0'])
        for q in (2,3):
            n=sum(group[mode][f'q{q}_{role}']['advance'][0] for role in ROLES)
            require(n==earlier[mode][f'q{q}']['decisions']['n'],'prior advance total')
        group[mode+'_trace']=pin
    require(group['streams']==216 and all(data['r05_'+k]['streams']==36
            for k in ('train','validation','test')),'population')
    return data


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    stats.write('support116_result',audit(Path(folder)),flags)
