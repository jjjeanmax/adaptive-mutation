"""Passive verifier for the first 343 series. Standard library only, no trial imports."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
import zlib

HERE=Path(__file__).resolve().parent
ROOT=Path('G:/dissertation/Lab02/series343/first')
OUT=HERE/'audit343.json'
SEAL='c8660cd308c1d6073537286ed040582f9d4a9c14d574c04e119b34c06f8df481'
LIMIT=250_000_000
ARMS=('control','early','race','late')
TAGS=('main','mixed','opaque','loss','same','swap','revision','ties','hidden')


def verify(ok):
    if not ok:
        raise ValueError('inconsistent manifest, record, decision or aggregate')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pins():
    verify(ROOT.resolve(strict=True).drive.upper()=='G:' and digest(ROOT/'seal.json')==SEAL)
    m=json.loads((ROOT/'seal.json').read_bytes())
    verify(m['n']==6144 and set(m['files'])=={'actual.sqlite','predictions.z','assignments.z'})
    verify(set(m['pins'])=={'PLAN343.md','SPEC343.md','live343.py','score343.py','phase_first_consumer.py'})
    for name,pin in m['files'].items():
        path=ROOT/name
        verify(path.resolve().parent==ROOT.resolve() and digest(path)==pin)
    for name,pin in m['pins'].items():
        base=HERE.parents[1]/'experiments/article2-attack-state-lab-v02' if name=='phase_first_consumer.py' else HERE
        verify(digest(base/name)==pin)
    return m['files']


def possible(history,needs):
    """Reachable unfinished subsets after serial acknowledgements within buckets."""
    def ready(accepted):
        return {s for s,ks,t in needs if len(ks & accepted)>=t}
    frontier={frozenset()}
    winners=set()
    first=set()
    coarse=set()
    done=set()
    for rank in sorted(set(history.values())):
        group={k for k,r in history.items() if r==rank}
        done.update(group)
        if rank==0:
            first=ready(done)
        if not coarse:
            coarse=ready(done)
        for _ in group:
            later=set()
            for state in frontier:
                for k in group-state:
                    nxt=state|{k}
                    r=ready(nxt)
                    if r:
                        winners.update(r)
                    else:
                        later.add(nxt)
            frontier=later
    verify(winners and not frontier and winners<=coarse)
    return winners,first,coarse


def initial(job,raw,doc,db,run):
    verify(raw['run']==run and job['arm'] in ARMS and job['tag'] in TAGS)
    trace=db.execute('SELECT seq,k,bucket FROM traces WHERE run=? ORDER BY seq',(run,)).fetchall()
    verify(trace==[(i,k,b) for i,(k,b) in enumerate(zip(job['seq'],job['ranks'],strict=True))])
    n=9 if job['tag']=='mixed' else 5
    ranks={k:b for _,k,b in trace}
    verify(len(trace)==n and set(ranks)==set(range(n)) and
           job['ranks']==sorted(job['ranks']) and job['ranks'][0]==0)
    needs=[(s,{k for k in ranks if mask&(1<<k)},threshold)
           for s,mask,threshold in job['needs']]
    channels={int(k):v for k,v in job['channels'].items()}
    verify(len(needs)==len(channels)==2 and {s for s,_,_ in needs}==channels.keys())
    verify(all(0<t<=len(ks) for _,ks,t in needs) and job['tie'] in channels)
    accepted=set()
    for _,k,_ in trace:
        accepted.add(k)
        eligible=[s for s,ks,t in needs if len(accepted & ks)>=t]
        if eligible:
            break
    verify(eligible)
    slot=eligible[0] if len(eligible)==1 else job['tie']
    won,cost,begin,use=db.execute('SELECT who,cost,beg,applied FROM outcomes WHERE run=?',(run,)).fetchone()
    verify(won==slot and cost==sum(x*y for _,_,x,y in doc) and len(doc)==32)
    values=db.execute('SELECT k,val FROM details WHERE run=? ORDER BY k',(run,)).fetchall()
    field=0
    if values:
        found=[c for c in (1,2) if values==sorted((row[0],row[c]) for row in doc)]
        verify(len(found)==1)
        field=found[0]
    changed=job['tag'] in ('swap','revision')
    expected=next(v for k,v in channels.items() if (k!=won)==changed)
    verify(field==expected and raw['start']<=begin==raw['begin']<=use==raw['use'])
    check=dict(won=won,field=field,rows=len(values),events=n,draw=len(eligible)>1,
               read=begin-raw['start'],use=use-raw['start'])
    if job['arm']=='control':
        verify(set(raw)=={'run','start','begin','use'})
        return check
    clocks=[raw[k] for k in ('start','arrival','sent','received','registered')]
    verify(clocks==sorted(clocks))
    if job['arm']=='early':
        verify(raw['registered']<=begin)
    if job['arm']=='late':
        verify(use<=raw['arrival'])
    verify(raw['order']==[sum(1<<j for j in ranks if ranks[j]<ranks[k]) for k in range(n)])
    verify(raw['complete']==(job['tag']!='loss'))
    verify(raw['active']==job['scope'][:-1]+[2 if job['tag']=='revision' else 1])
    opts,first,coarse=possible(ranks,needs)
    verify(won in opts)
    if not raw['complete'] or raw['arrival']-raw['start']>LIMIT:
        opts.clear()
    verify(raw['raw']==sorted(opts) or (not raw['raw'] and raw['sent']-raw['start']>LIMIT))
    elapsed=clocks[-1]-clocks[0]
    current=raw['complete'] and raw['active']==job['scope']
    slots=raw['raw'] if current and elapsed<=LIMIT else []
    effects=sorted({channels[k] for k in slots})
    verify(slots==raw['slots'] and effects==raw['projected'])
    check.update(elapsed=elapsed,winner=slots==[won],effect=effects==[field],
                 excluded=bool(slots) and won not in slots,
                 field_excluded=bool(effects) and field not in effects,
                 first=current and first=={won},coarse=current and coarse=={won},
                 first_wrong=current and len(first)==1 and won not in first)
    return check


def audit(db):
    db.execute('PRAGMA temp_store=MEMORY')
    db.execute('PRAGMA query_only=ON')
    verify(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
    obj=json.loads(zlib.decompress((ROOT/'assignments.z').read_bytes()))
    preds=json.loads(zlib.decompress((ROOT/'predictions.z').read_bytes()))
    verify(len(obj['docs'])==48 and len(obj['jobs'])==len(preds)==6144)
    aggregate=Counter()
    blocks=defaultdict(set)
    pairs=defaultdict(dict)
    for i,(job,pred) in enumerate(zip(obj['jobs'],preds,strict=True)):
        state=initial(job,pred,obj['docs'][str(job['block'])],db,i)
        blocks[job['block']].add(job['pair'])
        pair=pairs[job['pair']]
        key=job['member'],job['arm']
        verify(key not in pair)
        pair[key]=(job,state)
        aggregate.update(outcomes=1,details=state['rows'],traces=state['events'])
    for name,n in aggregate.items():
        verify(db.execute('SELECT count(*) FROM '+name).fetchone()==(n,))
    verify(len(blocks)==48 and all(len(ids)==16 for ids in blocks.values()) and len(pairs)==768)
    # membership and accepted are scratch tables for the final execution only.
    final=obj['jobs'][-1]
    verify(db.execute('SELECT k,seq,bucket FROM accepted ORDER BY seq').fetchall()==
           [(k,i,final['ranks'][i]) for i,k in enumerate(final['seq'])])
    verify(db.execute('SELECT slot,k,minimum FROM membership ORDER BY slot,k').fetchall()==
           sorted((s,k,t) for s,m,t in final['needs'] for k in final['seq'] if m&(1<<k)))
    totals=defaultdict(Counter)
    both=defaultdict(Counter)
    members=defaultdict(Counter)
    for runs in pairs.values():
        verify(set(runs)=={(k,r) for k in (0,1) for r in ARMS})
        left,right=[runs[k,'control'][0] for k in (0,1)]
        verify(all(left[k]==right[k] for k in ('scope','block','needs','channels','tag')))
        tag=left['tag']
        changed=runs[0,'control'][1]['won']!=runs[1,'control'][1]['won']
        if tag=='main':
            verify(changed)
        for arm in ARMS[1:]:
            key=tag+'/'+arm
            side=[]
            for k in (0,1):
                ctrl,c=runs[k,'control']
                job,v=runs[k,arm]
                verify(job=={**ctrl,'arm':arm} and all(c[x]==v[x] for x in ('won','field','draw')))
                t=v['elapsed']
                early=t<=LIMIT and t<v['read']
                s=dict(winner=v['winner'],field=v['effect'],direct=v['first'],
                       decisive_bucket=v['coarse'],timely=early and v['winner'],
                       strict=early and v['winner'] and t<c['read'],
                       control_use=early and v['winner'] and t<c['use'],
                       prior_use=t<=LIMIT and t<min(v['use'],c['use']) and v['winner'])
                side.append(s)
                totals[key].update(n=1,draw=v['draw'],excluded=v['excluded'],
                   field_excluded=v['field_excluded'],direct_wrong=v['first_wrong'],
                   within=t<=LIMIT,**s)
                if tag=='main':
                    members[f'{arm}/{k}'].update(n=1,excluded=v['excluded'],**s)
            targets=[key]
            if tag=='mixed':
                targets.append(key+('/distinct' if changed else '/same'))
            for group in targets:
                both[group].update(n=1,distinct=changed,
                    **{metric:all(row[metric] for row in side) for metric in side[0]})
    # Comparison to the published counters is downstream of all computations.
    original=json.loads((HERE/'scores343.json').read_bytes())
    verify(original['pin']==SEAL)
    for key,v in totals.items():
        s=original['totals'][key]
        for a,b in (('n','n'),('winner','winner_correct'),('field','field_correct'),
                    ('excluded','winner_excluded'),('field_excluded','field_excluded'),
                    ('direct','direct_correct'),('direct_wrong','direct_excluded'),
                    ('within','within250'),('timely','timely_winner'),('strict','strict_winner')):
            verify(s[b]==v[a])
        verify(v['n']==(768 if key.startswith('main/') else 96))
        for metric in ('n','winner','field','direct','timely','strict','control_use'):
            verify(both[key][metric]==original['pairs'][key][metric])
        verify(both[key]['distinct']==original['pairs'][key]['distinct_slot'])
    return dict(seal=SEAL,sqlite=aggregate,pair=both,sides=totals,main_side=members,
                matched_groups=len(totals))


if __name__=='__main__':
    verify(sys.argv[1:] in ([],['--write']))
    original=pins()
    uri=(ROOT/'actual.sqlite').as_uri()+'?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri,uri=True)) as db:
        report=audit(db)
    verify(original==pins())
    text=json.dumps(report,indent=2,sort_keys=True)+'\n'
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    verify(text==OUT.read_text('utf-8'))
    print(sha256(text.encode()).hexdigest())
