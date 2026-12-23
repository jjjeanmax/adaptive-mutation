"""Second, retrospective calculation using only the sealed local archives."""
from collections import Counter, defaultdict
from pathlib import Path
import gzip
import json
from hashlib import sha256
from itertools import zip_longest

ROOT=Path(__file__).resolve().parent
LIMIT=250_000_000


def ensure(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(mode):
    base=ROOT/mode
    pins=json.loads((ROOT/'hashes.json').read_bytes())[mode]
    def data(name):
        raw=gzip.decompress((base/(name+'.gz')).read_bytes())
        ensure(sha256(raw).hexdigest()==pins[name])
        return raw
    plan=json.loads(data('plan.json'))
    observations=data('observed.jsonl')
    ensure(sha256(observations).hexdigest()==json.loads(data('finish.json'))['observed'])
    owner={x['attempt'][3]:x for x in map(json.loads,data('owner.jsonl').splitlines())}
    actual={x['attempt'][3]:x for x in map(json.loads,data('receiver.jsonl').splitlines())}
    ensure(len(owner)==len(actual)==2*len(plan['plan']))
    for h,entry,roll in zip_longest(map(json.loads,observations.splitlines()),plan['plan'],plan['rolls']):
        lane=roll[0]
        u=h['updates'][lane]
        p=h['input'][lane]
        v=h['input'][1-lane]
        k=p['attempt']
        r=actual[k[3]]
        label=owner[k[3]]
        ensure(k==r['attempt']==label['attempt'])
        pos=[j+1 for j,t in enumerate(r['rows']) if len(t)]
        ensure(len(pos)==1 and r['units'].count(1)==1 and sum(r['units'])==1)
        dest=r['units'].index(1)
        ensure(dest<2 and p['destination']==p['eligible'][dest])
        routine=p['destination']==label['chain'][0]
        truth='q0' if routine else 'q'+str(pos[0])
        t=u['receipt']
        early=r['start']<u['received']<r['finish'] and u['received']-r['opened']<LIMIT
        before=r['start']<u['received']<r['committing'] and early
        lag=[r['actual']['at']-r['start'], t-r['actual']['at'], u['issued']-t,
             u['received']-u['issued'],r['finish']-r['start']]
        ensure(min(lag)>=0)
        ages=[msg[0] for msg in p['receipts']]
        ensure(all(0<t-x<LIMIT for x in ages))
        def ready(key):
            row=p[key]
            if row and 0<t-row[0]<LIMIT:
                return row[1]
        note=ready('change')
        pool=ready('pool')
        accounts=p['eligible']
        receipt=p['receipts'][1][2]['unit']
        ensure(p['receipts'][2][2]['unit']==receipt)
        change=None
        if note and note['attempt']==k:
            change=p['queue'][int(note['reverse'])]
        values=tuple(u['actual']['values'])
        bits=None if u['copy'] is None else tuple(u['copy']['bits'])
        # Relabel the two accounts by which one actually receives the operation.
        # Keep the ordered costs, full net total and all observable field relations.
        sig=(values,bits,p['fixed'],p['tied'],p['queue'][0]==p['destination'],
             receipt==p['destination'],note is not None, None if not note else note['attempt']==k,
             None if not note else note['reverse'],p['size'],v['size'],
             None if not pool else (pool['revision'],pool['attempts']==[x['attempt'] for x in h['input']],
                                   pool['delta'][dest],pool['delta'][1-dest]))
        short=sig[:-1]
        phases={a:obj['phases'] for a,obj in u['answers'].items()}
        yield dict(id=h['index'], label=truth, sig=sig, short=short, early=early, pre=before,
                   answers=phases, cond=entry[-1], size=entry[2], fixed=p['fixed'],
                   lag=lag, joint=(entry[1],entry[2],r['page'][0]),
                   late_stage=next((stage for stage in ('receipt','issued','received')
                                    if u[stage]>=r['finish']),None))


def collisions(rows,key='sig',tech=False):
    groups=defaultdict(Counter)
    examples=defaultdict(dict)
    for r in rows:
        k=(r[key],r['joint'] if tech else None)
        groups[k][r['label']]+=1
        examples[k].setdefault(r['label'],r['id'])
    ensure(max(map(len,groups.values()))<=2)
    shared=[k for k,g in groups.items() if len(g)==2]
    totals=sum(max(v.values()) for v in groups.values())
    return dict(n=len(rows),groups=len(groups),mixed=len(shared),upper=totals,pairs=len(rows)-totals,
                examples=[examples[k] for k in shared][:3])


def totals(mode):
    main=list(load(mode))
    ref=json.loads((ROOT/'result.json').read_bytes())[mode]
    for name in ['total','free']:
        for arm,agg in ref[name].items():
            stats=Counter()
            for r in main:
                if name=='free' and r['fixed']:
                    continue
                ans=r['answers'][arm]
                truth=r['label']
                correct=ans==[truth]
                exclude=truth not in ans
                stats.update(dict(n=1,valid=int(correct and r['early']),late=int(correct and not r['early']),
                                  unique=int(len(ans)==1),uncertain=int(len(ans)>1),right=int(correct),
                                  error=int(exclude),timely_error=int(exclude and r['early']),
                                  pre=int(correct and r['pre'])))
            ensure(dict(stats)==agg)
    free=[r for r in main if not r['fixed']]
    def stat(rows):
        if not rows:
            return {}
        return dict(n=len(rows),ontime=sum(r['early'] for r in rows),
                    misses=dict(Counter(r['late_stage'] or 'deadline' for r in rows if not r['early'])),
                    p50_ns=[sorted(t)[(len(rows)-1)//2] for t in zip(*(r['lag'] for r in rows))])
    out=dict(phase={p:stat([r for r in main if r['label']==p]) for p in ref['phase']},
             size={str(n):stat([r for r in main if r['size']==n]) for n in (1,32)})
    for name,rows in [('all',main),('free',free),('common_or_bad_change',
                       [r for r in free if r['cond'] in ('common','revision')])]:
        if not rows:
            continue
        out[name]=dict(observations=collisions(rows),technical=collisions(rows,tech=True),
                       on_time=collisions([r for r in rows if r['early']]),
                       without_delta=collisions(rows,'short'),
                       technical_ontime=collisions([r for r in rows if r['early']],tech=True))
    return out


if __name__=='__main__':
    import sys
    data=totals('full')
    dst=ROOT/'limits.json'
    if sys.argv[1:]==['--record']:
        with dst.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    ensure(data==json.loads(dst.read_bytes()))
    print(data['all']['observations'])
