"""Audit four new executions of each sealed pair, preserving all mismatched predictions."""
from collections import Counter
import gzip
from itertools import permutations
import json
import sys
from timing72 import HERE,check,read,inputs,digest,wire,manifest
from audit72 import delivery,ground
from audit67 import percentile
from check_answers import _operation, _pool

MODES=('plain','queue','sync','prepared')
LIMIT=250_000_000


def validate(trial,data,owner,prior):
    page,ids,dest,kind,_,size,batch=data
    lo,hi,a,b=trial['times']
    check(prior[0]<=lo<=hi and prior[1]<=a<=b)
    prior[:]=[hi,b]
    e,records=trial['event'],trial['records']
    check(a<=e['opened']<=b)
    check(len(records)==len(e['updates'])==len(e['input'])==2)
    result=[]
    for i,stub in enumerate(batch):
        r,p,z=records[i],e['input'][i],e['updates'][i]
        k=stub['attempt']
        check(r['attempt']==k and r['page']==page and r['catalog']==k[4])
        check(wire(dict(stub,received=p['received'],pool=p['pool']))==wire(p))
        check(a<=r['ready']<=p['received']<=e['opened']==r['opened'])
        if stub['pool'] is not None:
            check(r['ready']<=p['pool'][0]<=p['received'] and p['pool'][1]==stub['pool'])
        else:
            check(p['pool'] is None)
        if trial['variant']=='prepared':
            x,y=r['lookup']
            check(p['received']<=x<=y<=e['opened'])
        check(r['opened']<=r['prep_start']<=r['prepared']['at']<=b)
        ka,_,used,q=ground(r,owner[i],ids,size)
        check(kind==ka and used==p['destination']==ids[dest])
        start,finish,measured=r['start'],r['finish'],r['actual']['at']
        check(e['opened']+6_000_000<=start<=r['read']<=measured<r['committing']<=finish<=b)
        bits=('0100','0001','1100','0000','0011')[kind-1]
        raw='1100' if kind<=3 else '0011'
        val=r['rows'][kind-1][0][1]
        check(wire(r['actual'])==wire(dict(attempt=k,version=2,page=page,value=val,
                     values=[c=='1' for c in raw],at=measured)))
        check(wire(r['prepared'])==wire(dict(attempt=k,version=2,page=page,base=val,
                     bits=[c=='1' for c in bits],at=r['prepared']['at'])))
        obs=dict(truth=q,size=size,work=finish-start,budget=finish-measured,
                 lookup=y-x if trial['variant']=='prepared' else 0,
                 until_commit=r['committing']-measured,prepared=r['prepared']['at']<start)
        if trial['variant']=='plain':
            check(z=={})
        else:
            delivery(z,z['receipt'],b)
            check(measured<z['receipt'] and (z['copy'] is None or
                  (z['copy']==r['prepared'] and z['copy']['at']<=z['receipt'])))
            t=z['receipt']
            possible=_operation(p,dict(z,actual=r['actual']),t)
            unit=p['queue'][0] if p['fixed'] and not p['tied'] else _pool(e['input'],i,t)
            group=possible|{'q0'} if unit is None else {'q0'} if unit==used else possible
            expected=dict(phases=sorted(group),reason='uncertain' if unit is None else 'matched',
                          automatic_defender_action_authorized=False)
            check(wire(z['answers'])==wire(dict(fused=expected)))
            if trial['variant'] in ('sync','prepared'):
                check(z['received']<r['committing'])
            phases=expected['phases']
            obs.update(answer=phases,correct=phases==[q],excluded=q not in phases,
                       wrong=len(phases)==1 and q not in phases,wait=z['receipt']-measured,
                       calc=z['issued']-z['receipt'],wire=z['received']-z['issued'],
                       lag=z['received']-measured,total=z['received']-e['opened'])
        result.append(obs)
    return result


def compare(mode):
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in (HERE/mode).glob('*.gz')}
    check({n:digest(v) for n,v in raw.items()}==pins)
    h,end=map(json.loads,[raw['plan.json'],raw['finish.json']])
    check(h['code']==manifest() and h['mode']==mode and h['utc_ns']<end['utc_ns'])
    check(end['measure']==pins['measure.jsonl'])
    orig=json.loads(read(mode,'plan.json'))
    owner=list(map(json.loads,read(mode,'owner.jsonl').splitlines()))
    work=inputs(mode)
    check(h['inputs']==digest(wire(work)) and sorted(h['order'])==list(range(len(work))))
    check(Counter(map(tuple,h['first']))==Counter(
        (list(permutations(MODES))*(len(work)//24+1))[:len(work)]))
    it=iter(map(json.loads,raw['measure.jsonl'].splitlines()))
    prior=[0,0]
    groups={'main':[],'peer':[]}
    for n,first in zip(h['order'],h['first']):
        pair={}
        for tag in first:
            z=next(it)
            check(z['index']==n and z['variant']==tag)
            pair[tag]=validate(z,work[n],owner[2*n:2*n+2],prior)
        for i in range(2):
            subset={tag:r[i] for tag,r in pair.items()}
            check(len({x['truth'] for x in subset.values()})==1)
            cap=min(v['budget'] for v in subset.values())
            for tag in ('queue','sync','prepared'):
                v=subset[tag]
                for label,budget in [('due',v['budget']),('fixed',cap),
                                     ('plain_window',subset['plain']['budget']),('commit',v['until_commit'])]:
                    v[label]=0<v['lag']<budget and v['total']<LIMIT
            groups['main' if i==orig['rolls'][n][0] else 'peer'].append(subset)
    check(next(it,None) is None)
    main=groups['main']
    for k in (1,32):
        groups[str(k)]=[r for r in main if r['plain']['size']==k]
    for q in range(6):
        groups['q'+str(q)]=[r for r in main if r['plain']['truth']=='q'+str(q)]
    return {k:summary(v) for k,v in groups.items() if v}


def summary(rows):
    out=dict(n=len(rows),changed=sum(len({tuple(r[m]['answer']) for m in MODES[1:]})>1 for r in rows))
    for mode in MODES:
        items=[r[mode] for r in rows]
        fields=['budget','work','lookup']+([] if mode=='plain' else ['wait','calc','wire','lag','total'])
        d={field:percentile(r[field] for r in items) for field in fields}
        d['ready']=sum(r['prepared'] for r in items)
        out[mode]=d
        if mode=='plain':
            continue
        d['excluded']=sum(r['excluded'] for r in items)
        d['work_delta']=percentile(r[mode]['work']-r['plain']['work'] for r in rows)
        for w in ('due','fixed','plain_window','commit'):
            d[w]=dict(delivered=sum(r[w] for r in items),
                      timely=sum(r[w] and r['correct'] for r in items),
                      wrong=sum(r[w] and r['wrong'] for r in items))
    for w in ('due','fixed','plain_window','commit'):
        def hit(r,tag):
            return r[tag][w] and r[tag]['correct']
        out[w]={m:dict(won=sum(hit(r,'prepared') and not hit(r,m) for r in rows),
                       lost=sum(hit(r,m) and not hit(r,'prepared') for r in rows)) for m in ('sync','queue')}
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={mode:compare(mode) for mode in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print(result['full']['main'])
