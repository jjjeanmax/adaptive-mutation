"""Audit independent closed journals only after validating sealed answer bytes."""
from collections import Counter
import gzip
import json
import sys
from capture72 import HERE, ROLES, CASES, ARMS, check, wire, digest, manifest, grid
from audit67 import ground
from audit66 import delivery,ALL,verdict
from check_answers import verify


def timing(times,clocks,last):
    for stage in clocks:
        a,b,c,d=times[stage]
        host={'accept':'budget','lookup':'budget','headers':'receiver','pair':'receiver'}.get(stage,stage)
        check(last['local']<=a<=b and last[host]<=c<=d)
        last['local'],last[host]=b,d


def replay(mode):
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in (HERE/mode).glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    check({k:digest(v) for k,v in raw.items()}==pins)
    check(end['observed']==pins['observed.jsonl'] and head['code']==manifest())
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    ledgers={k:lines(k) for k in ROLES}
    issued=lines('observed')
    plan=head['plan']
    check(len(issued)==len(plan)==len(head['rolls'])==(8 if mode=='smoke' else len(grid())))
    check(all(len(t)==(1 if k=='order' else 2)*len(issued) for k,t in ledgers.items()))
    check(Counter(map(wire,plan))<=Counter(map(wire,grid())))
    if mode=='smoke':
        check([p[-1] for p in plan]==list(CASES))
    last=Counter()
    result=[]
    seen=set()
    for n,((op,lang,length,weight,policy,offset,flip,case),e) in enumerate(zip(plan,issued)):
        t=e['times']
        check(e['index']==n and len(e['input'])==len(e['updates'])==2)
        stages=['budget']+(['order','owner'] if case=='old' else ['owner','order'])
        timing(t,stages+['accept','headers','lookup','pair'],last)
        lane,other_flip,other_change,cost=head['rolls'][n]
        check(all(type(x) is int and x in (0,1) for x in head['rolls'][n]))
        opened=e['opened']
        check(t['pair'][2]<=opened)
        a,b=e['input']
        ids=a['accounts']
        keys=[a['attempt'],b['attempt']]
        check(ids==b['accounts'] and keys[0][:3]==keys[1][:3]
              and a['destination']==b['destination'] and len(set(ids))==3)
        verify(e['input'],e['updates'])
        sizes=[1,1] if weight=='equal' else [1+cost,2-cost]
        work=ledgers['receiver'][2*n:2*n+2]
        overlap=max(r['start'] for r in work)<min(r['finish'] for r in work)
        booked=ledgers['order'][n]
        actual_units=[]
        for i,p in enumerate(e['input']):
            k=p['attempt']
            check(k[3] not in seen and len(set(k+ids))==10)
            seen.add(k[3])
            z=e['updates'][i]
            delivery(z,z['receipt'],t['pair'][3])
            budget,owner,r=[ledgers[role][2*n+i] for role in ('budget','owner','receiver')]
            check(all(v['attempt']==k for v in (budget,owner,r)))
            for role,record in [('budget',budget),('owner',owner),('order',booked)]:
                check(t[role][2]<=record['registered']<=t[role][3])
            check(t['lookup'][2]<=budget['reviewed']<=t['lookup'][3])
            check(t['accept'][2]<=budget['processed']<=t['accept'][3])
            check(t['pair'][2]<=r['ready']<=p['received']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['read']<=r['committing']<=r['finish']<=t['pair'][3])
            kind,assigned,dest,truth=ground(r,owner,ids,length)
            chosen=i==lane
            check(k[4]==r['page'][0] and r['page']==work[0]['page'])
            check(kind==op and dest==p['destination'] and (not chosen or (dest!=assigned)==bool(offset)))
            tied=chosen and policy!='fixed' and case=='tie'
            first=flip if chosen and not tied else 0 if chosen else other_flip
            queue=[ids[first],ids[1-first]]
            check(budget['queue']==queue==p['queue'] and budget['due']==[1,1 if tied else 2])
            check(p['fixed'] is (chosen and policy=='fixed') and p['tied'] is tied and p['size']==sizes[i])
            rev=policy=='reverse' if chosen else bool(other_change)
            check(assigned==queue[int(rev)])
            sent=queue[int(not rev)] if chosen and case in ('common','dispatch') else assigned
            actual_units.append(queue[0] if case=='old' else sent if case=='common' else assigned)
            final=owner['releases'][1]
            check(final['attempt']==k and final['revision']==2 and final['transfer'] not in seen)
            seen.add(final['transfer'])
            ack=dict(final,active=True,unit=sent)
            check(budget['posted']==[[final,budget['mapping'][sent]]] and budget['accepted']==[ack]
                  and budget['current']==ack)
            msgs=p['receipts']
            check([[m[1],m[2]] for m in msgs]==[['dispatch',final],['accepted',ack],['reread',ack]])
            check(all(t['headers'][2]<=x[0]<=t['headers'][3] for x in msgs[:-1]))
            check(t['pair'][2]<=msgs[-1][0]<=p['received'])
            note=booked['entry']
            amend=dict(attempt=k,old=1,new=2,reverse=rev)
            if chosen and case=='missing':
                amend=note=None
            if chosen and case=='peer':
                amend.update(attempt=keys[1-i],reverse=bool(other_change))
                note=dict(note,attempts=[keys[1-i]]*2)
            if chosen and case=='revision':
                amend['reverse']=not rev
            for field,doc in [('change',amend),('pool',note)]:
                entry=p[field]
                if doc is None:
                    check(entry is None)
                else:
                    check(wire(entry[1])==wire(doc))
                    check(entry[0]==z['receipt'] if chosen and case=='tie'
                          else t['pair'][2]<=entry[0]<=p['received'])
            bits=('0100','0001','1100','0000','0011')[kind-1]
            rawbits='1100' if kind<=3 else '0011'
            value=r['rows'][kind-1][0][1]
            check(wire(r['actual'])==wire(dict(attempt=k,version=2,page=r['page'],value=value,
                         values=[b=='1' for b in rawbits],at=r['actual']['at']))==wire(z['actual']))
            check(wire(r['prepared'])==wire(dict(attempt=k,version=2,page=r['page'],base=value,
                         bits=[b=='1' for b in bits],at=r['prepared']['at'])))
            check(opened<=r['prep_start']<=r['prepared']['at']<=t['pair'][3])
            check(r['read']<=r['actual']['at']<r['committing'] and r['actual']['at']<z['receipt'])
            if z['copy'] is not None:
                check(z['copy']==r['prepared'] and z['copy']['at']<=z['receipt'])
            judged={m:verdict(truth,ans,z['received'],r,True,ALL) for m,ans in z['answers'].items()}
            result.append(dict(truth=truth,chosen=chosen,policy=policy if chosen else 'neighbour',
                 lang=lang,length=length,weight=weight,case=case,overlap=overlap,
                 split=booked['targets'][0]!=booked['targets'][1],
                 copy=z['copy'] is not None and z['copy']['at']<z['receipt'],
                 prep=t['pair'][0]-t['budget'][0],total=t['pair'][1]-t['budget'][0],
                 lag=z['received']-opened,judged=judged))
        check(booked['accounts']==ids[:2] and booked['targets']==actual_units and booked['sizes']==sizes)
        delta=[sum(v for u,v in zip(actual_units,sizes) if u==a) for a in ids[:2]]
        check(booked['before']==[100,100] and booked['after']==[100-v for v in delta])
        check(booked['entry']==dict(attempts=keys,revision=1 if case=='old' else 2,delta=delta))
    timing(end['reads'],ROLES,last)
    return result


def measure(rows):
    out={}
    for arm in ARMS:
        decisions=[r['judged'][arm] for r in rows]
        errors=sum(d['excluded'] for d in decisions)
        unique=sum(d['width']==1 for d in decisions)
        right=sum(d['correct'] for d in decisions)
        valid=sum(d['timely'] for d in decisions)
        check(unique==right+errors)
        out[arm]=dict(n=len(rows),right=right,valid=valid,late=right-valid,error=errors,
                      uncertain=len(rows)-unique,unique=unique,
                      pre=sum(d['before_commit_hit'] for d in decisions),
                      timely_error=sum(d['delivered'] and d['excluded'] for d in decisions))
    return out


def summary(mode):
    rows=replay(mode)
    main=[r for r in rows if r['chosen']]
    def by(field,subset=main):
        return {k:measure([r for r in subset if r[field]==k])
                for k in sorted({r[field] for r in subset})}
    def quantile(key):
        v=sorted(r[key] for r in main)
        return [v[(len(v)*p-1)//100] for p in (50,95,100)]
    def versus(subset):
        counts=Counter()
        for r in subset:
            a,b=[r['judged'][arm] for arm in ('receipt','fused')]
            counts['gain']+=b['timely'] and not a['timely']
            counts['loss']+=a['timely'] and not b['timely']
            counts['new_exclusion']+=b['excluded'] and not a['excluded']
            counts['saved']+=a['excluded'] and not b['excluded']
        return dict(counts)
    free=[r for r in main if r['policy']!='fixed']
    return dict(total=measure(main),neighbour=measure([r for r in rows if not r['chosen']]),
                free=measure(free),versus=versus(main),versus_free=versus(free),
                case=by('case'),policy=by('policy'),phase=by('truth'),weight=by('weight'),
                clean_free=by('weight',[r for r in free if r['case']=='clean']),
                case_free=by('case',free),size=by('length'),
                overlap=sum(r['overlap'] for r in main),copy=sum(r['copy'] for r in main),
                timely=sum(r['judged']['receipt']['delivered'] for r in main),
                ns={k:quantile(k) for k in ('lag','prep','total')},
                under250=sum(r['total']<250_000_000 for r in main))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:summary(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print(result['full']['total']['fused'])
