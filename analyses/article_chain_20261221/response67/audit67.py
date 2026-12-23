"""Reproduce the measured streams, then join with the actual service and owner ledgers."""
from collections import Counter
import gzip
import json
import sys
from run67 import (HERE,ROLES,FAULTS,LOSS,BASE,Response,variants,grid,orders,shift,
                   check,wire,digest,manifest)
from guest67 import readout
from audit66 import delivery,ALL,verdict

ARMS=tuple(a+'_'+b for a in BASE for b in ('properties','changes','joint'))


def ground(r,owner,ids,size):
    check(len(r['rows'])==5 and len(r['units'])==3 and len(owner['chain'])==1)
    histogram=list(map(len,r['rows']))
    check(sorted(histogram)==[0,0,0,0,size])
    kind=1+histogram.index(size)
    k,v=r['page']
    check(type(k) is str and len(k)==1 and k in 'abcdef' and v=='from_a_to_b' and k==r['catalog'])
    output=(1,1,1,'from_a_to_b',v)[kind-1]
    check(wire(r['rows'][kind-1])==wire([[k,output]]*size))
    check(sorted(r['units'])==[0,0,1] and all(type(x) is int for x in r['units']))
    received=ids[r['units'].index(1)]
    assigned=owner['chain'][0]
    check(assigned in ids)
    return kind,assigned,received,ALL[0 if received==assigned else kind]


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
    check(len(issued)==len(plan)==len(head['rolls'])==len(head['lanes'])
          ==(8 if mode=='smoke' else len(grid())))
    check(all(len(t)==2*len(issued) for t in ledgers.values()))
    check(Counter(map(wire,plan))<=Counter(map(wire,grid())))
    last=Counter()
    def timing(stage,clocks):
        a,b,c,d=clocks
        check(all(type(t) is int for t in clocks))
        check(last['local']<=a<=b and last[stage]<=c<=d)
        last['local'],last[stage]=b,d
    result=[]
    seen=set()
    for n,((op,lang,const,size,policy,fault,loss,offset),e) in enumerate(zip(plan,issued)):
        t,out=e['times'],e['outputs']
        check(e['index']==n and len(e['input'])==len(e['updates'])==len(out['answers'])==2)
        for stage in ROLES:
            timing(stage,t[stage if stage!='receiver' else 'pair'])
        lane=head['lanes'][n]
        check(lane in (0,1) and len(head['rolls'][n])==2)
        opened,cut=e['opened'],e['cut']
        check(t['pair'][2]<=opened<=cut)
        delivery(out,cut,t['pair'][3])
        first,second=e['input']
        ids=first['accounts']
        check(ids==second['accounts'] and first['attempt'][:3]==second['attempt'][:3]
              and first['destination']==second['destination'])
        for i,p in enumerate(e['input']):
            k=p['attempt']
            check(p['cut']==cut and k[3] not in seen and len(set(k+ids))==10)
            seen.add(k[3])
            observers=(Response(p,exercise=True),Response(p))
            initial=out['answers'][i]
            check(wire(readout(observers,BASE))==wire(initial))
            chosen=i==lane
            f=fault if chosen else 'clean'
            missing=loss if chosen else 'none'
            final={m:(out['received'],initial[m.split('_')[0]]['lab'],False) for m in ARMS}
            events=e['updates'][i]
            check(sorted(z['message']['source'] for z in events)==
                  (['properties'] if missing=='changes' else ['changes','properties']))
            stamp=cut
            for z in events:
                msg,receipt=z['message'],z['receipt']
                check(stamp<=receipt and msg['at']<receipt)
                delivery(z,receipt,t['pair'][3])
                stamp=z['received']
                for o in observers:
                    o.observe(msg,receipt)
                methods=variants(msg['source'])
                check(wire(z['answers'])==wire(readout(observers,methods)))
                for m in methods:
                    final[m]=stamp,z['answers'][m]['lab'],True
            check(not observers[0].bad)
            budget,owner,order,r=records=[ledgers[a][2*n+i] for a in ROLES]
            check(all(v['attempt']==k for v in records))
            for role,record in zip(ROLES,records[:-1]):
                check(t[role][2]<=record['registered']<=t[role][3])
            check(t['pair'][2]<=r['ready']<=p['received']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['read']<=r['committing']<=r['finish']<=t['pair'][3])
            kind,assigned,dest,truth=ground(r,owner,ids,size)
            check(k[4]==r['page'][0] and r['page']==ledgers['receiver'][2*n]['page'])
            check(kind==op and dest==p['destination'] and (not chosen or shift(ids,assigned,offset)==dest))
            check(wire(sorted(budget['open']))==wire([0,0,1]) and budget['accounts']==ids)
            demand=ids[budget['open'].index(1)]
            check(not chosen or policy!='follow' or demand==assigned)
            step,flip,move=head['rolls'][n][i]
            check({step,flip,move}<=set((-1,1)))
            doc=orders(ids,assigned,f,step,flip)
            check(doc==[order['budget'],order['route']]==[p['budget'],p['route']])
            visible=shift(ids,demand,move) if f in ('need','both') else demand
            check(p['need']==(None if missing=='need' else visible))
            bits=['0100','0000' if const else '0001','0000' if const else '1100','0000','0011'][kind-1]
            for src,pattern in (('properties','1100' if kind<=3 else '0011'),('changes',bits)):
                check(wire(r[src])==wire(dict(attempt=k,source=src,at=r[src]['at'],
                                              values=[b=='1' for b in pattern])))
            check(r['read']<=r['probe_start']<=r['changes']['at']<=t['pair'][3])
            check(r['read']<=r['properties']['at']<r['committing'])
            check(all(wire(z['message'])==wire(r[z['message']['source']]) for z in events))
            judged={m:verdict(truth,ans,at,r,mid,ALL) for m,(at,ans,mid) in final.items()}
            result.append(dict(truth=truth,chosen=chosen,policy=policy if chosen else 'free',
                               lang=lang,constant=const,size=size,fault=f,loss=missing,judged=judged,
                               demand_matches=demand==assigned,reg=t['order'][1]-t['budget'][0],
                               remote=t['pair'][1]-t['budget'][0],probe=r['changes']['at']-r['probe_start'],
                               work=r['finish']-r['start'],arrived=r['changes']['at']<r['finish']))
    for role in ROLES:
        timing(role,end['reads'][role])
    return result


def percentile(values):
    seq=sorted(values)
    return [seq[(i*len(seq)-1)//100] for i in (50,95)]


def table(rows):
    by_arm={}
    if not rows:
        return by_arm
    for m in ARMS:
        a=[r['judged'][m] for r in rows]
        hit=sum(v['timely'] for v in a)
        exc=sum(v['excluded'] for v in a)
        late=sum(v['correct'] and not v['timely'] for v in a)
        amb=sum(not v['excluded'] and v['width']>1 for v in a)
        check(hit+exc+late+amb==len(rows))
        by_arm[m]=dict(n=len(a),timely=hit,excluded=exc,late=late,ambiguous=amb,
                       wrong_single=sum(v['width']==1 and v['excluded'] for v in a),
                       before_commit=sum(v['before_commit_hit'] for v in a),
                       meets=5*hit>=4*len(a) and 20*exc<=len(a),lag_ns=percentile(v['lag'] for v in a))
    return by_arm


def group(rows):
    return dict(total=table(rows),phases={q:table([v for v in rows if v['truth']==q]) for q in ALL})


def summary(mode):
    records=replay(mode)
    main=[r for r in records if r['chosen']]
    normal=[r for r in main if r['fault']=='clean' and r['loss']=='none']
    out=dict(primary=group(main),controls=group([r for r in records if not r['chosen']]),normal=group(normal))
    for label,rows in [('all',main),('normal',normal)]:
        out[label+'_conditions']={}
        for name in ('policy','lang','size','fault','loss','constant','demand_matches'):
            out[label+'_conditions'][name]={str(x):group([r for r in rows if r[name]==x])
                                          for x in sorted({r[name] for r in rows})}
    out['by_assignment']={a+'_'+b:table([r for r in main if r['policy']==a and r['fault']==b])
                          for a in ('follow','free') for b in FAULTS}
    out['time_ns']={k:percentile(r[k] for r in main) for k in ('probe','work','reg','remote')}
    out['probe_before_end']=sum(r['arrived'] for r in main)
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:summary(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print('paired replay verified',result['full']['primary']['total']['agree_joint'])
