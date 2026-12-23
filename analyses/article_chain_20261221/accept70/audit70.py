"""Audit matched EVE-NG ledgers and recompute phase sets without calling the observer."""
from collections import Counter
import gzip
import json
import sys
from capture70 import HERE, ROLES, ARMS, check, wire, digest, manifest, grid
from audit67 import ground, percentile
from audit66 import delivery,ALL,verdict


def verify_answers(p,z):
    actual=z['actual']
    group=ALL[1:4] if actual['values']==[True,True,False,False] else ALL[4:]
    mode={'0100':{'q1'},'0001':{'q2'},'1100':{'q3'},
          '0000':{'q2','q3','q4'},'0011':{'q5'}}
    candidates=set(group)
    when=z['receipt']
    if z['copy'] is not None and z['copy']['at']<when:
        candidates &= mode[''.join(str(int(v)) for v in z['copy']['bits'])]
    check(candidates and actual['at']<when)
    dest=p['destination']
    paper,=set(p['route'])&set(p['budget'])
    need=dict(p['mapping'])[p['request']['slot']]
    history={role:(ns,body) for ns,role,body in p['receipts'] if ns<when}
    stated=valid=None
    if 'accepted' in history and 'dispatch' in history:
        t,doc=history['dispatch']
        u,ack=history['accepted']
        if (min(t,u)+250000000>when and ack==dict(doc,unit=ack['unit'],active=True)
                and ack['unit'] in p['eligible']):
            stated=ack['unit']
            if 'reread' in history:
                v,row=history['reread']
                if v>max(t,u) and row==ack:
                    valid=stated
    expected={}
    for tag,who in [('previous',need if need==paper else None),('reported',stated),
                    ('reread',valid),('reread_raw',valid),('papers',paper if stated==paper else None),
                    ('combined',paper if valid==paper else None)]:
        pool=set(group) if tag=='reread_raw' else candidates
        unresolved=dest in p['eligible'] and who is None
        phases=(pool|{'q0'}) if unresolved else ({'q0'} if dest==who else pool)
        expected[tag]=dict(phases=sorted(phases),reason='uncertain' if unresolved else 'matched',
                           automatic_defender_action_authorized=False)
    check(wire(expected)==wire(z['answers']))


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
    allslots=set()
    tokens=set()
    for n,((op,lang,size,policy,offset,fault,condition),e) in enumerate(zip(plan,issued)):
        t=e['times']
        check(e['index']==n and len(e['input'])==len(e['updates'])==2)
        for stage in ('budget','owner','accept','headers','order','lookup','pair'):
            host={'accept':'budget','lookup':'budget','headers':'receiver','pair':'receiver'}.get(stage,stage)
            timing(host,t[stage])
        lane=head['lanes'][n]
        check(lane in (0,1) and len(head['rolls'][n])==2)
        opened=e['opened']
        check(t['pair'][2]<=opened)
        first,second=e['input']
        ids=first['accounts']
        check(ids==second['accounts'] and first['attempt'][:3]==second['attempt'][:3]
              and first['destination']==second['destination'] and len(set(ids))==3)
        for i,p in enumerate(e['input']):
            k=p['attempt']
            check(k[3] not in seen and len(set(k+ids))==10)
            seen.add(k[3])
            z=e['updates'][i]
            delivery(z,z['receipt'],t['pair'][3])
            verify_answers(p,z)
            budget,owner,order,r=records=[ledgers[role][2*n+i] for role in ROLES]
            check(all(v['attempt']==k for v in records))
            for role,record in zip(ROLES,records[:-1]):
                check(t[role][2]<=record['registered']<=t[role][3])
            check(t['lookup'][2]<=budget['reviewed']<=t['lookup'][3])
            check(t['accept'][2]<=budget['processed']<=t['accept'][3])
            check(t['pair'][2]<=r['ready']<=p['received']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['read']<=r['committing']<=r['finish']<=t['pair'][3])
            kind,assigned,dest,truth=ground(r,owner,ids,size)
            chosen=i==lane
            check(k[4]==r['page'][0] and r['page']==ledgers['receiver'][2*n]['page'])
            check(kind==op and dest==p['destination'] and (not chosen or ids[(ids.index(assigned)+offset)%3]==dest))
            eligible=set(budget['eligible'])
            check(len(eligible)==2 and eligible<set(ids) and assigned in eligible
                  and p['eligible']==sorted(eligible) and p['mapping']==budget['mapping'])
            slots=dict(p['mapping'])
            check(len(slots)==3 and set(slots.values())==set(ids) and not allslots.intersection(slots))
            allslots.update(slots)
            orig=budget['original']
            need=budget['unit']
            case=condition if chosen else 'fresh'
            check(need==slots[orig['slot']] and need in eligible)
            check(p['request']==orig==dict(attempt=k,slot=orig['slot'],version=2))
            if chosen and policy!='free':
                check((need==assigned)==(policy=='follow'))
            other,=eligible-{assigned}
            first,final=owner['releases']
            for v,release in enumerate([first,final],1):
                check(release==dict(attempt=k,revision=v,transfer=release['transfer']))
                check(release['transfer'] not in tokens)
                tokens.add(release['transfer'])
            sent_to=other if case=='shared' else assigned
            reverse={u:s for s,u in slots.items()}
            check(budget['posted']==[[first,reverse[need]],[final,reverse[sent_to]]])
            old=dict(first,unit=need,active=True)
            ack=dict(final,unit=sent_to,active=True)
            check(budget['accepted']==[old,ack])
            check(budget['current']==dict(ack,active=case!='withdrawn'))
            forwarded={'missing':None,'silent':old,'early':old,
                       'altered':dict(ack,unit=other),
                       'peer':ledgers['budget'][2*n+1-i]['accepted'][-1]}.get(case,ack)
            msgs=p['receipts']
            expected=[['dispatch',first if case=='silent' else final]]
            if forwarded is not None:
                expected.append(['accepted',forwarded])
            expected.append(['reread',budget['current']])
            check(wire(expected)==wire([m[1:] for m in msgs]))
            check(all(t['headers'][2]<=x[0]<=t['headers'][3] for x in msgs[:-1]))
            check(t['pair'][2]<=msgs[-1][0]<=p['received'])
            altered=chosen and fault=='both'
            other,=eligible-{assigned}
            who=other if altered else assigned
            sign=head['rolls'][n][i][1]
            check(sign in (-1,1))
            docs=[sorted([who,ids[(ids.index(who)+j)%3]]) for j in (sign,-sign)]
            check(docs==[order['budget'],order['route']]==[p['budget'],p['route']])
            bits=('0100','0001','1100','0000','0011')[kind-1]
            raw='1100' if kind<=3 else '0011'
            value=r['rows'][kind-1][0][1]
            check(wire(r['actual'])==wire(dict(attempt=k,version=2,page=r['page'],value=value,
                         values=[b=='1' for b in raw],at=r['actual']['at']))==wire(z['actual']))
            check(wire(r['prepared'])==wire(dict(attempt=k,version=2,page=r['page'],base=value,
                         bits=[b=='1' for b in bits],at=r['prepared']['at'])))
            check(opened<=r['prep_start']<=r['prepared']['at']<=t['pair'][3])
            check(r['read']<=r['actual']['at']<r['committing'] and r['actual']['at']<=z['receipt'])
            if z['copy'] is not None:
                check(z['copy']==r['prepared'] and z['copy']['at']<=z['receipt'])
            judged={m:verdict(truth,ans,z['received'],r,True,ALL) for m,ans in z['answers'].items()}
            result.append(dict(truth=truth,chosen=chosen,policy=policy if chosen else 'free',
                               lang=lang,size=size,fault='both' if altered else 'clean',state=case,
                               outside=dest not in eligible,aligned=need==assigned,copy=z['copy'] is not None,
                               docs=t['lookup'][1]-t['budget'][0],judged=judged,
                               read_ns=t['lookup'][1]-t['lookup'][0],
                               overlap=(max(a['start'] for a in ledgers['receiver'][2*n:2*n+2]) <
                                        min(a['finish'] for a in ledgers['receiver'][2*n:2*n+2]))))
    for role in ROLES:
        timing(role,end['reads'][role])
    return result


def group(items):
    return {m:dict(n=len(items),timely=sum(r[m]['timely'] for r in items),
                   excluded=sum(r[m]['excluded'] for r in items),
                   late=sum(r[m]['correct'] and not r[m]['timely'] for r in items),
                   before_commit=sum(r[m]['before_commit_hit'] for r in items),
                   wrong=sum(r[m]['excluded'] and r[m]['width']==1 and r[m]['delivered'] for r in items),
                   lag_ns=percentile(r[m]['lag'] for r in items) if items else None)
            for m in ARMS}


def summary(mode):
    rows=replay(mode)
    main=[x for x in rows if x['chosen']]
    def totals(items):
        result=group([row['judged'] for row in items])
        result['meta']=dict(n=len(items),outside=sum(i['outside'] for i in items),
               aligned=sum(i['aligned'] for i in items),copy=sum(i['copy'] for i in items),
               docs=percentile(i['docs'] for i in items) if items else None,
               read_ns=percentile(i['read_ns'] for i in items) if items else None,
               on_time=sum(i['judged']['reread']['delivered'] for i in items),
               before=sum(i['judged']['reread']['delivered'] and i['judged']['reread']['before_commit']
                          for i in items))
        return result
    def slices(items,by):
        return {str(g):totals([x for x in items if x[by]==g]) for g in sorted({x[by] for x in items})}
    result=dict(total=totals(main),control=totals([i for i in rows if not i['chosen']]))
    for field in ('truth','policy','lang','size','fault','state','overlap'):
        result[field]=slices(main,field)
    result['by_state']={}
    for state in result['state']:
        local=[r for r in main if r['state']==state]
        pairs=[]
        for a,b in zip(rows[::2],rows[1::2]):
            if (a if a['chosen'] else b)['state']==state and (a['truth']=='q0') != (b['truth']=='q0'):
                pairs.append((a['judged'],b['judged']))
        summary={m:dict(n=len(pairs),both=sum(x[m]['timely'] and y[m]['timely'] for x,y in pairs),
                    any_excluded=sum(x[m]['excluded'] or y[m]['excluded'] for x,y in pairs))
                 for m in ARMS}
        result['by_state'][state]=dict(phases=slices(local,'truth'),pairs=summary,
                                        faults=slices(local,'fault'),policy=slices(local,'policy'))
    for s,items in result['by_state'].items():
        local=[r for r in main if r['state']==s]
        items['cross']={rule:slices([x for x in local if x['policy']==rule],'fault')
                        for rule in sorted({x['policy'] for x in local})}
    return result


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:summary(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print(result['full']['total']['reread'])
