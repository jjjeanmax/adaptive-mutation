"""Audit matched EVE-NG ledgers and recompute phase sets without calling Trial or Book."""
from collections import Counter
import gzip
import json
import sys
from run68 import HERE, ROLES, ARMS, check, wire, digest, manifest, grid
from audit67 import ground, percentile
from audit66 import delivery,ALL,verdict


def recompute(p, traces, tick, opened):
    """Receipt-time prefix only. Resolve uniqueness across both enrolled attempts."""
    known=[t for t in traces if t['received']<tick]
    mine=[t for t in known if list(t['key'])==p['attempt']]
    check(len(mine) in (1,2))
    reserve=mine[0]
    others=[t for t in known if t['line']==reserve['line']]
    reason='current_reservation'
    if any(t['revoked'] for t in mine):
        reason='withdrawn_reservation'
    elif len(others)!=1:
        reason='shared_or_retired_line'
    elif reserve['received']>=opened or reserve['end']<=tick:
        reason='reservation_outside_window'
    return dict(unit=reserve['target'] if reason=='current_reservation' else None,
                reason=reason,refs=sorted(t['ref'] for t in others))


def answers(p,prior,now,signals):
    paper,=set(p['route']).intersection(p['budget'])
    ids={'papers':paper,'agree':paper if paper==p['need'] else None,
         'line':now, 'checked':paper if paper==now else None,
         'opening':paper if paper==prior else None}
    options=set(ALL[1:])
    for name,bits in signals.items():
        pattern=''.join('1' if x else '0' for x in bits)
        if name=='properties':
            options.intersection_update({'1100':ALL[1:4],'0011':ALL[4:]}[pattern])
        else:
            options.intersection_update({'0100':['q1'],'0001':['q2'],'1100':['q3'],
                                         '0000':['q2','q3','q4'],'0011':['q5']}[pattern])
    check(options)
    out={}
    for m,unit in ids.items():
        possible=({'q0'}|options if unit is None else
                  {'q0'} if unit==p['destination'] else options)
        out[m]=dict(phases=sorted(possible),reason='unresolved' if unit is None else 'compatible',
                    automatic_defender_action_authorized=False)
    return out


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
    for n,((op,lang,size,policy,offset,fault,case),e) in enumerate(zip(plan,issued)):
        t,out=e['times'],e['outputs']
        check(e['index']==n and len(e['input'])==len(e['updates'])==len(out['answers'])==2)
        for stage in ('budget','owner','reserve','order','pair'):
            if stage=='reserve':
                last['reserve']=last['budget']
            timing(stage,t[stage])
            if stage=='reserve':
                last['budget']=last['reserve']
        lane=head['lanes'][n]
        check(lane in (0,1) and len(head['rolls'][n])==2)
        opened,cut,use=e['opened'],e['cut'],e['use']
        check(t['pair'][2]<=opened<=cut)
        delivery(out,cut,use)
        delivery(e['rechecked'],use,t['pair'][3])
        first,second=e['input']
        ids=first['accounts']
        check(ids==second['accounts'] and first['attempt'][:3]==second['attempt'][:3]
              and first['destination']==second['destination'])
        entries=e['receipts']
        check(len(entries)==2+int(case in ('before','after')))
        prev=t['pair'][2]
        for j,entry in enumerate(entries):
            a,b=entry['start'],entry['received']
            check(prev<=a<=b and entry['end']==a+250_000_000 and entry['ref']==str(j))
            prev=b
            check(entry['revoked'] is (j>=2))
            if j<2:
                check(b<opened)
            elif case=='before':
                check(b<opened)
            else:
                check(out['received']<=a<=b<use)
        for i,p in enumerate(e['input']):
            k=p['attempt']
            check(p['cut']==cut and k[3] not in seen and len(set(k+ids))==10)
            seen.add(k[3])
            # Reconstruct each delivered version before opening corresponding truth.
            prior=recompute(p,entries,cut,opened)
            latest=recompute(p,entries,use,opened)
            check(prior==e['prior'][i] and latest==e['latest'][i])
            a,b=prior['unit'],latest['unit']
            check(wire(answers(p,a,a,{}))==wire(out['answers'][i]))
            check(wire(answers(p,a,b,{}))==wire(e['rechecked']['answers'][i]))
            events=e['updates'][i]
            check(sorted(z['message']['source'] for z in events)==['changes','properties'])
            stamp=e['rechecked']['received']
            signals={}
            for z in events:
                msg,receipt=z['message'],z['receipt']
                check(stamp<=receipt and msg['at']<receipt and msg['attempt']==k)
                delivery(z,receipt,t['pair'][3])
                stamp=z['received']
                signals[msg['source']]=msg['values']
                check(wire(answers(p,a,b,signals))==wire(z['answers']))
            budget,owner,order,r=records=[ledgers[role][2*n+i] for role in ROLES]
            check(all(v['attempt']==k for v in records))
            for role,record in zip(ROLES,records[:-1]):
                check(t[role][2]<=record['registered']<=t[role][3])
            check(t['reserve'][2]<=budget['reserved']<=t['reserve'][3])
            check(t['pair'][2]<=r['ready']<=p['received']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['read']<=r['committing']<=r['finish']<=t['pair'][3])
            kind,assigned,dest,truth=ground(r,owner,ids,size)
            chosen=i==lane
            check(k[4]==r['page'][0] and r['page']==ledgers['receiver'][2*n]['page'])
            check(kind==op and dest==p['destination'] and (not chosen or ids[(ids.index(assigned)+offset)%3]==dest))
            check(wire(sorted(budget['open']))==wire([0,0,1]) and budget['accounts']==ids)
            demand=ids[budget['open'].index(1)]
            check(sorted(ids)==sorted(budget['priority']) and len(set(owner['eligible']))==2)
            options=[u for u in budget['priority'] if u in owner['eligible']]
            check(len(options)==2 and options[0]==budget['unit'] and assigned in options)
            if chosen and policy!='free':
                check(assigned==options[int(policy=='switch')])
            step,flip=head['rolls'][n][i]
            check({step,flip}<=set((-1,1)))
            wrong=ids[(ids.index(assigned)+step)%3]
            damaged=chosen and fault=='both'
            paper=wrong if damaged else assigned
            docs=[sorted([paper,ids[(ids.index(paper)+j)%3]]) for j in (flip,-flip)]
            check(docs==[order['budget'],order['route']]==[p['budget'],p['route']])
            check(p['need']==(wrong if damaged else demand))
            mode=case if chosen else 'clean'
            other=ledgers['budget'][2*n+1-i]['line']
            check(other!=budget['line'])
            line=other if mode=='shared' else budget['line']
            unit=wrong if mode=='substitute' else budget['unit']
            for record in [entries[i]]+([entries[2]] if chosen and len(entries)>2 else []):
                check(record['key']==k and record['line']==line and record['target']==unit and record['ticket']==k[0])
            cancelled=mode in ('before','after','silent')
            check(('cancelled' in r)==cancelled and r['active']==int(not cancelled))
            if cancelled:
                check(r['ready']<=r['cancelled']<opened if mode=='before' else out['received']<=r['cancelled']<use)
                if mode!='silent':
                    check(r['cancelled']<=entries[2]['start'])
            bits=('0100','0001','1100','0000','0011')[kind-1]
            for src,pattern in (('properties','1100' if kind<=3 else '0011'),('changes',bits)):
                check(wire(r[src])==wire(dict(attempt=k,source=src,at=r[src]['at'],
                                              values=[b=='1' for b in pattern])))
            check(opened<=r['prep_start']<=r['prepared']<=r['probe_start']<=r['changes']['at']<=t['pair'][3])
            check(r['read']<=r['probe_start'] and r['read']<=r['properties']['at']<r['committing'])
            check(all(wire(z['message'])==wire(r[z['message']['source']]) for z in events))
            judged={m:verdict(truth,ans,stamp,r,True,ALL) for m,ans in events[-1]['answers'].items()}
            result.append(dict(truth=truth,chosen=chosen,policy=policy if chosen else 'free',
                               lang=lang,size=size,fault=fault if chosen else 'clean',case=mode,
                               correct_source=unit==assigned,prior=a is not None,latest=b is not None,
                               early=out['received']<r['start'],rechecked=e['rechecked']['received']<r['start'],
                               early_due=out['received']-opened<250_000_000,
                               check_due=e['rechecked']['received']-opened<250_000_000,
                               cancelled=cancelled,judged=judged))
    for role in ROLES:
        if role=='receiver':
            last[role]=last['pair']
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
        result['meta']=dict(n=len(items),available=sum(i['latest'] for i in items),
                early=sum(i['early'] and i['early_due'] for i in items),
                reviewed=sum(i['rechecked'] and i['check_due'] for i in items),
                prior=sum(i['prior'] for i in items),correct_source=sum(i['correct_source'] for i in items),
                revoked=sum(i['cancelled'] for i in items))
        return result
    def slices(items,by):
        return {str(g):totals([x for x in items if x[by]==g]) for g in sorted({x[by] for x in items})}
    result=dict(total=totals(main),control=totals([i for i in rows if not i['chosen']]))
    for field in ('truth','policy','case','lang','size','fault'):
        result[field]=slices(main,field)
    for intact in (True,False):
        normal=[i for i in main if i['case']=='clean' and i['fault']==('clean' if intact else 'both')]
        result['normal' if intact else 'joint_error']=slices(normal,'policy')
    pairs=[]
    for a,b in zip(rows[::2],rows[1::2]):
        if (a['truth']=='q0') != (b['truth']=='q0'):
            pairs.append((a['judged'],b['judged']))
    result['pairs']={m:dict(n=len(pairs),both=sum(x[m]['timely'] and y[m]['timely'] for x,y in pairs),
                        any_excluded=sum(x[m]['excluded'] or y[m]['excluded'] for x,y in pairs))
                     for m in ARMS}
    return result


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:summary(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print(result['full']['total']['checked'])
