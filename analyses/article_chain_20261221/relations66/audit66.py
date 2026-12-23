"""Replay sealed packets with both profiles, then score against owner and committed rows."""
from collections import Counter
import gzip
import json
import sys
from run66 import (HERE, FAULTS, LOSS, ROLES, EARLY, LATE, CHANNELS, Observer, check, digest,
                   wire, grid, documents, manifest)
from guest66 import readout
from audit64 import ALL, LIMIT, evidence, observed_truth, verdict


def delivery(packet, earliest, end):
    check(earliest<=packet['issued']<=packet['received']<=end)
    check(packet['ack']==digest(wire(packet['answers'])))


def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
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
    check(len(issued)==len(plan)==len(head['history'])==len(head['steps'])==len(head['flips'])==len(head['offsets'])==len(head['lanes'])==len(head['peerspec'])
          ==(8 if mode=='smoke' else len(grid())))
    check(all(len(t)==2*len(issued) for t in ledgers.values()))
    check(Counter(map(tuple,plan))<=Counter(map(tuple,grid())))
    last=Counter()
    def timing(stage,clocks):
        a,b,c,d=clocks
        check(all(type(t) is int for t in clocks))
        check(last['local']<=a<=b and last[stage]<=c<=d)
        last['local'],last[stage]=b,d
    result=[]
    seen=set()
    for n,((new,initial,dest,alt,length,collision,loss,fault),event) in enumerate(zip(plan,issued)):
        t,outputs=event['times'],event['outputs']
        check(event['index']==n and len(event['input'])==len(event['updates'])==2)
        for stage in ROLES:
            timing(stage,t[stage if stage!='receiver' else 'pair'])
        lane=head['lanes'][n]
        check(lane in (0,1) and len(event['grants'])==len(outputs['answers'])==2)
        opened,cut=event['opened'],event['cut']
        check(t['pair'][2]<=opened<=cut)
        delivery(outputs,cut,t['pair'][3])
        one,two=event['input']
        accounts=one['accounts']
        keys=[one['attempt'],two['attempt']]
        check(keys[0][:3]==keys[1][:3] and keys[0][4]==keys[1][4])
        check(one['request']==two['request']==dict(read='page',destination=accounts[dest]))
        check(accounts==two['accounts'] and len(set(accounts))==3)
        check(all(len(k)==7 and len(set(k+accounts))==10 for k in keys))
        check(not seen.intersection(x[3] for x in keys) and keys[0][3]!=keys[1][3])
        seen.update(x[3] for x in keys)
        args=[(new,initial,alt,loss,fault) if i==lane
              else (*head['peerspec'][n],False,'none','clean') for i in range(2)]
        docs=[[],[]]
        for i,k in enumerate(keys):
            b,c,alternate,dropped,f=args[i]
            step,flip,offset=[head[x][n][i] for x in ('steps','flips','offsets')]
            check(step in (-1,1) and flip in (0,1) and offset in (-1,1) and c in range(3))
            intended=documents(accounts,k,c,f,step,flip,offset)
            for role in ROLES[:-1]:
                log=ledgers[role][2*n+i]
                check(log['attempt']==k and log['chain']==intended[role][1])
                check(t[role][2]<=log['registered']<=t[role][3])
                for v,item in enumerate(log['chain'],1):
                    docs[i].append(dict(attempt=k,source={'owner':'notice','order':'route',
                                       'budget':'budget'}[role],version=v,value=None if role=='owner' else item))
        for i,p in enumerate((one,two)):
            idx=2*n+i
            r=ledgers['receiver'][idx]
            o=ledgers['owner'][idx]
            b,c,alternate,dropped,f=args[i]
            a=head['history'][n][i]
            prior,current,user,truth=observed_truth(r,o,accounts,length)
            check((prior,current,user)==(a,b,dest) and p['cut']==cut and p['attempt']==r['attempt'])
            check(r['page']==ledgers['receiver'][2*n]['page'])
            check(t['pair'][2]<=r['ready']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['finish']<=t['pair'][3])
            early=docs[i].copy()
            early.append(dict(attempt=keys[i],source='previous',version=1,
                              value=[int(k==prior) for k in range(1,6)]))
            check(evidence(p['events'])==Counter(map(wire,early)))
            check(all(r['ready']<=e['received']<cut for e in p['events']))
            grant=event['grants'][i]
            check(t['owner'][2]<=o['granted']<=o['registered']<=t['owner'][3])
            check(r['ready']<=grant['received']<cut and o['allowed']==intended_grant(head,n,i,accounts,c,f))
            check(grant==dict(attempt=keys[i],version=1,allowed=o['allowed'],received=grant['received']))
            key,body=r['page']
            check((len(key)==1 and body=='from_a_to_b') if collision
                  else (8<=len(key)<=32 and len(body)==32))
            check(r['start']<=r['columns']['at']<=r['relations']['at']<r['committing']<=r['finish'])
            cols=['k','body']
            if not alternate and current<=3:
                cols.extend(['k','body' if current==2 else 'k'])
            value=r['rows'][current-1][-1][1]
            rel=[value==len(key),value in (0,1),value=='from_a_to_b',value==body]
            for src,values in [('columns',cols),('relations',rel)]:
                check(wire(r[src])==wire(dict(attempt=keys[i],source=src,values=values,at=r[src]['at'])))
            observers=(Observer(p,grant,exercise=True),Observer(p,grant))
            first=outputs['answers'][i]
            check(wire(first)==wire(readout(observers,EARLY)))
            judged={}
            for arm in EARLY+LATE:
                ref='checked' if arm in ('checked','guard') else 'documents'
                judged[arm]=verdict(truth,first[ref]['lab'],outputs['received'],r,False,ALL)
            stamps=cut
            later=event['updates'][i]
            check([x['message']['source'] for x in later]==[k for k in CHANNELS if dropped not in (k,'both')])
            for packet in later:
                msg,receipt=packet['message'],packet['receipt']
                source=msg['source']
                check(wire(r[source])==wire(msg) and stamps<=receipt and msg['at']<receipt)
                delivery(packet,receipt,t['pair'][3])
                stamps=packet['received']
                for observer in observers:
                    observer.accept(msg,receipt)
                check(wire(packet['answers'])==wire(readout(observers,CHANNELS[source])))
                for arm,views in packet['answers'].items():
                    check(views['public']['phases']==ALL and not views['public']['automatic_defender_action_authorized'])
                    ref='checked' if arm=='guard' else 'documents'
                    judged[arm]=verdict(truth,views['lab'],stamps,r,True,first[ref]['lab']['phases'])
            check(not observers[0].invalid)
            result.append(dict(truth=truth,prior=prior,current=current,chosen=i==lane,
                               fault=f,length=length,alternate=alternate,collision=collision,loss=dropped,
                               changed=prior!=current,judged=judged))
    for role in ROLES:
        timing(role,end['reads'][role])
    return result


def intended_grant(head,n,i,accounts,c,f):
    return sorted([a for j,a in enumerate(accounts) if j!=c] if f in ('permit','combined') else
                  [accounts[c],accounts[(c+head['steps'][n][i])%3]])


def table(rows):
    by_arm={}
    for arm in EARLY+LATE:
        a=[r['judged'][arm] for r in rows]
        if not a:
            continue
        hits=sum(v['timely'] for v in a)
        exc=sum(v['excluded'] for v in a)
        lags=sorted(v['lag'] for v in a)
        late=sum(v['correct'] and not v['timely'] for v in a)
        ambiguous=sum(v['width']>1 and not v['excluded'] for v in a)
        check(hits+exc+late+ambiguous==len(a))
        by_arm[arm]=dict(n=len(a),timely=hits,excluded=exc,late=late,ambiguous=ambiguous,
                         wrong_single=sum(v['width']==1 and v['excluded'] for v in a),
                         before_commit=sum(v['before_commit_hit'] for v in a),
                         meets=5*hits>=4*len(a) and 20*exc<=len(a),
                         lag_ns_p50=lags[(len(a)-1)//2],lag_ns_p95=lags[(95*len(a)-1)//100])
    return by_arm


def group(rows):
    return dict(total=table(rows),phases={q:table([v for v in rows if v['truth']==q]) for q in ALL})


def summary(mode):
    rows=replay(mode)
    main=[r for r in rows if r['chosen']]
    normal=[r for r in main if r['fault']=='clean' and r['loss']=='none']
    out=dict(primary=group(main),controls=group([r for r in rows if not r['chosen']]),normal=group(normal))
    for name in ('fault','loss','alternate','collision','length','changed'):
        out[name]={str(x):group([r for r in main if r[name]==x]) for x in sorted({r[name] for r in main})}
    out['normal_by_pattern']={str((alt,col,length)):group([r for r in normal if
        (r['alternate'],r['collision'],r['length'])==(alt,col,length)])
        for alt in (False,True) for col in (False,True) for length in (1,32)}
    return out


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={k:summary(k) for k in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(result)==wire(json.loads(path.read_bytes())))
    print('paired replay verified',result['full']['primary']['total']['guard'])
