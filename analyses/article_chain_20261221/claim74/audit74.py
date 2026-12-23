"""Reproduce the phase sets, timing and controls after sealing four journals."""
from collections import Counter
import gzip
import json
import sys

from capture74 import HERE, ROLES, ARMS, CASES, check, wire, digest, manifest, grid
from audit67 import ground
from audit66 import delivery, ALL
from check_answers import _operation
from workflow_phase_review.task_capacity import beneficiaries

LIMIT=250_000_000


def verify_assignment(f,i,stamp):
    # Independent reconstruction by voting on the selected job's unit,
    # without using the online matching function or the hidden assignment.
    units=set(f['units'])
    votes=[]
    for j in (i,1-i):
        row=f['receipts'][j]
        if not row or row['attempt']!=f['keys'][j] or row['revision']!=2:
            votes.append(units)
        else:
            vote={row['unit']}
            votes.append(vote if j==i else units-vote)
    a,b=votes
    rows=f['ledger']
    c=units
    if all(r['revision']==2 for r in rows):
        c=set(rows[i]['allowed']) & {u for u in units if set(rows[1-i]['allowed'])-{u}}
    choices=[a,a&b,c,(a&b)|(a&c)|(b&c),(a&b)|c]
    expect={arm:v or units for arm,v in zip(ARMS,choices)}
    computed=beneficiaries(f['keys'],f['units'],rows,f['receipts'],i,stamp=f['stamp'],tick=stamp)
    if stamp-f['stamp']>=LIMIT:
        check(computed is None)
    else:
        check(computed==expect)
    return expect


def validate_frame(f,books,assigned,orders,plan,roll):
    op,lang,length,access,flip,offset,case=plan
    lane,neighbor,prior,reverse=roll
    keys,units=f['keys'],f['units']
    peer=1-lane
    check(len(set(units))==2 and set(units)==set(assigned))
    check(keys[0][:3]==keys[1][:3] and keys[0][3]!=keys[1][3])
    if access=='open':
        check(assigned[0]==units[flip])
    else:
        check(assigned[peer]==units[flip])
    for j,k in enumerate(keys):
        for v in (1,2):
            allowed=units
            if j==peer:
                if access=='open' and v==1:
                    allowed=[units[prior]]
                if access!='open':
                    allowed=[units[1-flip if v==1 and access=='amended' else flip]]
            check(books[v-1][j]==dict(attempt=k,revision=v,allowed=sorted(allowed)))
        expected=books[int(case!='stale')][j]
        if j==peer and access!='open' and case in ('wrong','common'):
            expected=dict(expected,allowed=[assigned[lane]])
        check(f['ledger'][j]==expected)
        swapped=case in ('both','common') or (j==lane and case=='one')
        check(orders[j]==dict(attempt=k,revision=2,unit=assigned[1-j if swapped else j]))
        msg=orders[j]
        if j==lane and case in ('borrow','lost'):
            msg=orders[peer] if case=='borrow' else None
        check(f['receipts'][j]==msg)
    check(f['destination'][peer]==units[neighbor])
    check(f['destination'][lane]==assigned[peer if offset else lane])


def evaluate(r,base,z,f,i,truth,end):
    delivery(z,z['receipt'],end)
    check(f['stamp']<z['lookup']<=r['opened']<=r['start']<=r['read']<=r['actual']['at']
          <z['receipt']<=z['issued']<=z['received']<=r['committing']<=r['finish'])
    check(z['copy'] is None or z['copy']==r['prepared'])
    choices=verify_assignment(f,i,z['lookup'])
    ops=_operation(dict(attempt=f['keys'][i]),dict(z,actual=r['actual']),z['receipt'])
    target=f['destination'][i]
    sets={}
    for arm,possible in choices.items():
        phases=set()
        for u in possible:
            phases.update({'q0'} if u==target else ops)
        sets[arm]=phases
    invalid=z['receipt']-f['stamp']>=LIMIT
    if invalid:
        sets={a:set(ALL) for a in ARMS}
    phases=sets['bounded']
    expected=dict(phases=sorted(phases),reason='uncertain' if invalid else 'bounded',
                  automatic_defender_action_authorized=False)
    check(z['answers']=={'bounded':expected})
    lag=z['received']-r['actual']['at']
    span=base['committing']-base['actual']['at']
    live=(z['received']-r['opened']<=LIMIT and z['received']<r['committing']
          and z['received']-f['stamp']<LIMIT)
    return dict(truth=truth,live=live,timely=live and lag<span,sets=sets,lag=lag,span=span,
                elapsed=z['received']-r['opened'])


def replay(mode):
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in (HERE/mode).glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    check({k:digest(v) for k,v in raw.items()}==pins)
    check(end['observed']==pins['observed.jsonl'] and head['code']==manifest())
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    plan=head['plan']
    check(set(head['guests'])==set(ROLES))
    if mode=='full':
        check(sorted(plan)==sorted(grid()))
    else:
        check([p[-1] for p in plan]==list(CASES))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    ledgers={k:lines(k) for k in ROLES}
    issued=lines('observed')
    check(len(issued)==len(plan)==len(head['rolls']))
    check(all(len(t)==(2 if k in ('owner','receiver') else 1)*len(issued) for k,t in ledgers.items()))
    seen=set()
    last={k:0 for k in (*ROLES,'local')}
    results=[]
    for n,(p,roll,e) in enumerate(zip(plan,head['rolls'],issued)):
        check(e['index']==n and len(roll)==4 and set(roll)<={0,1})
        f=e['frame']
        t=e['times']
        for op,host in zip(('budget','owner','order','pair'),ROLES):
            a,b,c,d=t[op]
            check(last['local']<=a<=b and last[host]<=c<=d)
            last['local'],last[host]=b,d
        books=ledgers['budget'][n]
        owners=ledgers['owner'][2*n:2*n+2]
        orders=ledgers['order'][n]
        for host,row in zip(('budget','owner','owner','order'),[books,*owners,orders]):
            check(t[host][2]<=row['registered']<=t[host][3])
        validate_frame(f,books['records'],[o['chain'][0] for o in owners],orders['records'],p,roll)
        runs=ledgers['receiver'][2*n:2*n+2]
        check([r['tag'] for r in runs]==(['plain','measured'] if roll[-1] else ['measured','plain']))
        check(t['pair'][2]<=f['stamp']<=e[runs[0]['tag']]['opened'])
        check(max(r['finish'] for r in runs[0]['work'])<=e[runs[1]['tag']]['opened'])
        check(e['plain']['updates']==[{},{}])
        check(runs[0]['ids']==runs[1]['ids'] and runs[0]['ids'][:2]==f['units'])
        check(len(set(runs[0]['ids']))==3)
        for i,k in enumerate(f['keys']):
            check(k[3] not in seen and k==owners[i]['attempt'])
            seen.add(k[3])
            records={}
            for run in runs:
                r=run['work'][i]
                tag=run['tag']
                records[tag]=r
                check(k==r['attempt']==r['actual']['attempt']==r['prepared']['attempt'])
                check(r['page']==runs[0]['work'][0]['page']==r['actual']['page']==r['prepared']['page'])
                check(e[tag]['opened']==r['opened']<=r['start']<=r['read']<=r['actual']['at']
                      <=r['committing']<=r['finish']<=t['pair'][3])
                check(r['opened']<=r['prep_start']<=r['prepared']['at']<=t['pair'][3])
                kind,assigned,dest,truth=ground(r,owners[i],run['ids'],p[2])
                check(kind==p[0] and dest==f['destination'][i])
                check(r['actual']['value']==r['rows'][kind-1][0][1])
            z=e['measured']['updates'][i]
            row=evaluate(records['measured'],records['plain'],z,f,i,truth,t['pair'][3])
            results.append(dict(row,primary=i==roll[0],access=p[3],case=p[-1],length=str(p[2]),order=runs[0]['tag']))
    for host in ROLES:
        a,b,c,d=end['reads'][host]
        check(last['local']<=a<=b and last[host]<=c<=d)
        last['local']=b
    return results


def summary(rows,arm='bounded'):
    counts=Counter()
    for r in rows:
        counts['n']+=1
        phases=r['sets'][arm]
        hit=phases=={r['truth']}
        counts['correct']+=hit
        counts['excluded']+=r['truth'] not in phases
        counts['ambiguous']+=len(phases)>1
        if arm=='bounded':
            counts['live_correct']+=hit and r['live']
            counts['strict_correct']+=hit and r['timely']
            counts['late']+=not r['timely']
    return dict(counts)


def report(rows):
    main=[r for r in rows if r['primary']]
    def by(field):
        return {key:summary([r for r in main if r[field]==key]) for key in sorted({r[field] for r in main})}
    phases=by('truth')
    return dict(all=summary(main),controls=summary([r for r in rows if not r['primary']]),
                access=by('access'),case=by('case'),length=by('length'),order=by('order'),
                phase=phases,pass_both=[q for q,d in phases.items() if
                   5*d['strict_correct']>=4*d['n'] and 20*d['excluded']<=d['n']],
                alternatives={a:summary(main,a) for a in ARMS},
                duration_ns={k:sorted(r[k] for r in main)[(len(main)*95-1)//100]
                             for k in ('elapsed','lag','span')})


if __name__=='__main__':
    mode=sys.argv[1]
    result=report(replay(mode))
    if '--save' in sys.argv:
        (HERE/(mode+'.json')).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf8')
    else:
        check(result==json.loads((HERE/(mode+'.json')).read_bytes()))
    print(mode,result['all'],result['pass_both'])
