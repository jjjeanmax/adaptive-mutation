"""Reconcile primary records and derive an independent solution of every assignment."""
import argparse
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
from uuid import UUID

if __package__:
    from . import metrics
else:
    import metrics

ROOT = Path(__file__).resolve().parent
PIN = '98d38eecf45b563f806e5719529fedf605f8267d001ffd2cefe34bb1acbd6f57'
PLAN = 'df2955890258cc9d2c578e67fd847c4c20eca85e'
N = dict(source=1200,worker=2400,audit=1200,sink=1200,calls=6000,predictions=1200,
         truth=1200,sink_final=9600)
EFFECT = {1:['items',2],2:['grant',1],3:['lookup',7*11],4:['bridge',1],5:['retain',21]}


def check(condition):
    if not condition:
        raise ValueError('inconsistent fixture archive')


def same(a,b):
    def canonical(x):
        return json.dumps(x,sort_keys=True,allow_nan=False)
    check(canonical(a)==canonical(b))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(root, *, pin=PIN, plan=PLAN, extra=()):
    check(digest(root/'index.json')==pin)
    index = json.loads((root/'index.json').read_bytes())
    same(index,{k:digest(root/k) for k in ['frozen.json','public.json',*(n+'.jsonl' for n in N)]})
    header = json.loads((root/'public.json').read_bytes())
    frozen = json.loads((root/'frozen.json').read_bytes())
    same(header['plan'],plan)
    same(header['code'],{name:sha256((ROOT/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                         for name in ('observer.py','guest.py','collect.py',*extra)})
    same(header['truth_sha256'],index['truth.jsonl'])
    same(frozen['pins'],{k:index[k] for k in ('calls.jsonl','predictions.jsonl')})
    journal = {n:list(map(json.loads,(root/(n+'.jsonl')).read_bytes().splitlines())) for n in N}
    same({k:len(v) for k,v in journal.items()},N)
    return journal,frozen['frozen_ns']


def independent(tickets, options, mode, expected):
    # Enumerate even unused permissions to avoid duplicating the observer's product.
    allowed = [x for x in permutations(tickets,2) if all(x[j] in options[j] for j in (0,1))]
    forecasts = []
    for i in range(2):
        event = 'q'+str(mode[i])
        both = ['q0',event]
        def roles(indices):
            return sorted({'q0' if tickets[t]==expected else event for t in indices}) or both
        here = [x[i] for x in allowed]
        forecasts.append(dict(valid=True,automatic_defender_action_authorized=False,
                              directions=sorted({tickets[t] for t in here}),
                              phases=dict(base=both,separate=roles(options[i]),joint=roles(here),robust=both)))
    return forecasts


def validate(logs, frozen, *, recovery=False):
    offsets = {k:0 for k in ('source','worker','sink','audit')}
    clocks = dict(offsets)
    used = set()
    def fresh(values):
        for v in values:
            check(UUID(v,version=4).hex==v and v not in used)
            used.add(v)

    pairs = []
    last = 0
    for j,(p,plan) in enumerate(zip(logs['predictions'],logs['truth'],strict=True)):
        c = dict(session=p['session'],version=p['version'],tasks=p['tasks'],ops=p['ops'])
        check(len(c['tasks'])==len(c['ops'])==2)
        same(c['version'],j%2+1)
        if j%2==0:
            fresh([c['session'],*c['tasks']])
        else:
            prev = logs['predictions'][j-1]
            same((c['session'],c['tasks']),(prev['session'],prev['tasks']))
        fresh(c['ops'])
        sub = logs['calls'][j*5:j*5+5]
        for r,peer in zip(sub,('source','worker','audit','worker','sink'),strict=True):
            same(r['peer'],peer)
            check(type(r['sent_ns']) is type(r['arrived_ns']) is int
                  and last<=r['sent_ns']<=r['arrived_ns'])
            last = r['arrived_ns']
            req,a = r['request'],r['reply']
            fresh([req['nonce']])
            same(a,logs[peer][offsets[peer]])
            offsets[peer] += 1
            same(a['seq'],offsets[peer])
            check(a['local_ns']>clocks[peer])
            clocks[peer] = a['local_ns']
            for row in (req,a):
                same({k:row[k] for k in c},c)
            same(req['nonce'],a['nonce'])
        start = sub[0]['sent_ns']
        tick,issued,received = (p[k] for k in ('tick_ns','issued_ns','received_ns'))
        check(all(type(x) is int for x in (tick,issued,received))
              and sub[2]['arrived_ns']<tick<=issued<=received<=sub[3]['sent_ns']<=last<frozen)
        order,exe,audit,debit,sink = [x['reply'] for x in sub]
        expected,tickets = order['expected'],order['tickets']
        check(type(expected) is int and expected in (0,1) and len(tickets)==2 and all(len(g)==2 for g in tickets))
        fresh(sum(tickets,[]))
        tokens = {x:i for i,g in enumerate(tickets) for x in g}
        spent = debit['spent']
        check(len(spent)==len(set(spent))==2 and all(t in tokens for t in spent))
        same(exe['views'],audit['views'])
        same(len(exe['views']),2)
        same(plan['condition'],j//200+1)
        block = plan['condition']
        lane = plan['lane']
        check(type(lane) is int and lane in (0,1))
        opts = [x['seen'] for x in exe['views']]
        for i in range(2):
            x = exe['views'][i]
            same([x['task'],x['op']],[c['tasks'][i],c['ops'][i]])
            same(x['result'],EFFECT[plan['modes'][i]])
            should = [spent[i]]
            if block==3 or block in (2,4) and i==lane:
                should = spent
            elif block==5 and i==lane:
                should = [spent[1-i]]
            elif block==6 and i==lane:
                should = []
            same(sorted(opts[i]),sorted(should))
            same(tokens[spent[i]]!=expected,plan['extra'][i]!=(block==4))
        reference = independent(tokens,opts,plan['modes'],expected)
        if recovery and (bool(opts[0]) != bool(opts[1])):
            # With four tokens available the missing lane cannot constrain
            # the nonempty one. No debit for the absent lane is asserted.
            i = int(not opts[0])
            reference[i]['directions'] = sorted({tokens[t] for t in opts[i]})
            reference[i]['phases']['joint'] = reference[i]['phases']['separate'].copy()
        same(p['answer'],reference)
        allow = [{name:v['phases'][name]==['q0'] for name in ('separate','joint')} for v in reference]
        terms = dict(tickets=tickets,expected=expected)
        values = [x['result'][1] for x in audit['views']]
        final = dict(terms,spent=spent,allow=allow,values=values)
        for msg,rest in zip(sub,({},terms,{},{},final),strict=True):
            same(msg['request'],dict(c,nonce=msg['request']['nonce'],**rest))
        same(sink['stored'],8)
        lanes = []
        for i,a in enumerate(reference):
            actual = tokens[spent[i]]
            delivered = {}
            for k,policy in enumerate(('open','separate','joint','local')):
                w = logs['sink_final'][8*j+4*i+k]
                send = dict(allow[i],open=True,local=actual==expected)[policy]
                same(w,dict(session=c['session'],op=c['ops'][i],task=c['tasks'][i],policy=policy,
                            route=actual,value=values[i] if send else None))
                delivered[policy] = w['value'] is not None
            lanes.append(dict(task=c['tasks'][i],mode=plan['modes'][i],extra=plan['extra'][i],
                              expected=expected,actual=actual,result=exe['views'][i]['result'],
                              observed=[tokens[t] for t in opts[i]],phases=a['phases'],
                              directions=a['directions'],delivered=delivered))
        common = set(opts[0]) & set(opts[1])
        pairs.append(dict(condition=block,session=c['session'],version=c['version'],elapsed_ns=received-start,
                          receipt_ns=last-start,lanes=lanes,shared=len(common),
                          shared_paths=sorted(tokens[t] for t in common)))
    return pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    pairs = validate(*read(ROOT/'measured'))
    result = dict(sha256=PIN,plan=PLAN,**metrics.report(pairs))
    if args.verify:
        same(result,json.loads((ROOT/'result.json').read_bytes()))
        print('OK 1200 pairs, 2400 operations, 6000 exchanges, 9600 delivery records')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
