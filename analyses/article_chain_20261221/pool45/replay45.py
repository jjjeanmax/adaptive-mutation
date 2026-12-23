"""Read the owner and service outcomes only after the two observation streams are closed."""
from collections import Counter
import sys
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from launch45 import pins
from common45 import AGE, HERE, check, grid, digest, pool, wire
sys.path.insert(0,str(HERE.parent/'closed_loop'/'sender'))
from source_history import at_97fc36a

PHASES = list(pool.PHASES)


def dataset(folder, smoke=False):
    index = json.loads((folder/'index.json').read_bytes())
    check(set(index)=={'grid.json','issued.jsonl','applied.jsonl','owner.sqlite',
                       'service.sqlite','code.json','prepared.json'})
    for name,pin in index.items():
        check(pin==digest((folder/name).read_bytes()))
    def data(name):
        return json.loads((folder/name).read_bytes())
    check(data('prepared.json')=={'mode':'smoke' if smoke else 'full','grid':index['grid.json']})
    check(data('code.json')=={name:digest(raw) for name,raw in at_97fc36a(pins()).items()})
    design = data('grid.json')
    def key(spec):
        return spec['j'],spec['fault'],tuple(spec['mismatch']),tuple(spec['reuse'])
    actual = Counter(map(key,design))
    planned = Counter(map(key,grid()))
    check(actual<=planned and len(design)==(16 if smoke else len(grid())))
    def records(kind):
        return list(map(json.loads,(folder/(kind+'.jsonl')).read_bytes().splitlines()))
    issued,applied = records('issued'),records('applied')
    check(len(issued)==len(applied)==2*len(design))
    def connect(name):
        return closing(sqlite3.connect((folder/(name+'.sqlite')).resolve().as_uri()+'?mode=ro&immutable=1',uri=True))
    with connect('owner') as db:
        orders = {tx:(dest,stamp,i) for tx,dest,stamp,i in db.execute('SELECT * FROM orders')}
    with connect('service') as db:
        actual = {tx:(dest,json.loads(blob),at) for tx,dest,blob,at in db.execute('SELECT * FROM cells')}
        checked = {tx:(seq,json.loads(ans)) for tx,seq,ans in db.execute('SELECT * FROM decisions')}
        saved = dict(db.execute('SELECT * FROM saved'))
        channels = {row[1]:list(row) for row in db.execute('SELECT * FROM zones')}
        history = db.execute('SELECT * FROM history ORDER BY seq').fetchall()
        final = {slot:json.loads(row) for slot,row in db.execute('SELECT * FROM slots')}
    check(len(orders)==len(issued) and orders.keys()==actual.keys()==checked.keys())
    states = {}
    starts,checks,changes = {},{},{}
    previous = -1
    for pos,(seq,slot,entry,kind,stamp) in enumerate(history,1):
        call = json.loads(entry)
        check(seq==pos and stamp>=previous and pool.valid_key(call) and call[5]==slot)
        previous = stamp
        if kind=='check':
            check(states[slot]==call)
            checks[seq]=(call,stamp)
            continue
        check(call[6]==(states[slot][6] if slot in states else 0)+1)
        if kind=='begin':
            check(call[4]==1 and call[3] in orders and call[3] not in starts)
            starts[call[3]]=(call,stamp)
        else:
            old = states[slot]
            check(kind=='replace' and call[:3]==old[:3] and old[4]==1 and call[4]==2
                  and call[3] not in orders and old[3] not in changes)
            changes[old[3]]=stamp
        states[slot]=call
    check(len(states)==2 and final==states and starts.keys()==orders.keys() and len(checks)==len(checked))
    check({s for s,_ in checked.values()}==checks.keys())
    seen, boots, sessions = set(),set(),set()
    result = []
    for i, spec in enumerate(design):
        pair = []
        pages, slots = set(),set()
        for side in range(2):
            a,b = issued[2*i+side],applied[2*i+side]
            msg,obs = a['packet'],a['obs']
            check(a['index']==b['index']==i)
            k,begin,answer = msg['key'],msg['begin'],msg['answer']
            tx = k[3]
            check(tx not in seen and k==obs['key'] and tx==b['tx'])
            seen.add(tx)
            boots.add(k[1])
            sessions.add(k[0])
            slots.add(k[5])
            job = spec['jobs'][side]
            check(k[5:]==[job['slot'],job['generation']])
            order,approved,position = orders[tx]
            dest,product,written = actual[tx]
            first,started = starts[tx]
            check(first==k and begin<=approved<=started<=obs['seen']<=written<=answer['tick'])
            check(position==i and order==job['ordered'] and dest in job['cells'] and order in job['cells'])
            check((order!=dest)==bool(spec['mismatch'][side]))
            # Independent readback: reconstruct operation from stored result,
            # prior key and writes. The estimator never reads these tables.
            p = obs['work']['page']
            pages.add(tuple(p))
            if tx in channels:
                check(channels[tx]==product==['peer',tx,'store'])
                j = 4
            elif tx in saved:
                check(saved[tx]==p[1] and product==['copy',saved[tx]])
                j = 5
            elif product==p[:1]:
                j = 1
            elif product==[True]:
                j = 2
            else:
                check(product==['match',p[0]])
                j = 3
            check(j==spec['j'] and product==obs['work']['product'])
            target = 'q0' if dest==order else 'q'+str(j)
            tick = answer['tick']
            check(msg['limit']==AGE and tick<=msg['issued']<=b['received']<=b['cut']<=b['checked']<=b['committed'])
            check(pool.estimate(obs,begin,tick,AGE,exercise=True)==answer)
            check(pool.estimate(obs,begin,tick,AGE)==a['public'])
            check(answer['automatic_defender_action_authorized'] is False)
            check(checked[tx]==(b['seq'],b['answer']) and checks[b['seq']]==(b['binding'],b['checked']))
            live = b['binding']==first
            check((tx in changes)==bool(spec['reuse'][side])== (not live))
            if not live:
                check(b['received']<=changes[tx]<=b['cut'] and b['binding'][:3]==k[:3])
            applied_row = pool.current(msg,pool.decision_digest(msg),b['binding'],b['received'],b['cut'])
            if b['checked']>=begin+AGE:
                applied_row = dict(reason='expired',phases=PHASES,automatic_defender_action_authorized=False)
            check(applied_row==b['answer'])
            # Verify appearance of each injected fault independently of its impact on the answer.
            mode = spec['fault']
            for name,expected in [('order',order),('use',dest)]:
                items = obs[name]
                if name=='order' and mode=='no_order':
                    check(items==[])
                    continue
                if name=='order' and mode=='other_order':
                    other = issued[2*i+1-side]['obs']['key']
                    check(len(items)==2 and all(r['key']==other and r['target']==orders[other[3]][0] for r in items))
                    continue
                check(len(items)==2)
                for n,event in enumerate(items):
                    if name=='order' and mode=='one_order' and n==0:
                        check(event is None)
                        continue
                    flip = mode=='both_'+name or (mode=='one_use' and n==0 and name=='use')
                    check(event['key']==k and event['target'] in job['cells'] and
                          (event['target']!=expected)==flip and event['channel']==name+str(n))
            first_ok = b['received']<begin+AGE
            final_ok = b['committed']<begin+AGE
            initial = answer['phases'] if first_ok else PHASES
            common = initial if final_ok else PHASES
            exact = applied_row['phases'] if final_ok else PHASES
            pair.append(dict(target=target,j=j,mode=mode,live=live,issued=initial,
                             operation=answer['operation_only'] if first_ok else PHASES,
                             order=answer['order_only'],open=a['public']['phases'] if first_ok else PHASES,
                             process=common,slot=common if b['binding'][5]==k[5] else PHASES,
                             exact=exact,pre_ns=b['received']-begin,post_ns=b['committed']-begin,
                             check_ns=b['checked']-begin))
        check(len(slots)==2 and len(pages)==1)
        left,right = [r['packet'] for r in issued[2*i:2*i+2]]
        check(left['key'][:2]==right['key'][:2] and left['key'][2]!=right['key'][2])
        check(left['begin']==right['begin'])
        delivered = max(row['received'] for row in applied[2*i:2*i+2])
        check(all(delivered<=changes.get(msg['key'][3],delivered) for msg in (left,right)))
        check(all(changes.get(msg['key'][3],delivered)<=applied[2*i]['cut'] for msg in (left,right)))
        check(applied[2*i]['committed']<=applied[2*i+1]['cut'])
        check(max(starts[msg['key'][3]][1] for msg in (left,right))
              <=min(actual[msg['key'][3]][2] for msg in (left,right)))
        for side,row in enumerate(pair):
            # Available once both estimates have been received.
            row['neighbour'] = pair[1-side]['issued'] if delivered<left['begin']+AGE else PHASES
            result.append(row)
    check(seen==orders.keys() and len(boots)==1 and len(sessions)==len(design))
    return result


def score(rows, name):
    hits = errors = undecided = 0
    for r in rows:
        opts = r[name]
        if r['target'] not in opts:
            errors += 1
        elif len(opts)==1:
            hits += 1
        else:
            undecided += 1
    return [hits,errors,undecided]


def report(rows):
    def group(part):
        alive = [r for r in part if r['live']]
        ended = [r for r in part if not r['live']]
        return dict(n=len(part),active=len(alive),ended=len(ended),
                    before={k:score(part,k) for k in ('issued','operation','order','open','neighbour')},
                    use={k:score(alive,k) for k in ('process','slot','exact')},
                    stale={k:sum(len(r[k])==1 for r in ended) for k in ('process','slot','exact')},
                    ontime={k:sum(r[k]<AGE for r in part) for k in ('pre_ns','check_ns','post_ns')})
    out = {'all':group(rows)}
    for k in ('mode','target'):
        for label in sorted({r[k] for r in rows}):
            out[label] = group([r for r in rows if r[k]==label])
    for m in sorted({r['mode'] for r in rows}):
        for q in PHASES:
            out[m+'/'+q] = group([r for r in rows if r['mode']==m and r['target']==q])
    return out


if __name__=='__main__':
    for node in ('observed','observed_mtd'):
        results = report(dataset(HERE/node))
        check(results==json.loads((HERE/(node+'.json')).read_bytes()))
        print(node,results['all'])
