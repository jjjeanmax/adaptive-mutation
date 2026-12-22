"""Reconcile both independent seeds, clocks and SQLite files before scoring."""
from collections import Counter, defaultdict
from contextlib import closing
import json
import sqlite3
import sys

from command import design_cmd as d, executor, effects, observer as m, run as r
from fixture import check
from sender.source_history import collected_digests

OBS = r.BASE / 'observed'
INDEX = '8639863b3f6b979e050d89ce1d95a322a0b788c7514afb6d1efab198edbb7b78'
PINS = {'source': '4f5f90807b741d9bcd795e6cbfd40ef3863de32cd62df6d3c60772ee9e3100d7',
        'recorder': '4f2aac5c05274e5abbcd2d1af347c873c58f591c33e72b8d5da068f70a738577'}


def load():
    raw = (OBS/'index.json').read_bytes()
    check(r.digest(raw) == INDEX)
    index = json.loads(raw)
    sizes = dict(calls=7*d.N, issued=d.N, source=d.N+1, recorder=4*d.N+1, service=2*d.N,
                 source_plan=d.N+1, recorder_plan=d.N+1)
    check(set(index) == {k+'.jsonl' for k in sizes}
          | {'public.json','frozen.json','execution.sqlite','effects.sqlite'})
    for k, sha in index.items():
        check(r.digest((OBS/k).read_bytes()) == sha)
    data = {}
    for k, n in sizes.items():
        data[k] = list(map(json.loads, (OBS/(k+'.jsonl')).read_bytes().splitlines()))
        check(len(data[k]) == n)
    public = json.loads((OBS/'public.json').read_bytes())
    frozen = json.loads((OBS/'frozen.json').read_bytes())
    check(public['code'] == collected_digests(r.pins()) and public['plan'] == r.PLAN)
    check(public['assignments'] == PINS)
    for k, make in [('source', d.grants), ('recorder', d.workload)]:
        check(data[k].pop(0) == {'plan': PINS[k]} and index[k+'_plan.jsonl'] == PINS[k])
        rows = data[k+'_plan']
        seed = rows.pop(0)['seed']
        check(rows == list(make(seed)))
    check(frozen['pins'] == {k:index[k] for k in ('calls.jsonl','issued.jsonl')})
    data['stop'] = frozen['stamp']
    return data


def verify_service(op, service, kind):
    # Reference via executed job and stored service effect, not observer.classify.
    req, rep = service['request'], service['reply']
    check(req['id'] == rep['id'] == op)
    check(service['opened'] < service['start'] <= service['cut'])
    check({k:req[k] for k in ('src','dst','channel')} ==
          {k:rep[k] for k in ('src','dst','channel')})
    check(req['dst'] == 'store' and (req['channel'] is not None) == (kind == 'channel'))
    check(req['src'] == {'items':'edge','access':'edge','channel':'other'}.get(kind, 'local'))
    if kind in ('find','retain'):
        check(req['fields'] == ['content'] and rep['items'] == ['sample'] and rep['access'] is None)
        first, second = service['secondary']
        check(first['id'] == second['id'] == op and first['part'] == second['part'] == 1)
        check(service['start'] <= first['returned_ns'] < second['used_ns'] <= service['cut'])
        body = r.digest((op+'/sample').encode())
        check(first['body_digest'] == r.digest(body.encode()) and first['key_digest'] == r.digest(b'entry'))
        if kind == 'find':
            check(second['matches'] == [body] and second['query_digest'] == first['key_digest']
                  and second['stored_digest'] is second['object_id'] is None)
        else:
            check(second['stored_digest'] == first['body_digest'] and second['object_id'] == 'copy'
                  and second['query_digest'] is second['matches'] is None)
    else:
        check(req['fields'] == [kind] and service['secondary'] is None)
        check(rep['items'] == (['entry'] if kind == 'items' else None))
        check(rep['access'] is (True if kind == 'access' else None))
    return {'items':'q1','access':'q2','find':'q3','channel':'q4','retain':'q5'}[kind]


def feature(facts, code):
    vals = [facts[k] for k in ('approved','escrow','sent','queue')]
    shape = tuple(vals.index(v) if v is not None else -1 for v in vals)
    return code, shape, len(set(facts['allowed']) & set(facts['present']))


def outcomes():
    with closing(sqlite3.connect((OBS/'effects.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        rows = defaultdict(list)
        for op, slot, digest in db.execute('SELECT operation, slot, digest FROM deliveries ORDER BY slot'):
            rows[op].append((slot,digest))
    check(len(rows) == d.N)
    return rows


def reconcile(data):
    calls = iter(data['calls'])
    streams = {k:iter(data[k]) for k in r.PEERS}
    clocks = Counter()
    seen = set()
    prior = 0

    def take(peer, kind, **inputs):
        nonlocal prior
        row = next(calls)
        ans = row['reply']
        check(row['peer'] == peer and ans == next(streams[peer]) and ans['kind'] == kind)
        check(row['inputs'] == inputs and ans['identity'] == who and row['ticket'] == ans['ticket'])
        check(row['ticket'] not in seen and prior <= row['sent'] <= row['arrived'])
        check(clocks[peer] < ans['stamp'])
        seen.add(row['ticket'])
        prior, clocks[peer] = row['arrived'], ans['stamp']
        return row

    deliveries = outcomes()
    executed, recorded, rows = [], [], []
    for i, (grant, plan, issued) in enumerate(zip(data['source_plan'], data['recorder_plan'],
                                                  data['issued'], strict=True)):
        who, box = grant['identity'], grant['box']
        op = who['operation']
        check(who == issued['identity'] and op not in seen)
        seen.add(op)
        order = take('source','order')
        start = order['sent']
        check(order['reply']['answer'] == grant)
        launch = take('recorder','launch', grant=grant)
        details = launch['reply']['answer']
        check(details == d.dispatch(grant, plan))
        job = details['job']
        work = take('service','start', job=job)
        obs = work['reply']['answer']
        code = verify_service(op, obs['service'], job['kind'])
        executed.append((who, job['ids'], job['chosen'], box, job['kind'], obs))
        reserved = take('recorder','reserve')
        slots = d.slots(grant, plan, False)
        check(reserved['reply']['answer'] == dict(box=box, slots=slots))
        stamps, facts = r.window((order,launch,work,reserved))
        tick = issued['tick']
        check(prior < tick <= issued['issued'])
        prior = issued['issued']
        answer = m.estimate(who, stamps, tick, facts)
        frame = dict(identity=who, tick=tick, answer=answer)
        check(issued == dict(frame, issued=prior))
        ack = take('recorder','accept', frame=frame)
        check(ack['reply']['answer'] == dict(sha=r.digest(r.encode(frame))))
        value = r.digest(r.encode(obs['service']))
        commit = take('recorder','deliver', digest=value)
        actual = [k for k,_ in deliveries[op]]
        check(actual == d.slots(grant, plan, True) and all(v == value for _,v in deliveries[op]))
        check(commit['reply']['answer'] == dict(count=len(actual)) and len(actual) == 2)
        recorded.append((who,box,slots,frame,value,actual))
        final = take('service','finish')
        check(final['reply']['answer'] == {'done': True})
        extra = bool(set(actual) - set(grant['allowed']))
        check(extra == plan['duplicate'])
        truth = code if extra else 'q0'
        inputs = feature(facts, code)
        present = set(facts['present'])
        if i % 2:
            check((who['session'],who['task'],box) == previous)
            key = (prefix,inputs,previous_slots == present)
        else:
            previous = who['session'],who['task'],box
            prefix, previous_slots = inputs,present
            key = (inputs,)
        rows.append(dict(case=plan['case'], truth=truth, key=key, mechanism=code,
                         result=answer['phases'], reason=answer['reason'],
                         elapsed=ack['arrived']-start, issued=issued['issued']-start,
                         commit=commit['arrived']-start, ready=reserved['arrived']-start))
    check(prior <= data['stop'] and next(calls,None) is None)
    check(all(next(it,None) is None for it in streams.values()))
    check(executor.verify(OBS/'execution.sqlite',executed))
    check(effects.verify(OBS/'effects.sqlite',recorded))
    return rows

def summary(rows, arm):
    groups = defaultdict(Counter)
    for row in rows:
        target = row['truth']
        labels = row['result'][arm]
        timely = row['elapsed'] < m.DEADLINE
        for g in ('all', target, row['case']):
            groups[g].update(n=1, correct=int(labels == [target] and timely),
                             excluded=int(target not in labels), ambiguous=int(len(labels)>1),
                             late=int(not timely), wrong_single=int(len(labels)==1 and target not in labels),
                             false_alarm=int(target=='q0' and target not in labels),
                             missed_as_routine=int(target!='q0' and labels==['q0']))
    for q in m.PHASES:
        g = groups[q]
        g['passes'] = bool(5*g['correct'] >= 4*g['n'] and 20*g['excluded'] <= g['n'])
    transitions = defaultdict(Counter)
    for a,b in zip(rows[::2], rows[1::2], strict=True):
        check(a['case'] == b['case'])
        x,y = a['truth'], b['truth']
        u,v = a['result'][arm], b['result'][arm]
        timely = max(a['elapsed'], b['elapsed']) < m.DEADLINE
        name = 'stable' if x == y else 'within' if 'q0' not in (x,y) else 'boundary'
        for g in (name, x+'-'+y):
            transitions[g].update(n=1, correct=int(timely and u==[x] and v==[y]),
                different_singles=int(len(u)==len(v)==1 and u!=v),
                ambiguous=int(len(u)>1 or len(v)>1), late=int(not timely))
    return dict(groups=groups, transitions=transitions)


def bound(rows):
    groups = defaultdict(Counter)
    for z in rows:
        groups[z['key']][z['truth']] += 1
    return dict(cells=len(groups), ambiguous_cells=sum(len(v)>1 for v in groups.values()),
                ceiling=sum(max(v.values()) for v in groups.values()), n=len(rows))


def score(rows):
    check(len(rows)==d.N)
    limits = {}
    for case in d.CASES:
        part = [r for r in rows if r['case']==case]
        check(Counter(x['truth'] for x in part) == {'q0':100, **{k:20 for k in m.PHASES[1:]}})
        limits[case] = [bound(part[::2]), bound(part[1::2])]
    blind = [r for r in rows if r['case'].startswith('cross_') or r['case']=='shared_change']
    groups = defaultdict(Counter)
    for r0 in blind:
        groups[r0['key']][r0['truth']] += 1
    check(len(blind)==1000 and all(len(v)==2 and 2*v['q0']==sum(v.values()) for v in groups.values()))
    counts = Counter(r0['truth'] for r0 in rows)
    max_excluded = {q:n//20 for q,n in counts.items()}
    needed = {q:(4*n+4)//5 for q,n in counts.items()}
    caps = dict(total=bound(rows), separate=limits, blind=bound(blind), required=needed,
                error_budgets=max_excluded,
                max_q0_using_blind_only=counts['q0']-len(blind)//2+sum(max_excluded[q] for q in m.PHASES[1:]),
                max_correct_using_blind_only=len(rows)-len(blind)+sum(max_excluded.values()))
    return dict(by_method={arm:summary(rows,arm) for arm in m.ARMS}, bounds=caps,
                overall=Counter(r0['reason'] for r0 in rows),
                clocks_ns={k:max(r0[k] for r0 in rows) for k in ('elapsed','issued','commit','ready')})


if __name__ == '__main__':
    report = score(reconcile(load()))
    path = r.BASE/'result.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report, f, sort_keys=True, indent=2)
            f.write('\n')
    else:
        check(report == json.loads(path.read_bytes()))
    print('Verified',d.N,'operations,',7*d.N,'messages and both SQLite databases.')
    print('bounds', report['bounds']['total'],report['bounds']['blind'])
    print('max ns', report['clocks_ns'])
    for arm, numbers in report['by_method'].items():
        print(arm, numbers['groups']['all'])
