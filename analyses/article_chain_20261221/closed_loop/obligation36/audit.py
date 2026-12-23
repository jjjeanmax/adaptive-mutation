"""Reconcile both writes with owner, service and delivered responses offline."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
import json
import sqlite3
from statistics import median

from adapter import AGE, BASE, CONDITIONS, RULES, PHASES, decide, usable, wire, levels
from transfer import pins
from source_history import at_49f0589

SEALS = {
    'observed': ('3cd1949e319f19650aabd87b5f0d72a377e72498fa46cc8152aa306c59e4cdb2',
                 'bb160f81b1aa3c427fd3e8f480959f837f93de823e0b3700772fb08545a4914f'),
    'observed_mtd': ('f3927c97edbbe5ead9d8e4111f88feb52f86bb2f28b1e9272118d70c7d634df4',
                     'ec9faa1cfeb9a2d7b172437b6ed4261e6d58d25d4682aefe2afa3d700643b3e5')
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def archives(name, *, base=BASE, seals=SEALS, sources=pins):
    path = base/name
    schedule_sha, index_sha = seals[name]
    raw = (path/'index.json').read_bytes()
    check(digest(raw) == index_sha, 'collection manifest')
    index = json.loads(raw)
    check(index['schedule.json'] == schedule_sha, 'original schedule')
    for file, value in index.items():
        check(digest((path/file).read_bytes()) == value, file)
    code = json.loads((path/'code.json').read_bytes())
    actual = at_49f0589(sources())
    for file, value in code.items():
        check(file in actual and digest(actual[file]) == value, 'producer ' + file)
    schedule = json.loads((path/'schedule.json').read_bytes())
    check(len(schedule) == len(CONDITIONS)*100, 'session count')
    for mode in CONDITIONS:
        for i in (0, 1):
            check(sorted(tuple(s[i]) for s in schedule if s[2] == mode) == levels(), 'factorial')
    logs = [[json.loads(line) for line in (path/(f+'.jsonl')).read_bytes().splitlines()]
            for f in ('issued', 'reference', 'received')]
    with closing(sqlite3.connect((path/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'sqlite')
        def table(query, n):
            rows = db.execute(query).fetchall()
            out = {k: v for k, *v in rows}
            check(len(out) == len(rows) == n, 'cardinality ' + query)
            return out
        orders = table('SELECT id,doc FROM orders', 2400)
        offers = table('SELECT ticket,tx,op,sender,redeemed FROM offers', 4800)
        products = table('SELECT tx||step,cell,ticket,data,stamp FROM product', 4800)
    return list(zip(schedule, *logs, strict=True)), (orders, offers, products)


def unique(seen, tokens):
    for t in tokens:
        check(isinstance(t, str) and len(t) == 20 and t not in seen, 'reused binding')
        seen.add(t)


def signature(row, op):
    # A finite projection, independent of the mode, final write and particular identifiers.
    anchor = row['order']['cell']
    roster = row['roster']
    sender, = [o['sender'] for o in row['offers'] if o['ticket'] == row['service']['ticket']]
    use = row['use']
    return (op, roster[sender] == anchor, None if use is None else use['cell'] == anchor,
            None if use is None else roster[use['sender']] == anchor)


def reconcile(tables, seen, plan, mode, v, frame, ref, ack, i, consumer):
    orders, offers, products = tables
    row, job = frame['rows'][i], ref['jobs'][i]
    service = row['service']
    key = row['key']
    tx = key[3]
    cells, agents = job['cells'], job['agents']
    check(len(cells) == len(agents) == len(row['offers']) == len(job['offered']) == 2, 'pair')
    unique(seen, [tx, *cells, *agents, *job['offered'].values()])
    check(len(key) == 5 and key[4] == str(v+1) and key == job['key'] == service['key'], 'key')
    owner = json.loads(orders[tx][0])
    order = row['order']
    check(owner['key'] == key and owner['end'] == frame['begin']+AGE and
          frame['begin'] < owner['signed'] <= order['received'] and
          wire(order) == wire(dict(owner, received=order['received'])), 'owner')
    anchor = job['anchor']
    check(anchor in (0, 1) and owner['cell'] == cells[anchor], 'authorised cell')
    check(row['roster'] == dict(zip(agents, cells[::-1] if mode == 'common' else cells)), 'roster')
    check({o['sender']:o['ticket'] for o in row['offers']} == job['offered']
          and set(job['offered']) == set(agents), 'offer identity')
    ticket = service['ticket']
    check(ticket == job['offered'][agents[job['selected']]], 'selection')
    op = offers[ticket][1]
    check(type(op) is int and op == plan[v] == job['op'], 'command')
    for o in row['offers']:
        redeemed = service['started'] if o['ticket'] == ticket else None
        check(offers[o['ticket']] == [tx, op, o['sender'], redeemed] and
              o['key'] == key and order['received'] <= o['seen'] < service['started'], 'redemption')
    check(service['started'] <= service['seen'], 'service time')
    expected = (None, ['alpha'], [True], ['match','alpha'], ['peer',tx,'store'], ['copy','record'])[op]
    check(wire(expected) == wire(service['work']['product']), 'product')
    check(job['initial'] == anchor ^ plan[v+2] and
          job['selected'] == job['initial'] ^ (mode == 'redirect') and
          job['final'] == job['initial'] ^ (mode == 'changed'), 'schedule')
    labels, stamps = [], []
    for step, field in enumerate(('reports', 'final')):
        cell, used, data, stamp = products[tx+str(step)]
        check(used == ticket and data == wire(expected) and cell in cells, 'readback')
        # Score the actual destination in SQL against the separate owner ledger.
        labels.append('q0' if cell == owner['cell'] else 'q'+str(op))
        j = cells.index(cell)
        check(j == job[('initial','final')[step]], 'planned destination')
        event = ref[field][i]
        claimed = cells[j ^ (mode in ('wrong','common'))]
        check(event['sender'] == agents[j] and event['key'] == key and event['ticket'] == ticket
              and event['cell'] == claimed and wire(event['product']) == data, 'use receipt')
        left, right = (service['seen'], frame['tick']) if step == 0 else (ack['applied'], stamp)
        check(left <= event['written'] <= event['seen'] < right, 'write time')
        stamps.append(stamp)
    check(wire(row['use']) == wire(None if mode == 'missing' else ref['reports'][i]), 'input receipt')
    packet = dict(key=key, tick=frame['tick'], issued=frame['issued'], answers=frame['answers'][i])
    check(consumer(packet, key, frame['begin'], ack['checked']) == ack['answers'][i], 'check')
    answers = consumer(packet, key, frame['begin'], ack['applied'])
    return dict(key=key, labels=labels, mode=mode, answers=answers, stamps=stamps,
                projection=signature(row, op), issue=frame['issued']-frame['begin'],
                age=ack['applied']-frame['begin'])


def replay(sessions, tables, *, observer=decide, consumer=usable):
    seen = set()
    rows = []
    last = 0
    for spec, logs, refs, acks in sessions:
        check(len(logs) == len(refs) == len(acks) == 2, 'versions')
        first, second = [r['key'] for r in logs[0]['rows']]
        unique(seen, [*first[:3], second[2]])
        for v, (frame, ref, ack) in enumerate(zip(logs, refs, acks)):
            begin = frame['begin']
            check(last < begin < frame['tick'] <= frame['issued'] <= ack['received']
                  <= ack['checked'] <= ack['applied'], 'clock')
            check(all(len(x) == 2 for x in (frame['rows'], ref['jobs'], ref['reports'],
                                            ref['final'], ack['answers'])), 'parallel tasks')
            keys = [r['key'] for r in frame['rows']]
            check([k[:3] for k in keys] == [first[:3], first[:2]+[second[2]]] and
                  frame['bindings'] == [dict(key=k) for k in keys], 'continuity')
            packet = {k:frame[k] for k in ('bindings','tick','issued','answers')}
            check(digest(wire(packet)) == ack['sha'], 'delivery')
            check(wire(observer(frame['rows'], begin, frame['tick'])) == wire(frame['answers']), 'replay')
            for i in (0, 1):
                rows.append(reconcile(tables, seen, spec[i], spec[2], v, frame, ref, ack, i, consumer))
            stamps = [s for row in rows[-2:] for s in row['stamps']]
            check(max(e['seen'] for e in ref['final']) < min(stamps), 'settlement')
            last = max(stamps)
    return rows


def scores(rows, step, rules=RULES):
    summary = {}
    for rule in rules:
        def tally(group):
            correct = excluded = n = 0
            for r in group:
                label = r['labels'][step]
                answer = r['answers'][rule]
                n += 1
                correct += answer == [label] and r['age'] < AGE
                excluded += label not in answer
            return [correct, excluded, n-correct-excluded]
        per_phase = {q:tally(r for r in rows if r['labels'][step] == q) for q in PHASES}
        overall = tally(rows)
        transitions = Counter()
        for a,b in zip(rows[::4]+rows[1::4], rows[2::4]+rows[3::4], strict=True):
            check(a['key'][:3] == b['key'][:3], 'transition binding')
            p,q = a['labels'][step], b['labels'][step]
            if p != q:
                transitions['changes'] += 1
                transitions['both_correct'] += a['answers'][rule] == [p] and b['answers'][rule] == [q]
        summary[rule] = dict(total=overall, phase=per_phase,
                             modes={m:tally(r for r in rows if r['mode'] == m) for m in CONDITIONS},
                             transitions=dict(transitions),
                             passed=[q for q,(c,e,u) in per_phase.items()
                                     if 5*c >= 4*(c+e+u) and 20*e <= c+e+u])
    return summary


def report(rows, rules=RULES):
    result = dict(current=scores(rows, 0, rules), final=scores(rows, 1, rules))
    result['timing_ns'] = {field:[median(r[field] for r in rows), max(r[field] for r in rows)]
                           for field in ('issue','age')}
    result['late'] = sum(r['age'] >= AGE for r in rows)
    # Only the grant and the type of work, no use or ticket information.
    result['owner_only'] = []
    for step in (0, 1):
        possible = defaultdict(Counter)
        for r in rows:
            possible[r['projection'][0]][r['labels'][step]] += 1
        result['owner_only'].append(sum(max(c.values()) for c in possible.values()))
    return result


if __name__ == '__main__':
    for node in SEALS:
        print(node, json.dumps(report(replay(*archives(node))), sort_keys=True))
