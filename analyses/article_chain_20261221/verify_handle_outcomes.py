"""Reconcile HANDLE commitments, calls, service records and recipient bytes.

Uses only raw evidence, not the estimator, its forecasts or its aggregates.
Times are compared within each process, or on the coordinator's clock.
"""
import argparse
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_handle_measured')
INDEX = '6601e5614a6d819598113f59f1489398d34df5e75e873e1f2cf33ab15da5cb40'
UUID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
ROUTES = ('local', 'review')
PHASE = {'items': 1, 'access': 2, 'lookup': 3, 'channel': 4, 'storage': 5}
PEERS = ('reader', 'worker', 'ledger', 'service', 'sink', 'handle_audit')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items):
    result = dict(items)
    require(len(items) == len(result), 'duplicate JSON key')
    return result


def same(a, b):
    # Avoid accepting booleans or floats as integer identifiers.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def digest(data):
    return sha256(data).hexdigest()


def load(root, pin):
    raw = (root / 'index.json').read_bytes()
    require(digest(raw) == pin, 'changed HANDLE archive')
    index = json.loads(raw, object_pairs_hook=unique)

    def get(name):
        data = (root / name).read_bytes()
        require(digest(data) == index[name], 'changed '+name)
        return data

    def rows(name):
        return [json.loads(line, object_pairs_hook=unique) for line in get(name+'.jsonl').splitlines()]

    public = json.loads(get('public.json'), object_pairs_hook=unique)
    seal = json.loads(get('frozen.json'), object_pairs_hook=unique)
    require(index['calls.jsonl'] == seal['pins']['calls'], 'unsealed calls')
    for field, name in [('orders', 'orders'), ('switches', 'switches'), ('service', 'service_plan')]:
        require(public[field+'_sha256'] == index[name+'.jsonl'], 'changed '+field+' plan')
    require(len(public['jobs']) == 256, 'incomplete jobs')
    return public['jobs'], seal['frozen_ns'], rows


def plan(rows):
    def column(source, fields, field, choices):
        patterns = []
        for i, row in enumerate(source):
            require(row.keys() == fields and type(row['index']) is int and row['index'] == i
                    and type(row[field]) is list and len(row[field]) == 4
                    and all(type(v) is type(choices[0]) and v in choices for v in row[field]),
                    'invalid plan '+field)
            patterns.append(tuple(row[field]))
        return patterns

    routes = column(rows('orders'), {'index', 'route'}, 'route', ROUTES)
    require(Counter(routes) == Counter(list(product(ROUTES, repeat=4))*16), 'unbalanced orders')
    switches = rows('switches')
    patterns = []
    for field in ('draw', 'later'):
        values = column(switches, {'index', 'draw', 'later'}, field, range(4))
        require(Counter(values) == Counter(product(range(4), repeat=4)), 'unbalanced '+field)
        patterns.append(values)
    modes = column(rows('service_plan'), {'index', 'mode'}, 'mode', tuple(PHASE))
    base = Counter(tuple('content' if v in ('lookup', 'storage') else v for v in pattern)
                   for pattern in modes)
    require(base == Counter(product(('items', 'access', 'channel', 'content'), repeat=4))
            and sum(v == 'lookup' for pattern in modes for v in pattern) == 128, 'unbalanced service')
    return routes, modes, *patterns


def service_page(data, key, reply, final, fresh, entries, channels):
    """Derive the service from its recorded result, then verify every field against the page."""
    op, part = key['operation'], key['part']
    name, = final['request']['fields']
    require(name in ('items', 'access', 'content', 'channel'), 'unrecognized service')
    channel = items = access = query = hit = body = oid = use = audit = None
    mode = name
    if name == 'channel':
        channel = final['request']['channel']
        if part == 1:
            fresh(channel)
            channels[op] = channel
        require(channel == channels[op], 'changed channel')
    elif name == 'items':
        items = ['entry-a', 'entry-b']
    elif name == 'access':
        access = int(op[-1], 16) % 2 == 0
    else:
        items = ['file']
        if final['query_key'] is not None:
            mode = 'lookup'
            query = data[:4].hex()
            if query not in entries:
                entry, = final['matches']
                fresh(entry)
                entries[query] = entry
            hit = [entries[query]]
        else:
            mode = 'storage'
            body = data[12:16].hex()
            oid = final['object_id']
            fresh(oid)
        fingerprint = digest(bytes.fromhex(query or body))
        use = dict(query_digest=fingerprint if query else None, matches=hit,
                   stored_digest=fingerprint if body else None, object_id=oid)
        audit = dict(input_digest=fingerprint, found_ids=hit, write_id=oid)
    shared = dict(id=op, src='rim' if name == 'items' else 'inside',
                  dst='source' if name == 'content' else 'store', channel=channel)
    fragment = body or data[:4].hex()
    record = dict(key, seq=reply['seq'], fragment=fragment, request=dict(shared, fields=[name]),
                  result=dict(shared, items=items, access=access))
    require(same(final, dict(record, query_key=query, matches=hit, stored_bytes=body, object_id=oid)),
            'changed service read-back')
    require(same(reply, dict(record, nonce=reply['nonce'], local_ns=reply['local_ns'], use=use, audit=audit)),
            'changed live service or audit')
    return mode, fragment


def reconcile(jobs, frozen, rows):
    routes, modes, draws, later = plan(rows)
    logs = {k: rows(k) for k in PEERS}
    calls = iter(rows('calls'))
    finals, outcomes = rows('service_final'), rows('outcomes')
    require(len(finals) == 3072 and len(outcomes) == 1024, 'incomplete read-back')
    seen, handles, entries, channels = set(), set(), {}, {}
    cursor, clocks, previous = Counter(), dict.fromkeys(PEERS, -1), -1

    def fresh(value):
        require(type(value) is str and UUID.fullmatch(value) and value not in seen,
                'repeated or invalid identifier')
        seen.add(value)

    def ask(peer, request, extra=()):
        nonlocal previous
        call = next(calls, None)
        n = cursor[peer]
        require(call is not None and call.keys() == {'peer', 'request', 'reply', 'sent_ns', 'arrived_ns'}
                and call['peer'] == peer and n < len(logs[peer]), 'missing or misplaced '+peer)
        sent, arrived = call['sent_ns'], call['arrived_ns']
        require(type(sent) is type(arrived) is int and previous <= sent <= arrived, 'coordinator clock')
        previous = arrived
        row = logs[peer][n]
        require(type(row['seq']) is type(row['local_ns']) is int and row['seq'] == n+1
                and row['local_ns'] > clocks[peer], 'peer clock or sequence')
        cursor[peer] += 1
        clocks[peer] = row['local_ns']
        fresh(row['nonce'])
        request = dict(request, nonce=row['nonce'])
        echoed = {k: v for k, v in request.items() if k not in ('data', 'payload')}
        require(same(request, call['request']) and same(row, call['reply'])
                and row.keys() == echoed.keys() | set(extra) | {'local_ns', 'seq'}
                and same(echoed, {k: row[k] for k in echoed}), 'inconsistent '+peer+' exchange')
        return row

    records = []
    for i, job in enumerate(jobs):
        require(job.keys() == {'session', 'tasks', 'resource'} and job['resource'] == 'file'
                and type(job['tasks']) is list and len(job['tasks']) == 2, 'invalid job definition')
        fresh(job['session'])
        tasks = [dict(session=job['session'], task=t) for t in job['tasks']]
        for task in job['tasks']:
            fresh(task)
        for version in (1, 2):
            slots = [2*version-2, 2*version-1]
            keys, identities, lineage = {}, {}, {}
            streams, opened, handles_by_slot = {}, {}, {}
            for slot in slots:
                key = dict(tasks[slot%2], version=version)
                coords = dict(key, index=i, slot=slot)
                order = ask('ledger', dict(coords, op='issue'), ('root', 'job', 'ticket'))
                root, work = order['root'], order['job']
                fresh(root)
                fresh(work)
                child = ask('worker', dict(key, op='launch', root=root, job=work), ('process',))
                fresh(child['process'])
                lineage[slot] = dict(root=root, job=work, process=child['process'])
                checked = ask('ledger', dict(coords, op='confirm', **lineage[slot]), ('case_ref',))
                ticket, case = order['ticket'], checked['case_ref']
                require((ticket is None) != (case is None)
                        and (ticket is not None) == (routes[i][slot] == 'local'), 'inconsistent assignment')
                fresh(ticket if ticket is not None else case)
                identities[slot] = dict(coords, root=root)
                keys[slot] = key
                streams[slot] = []
            for slot in slots:
                row = ask('reader', dict(tasks[slot%2], op='begin', resource='file'),
                          ('operation', 'version', 'parts'))
                token = row['operation']
                fresh(token)
                require(same([row['version'], row['parts']], [version, 0]), 'incorrect reader start')
                keys[slot]['operation'] = identities[slot]['operation'] = token
            for slot in slots:
                row = ask('sink', dict(identities[slot], op='open', expected=routes[i][slot]), ('dev', 'ino'))
                handle = row['dev'], row['ino']
                require(all(type(x) is int and x >= 0 for x in handle) and handle not in handles,
                        'invalid or repeated disk identity')
                handles.add(handle)
                handles_by_slot[slot] = handle
            for slot in slots:
                row = ask('handle_audit', dict(identities[slot], op='audit'), ('dev', 'ino', 'directory'))
                opened[slot] = row['directory']
                require(same((row['dev'], row['ino']), handles_by_slot[slot]) and opened[slot] in ROUTES
                        and (opened[slot] != routes[i][slot]) == (draws[i][slot] == 0),
                        'wrong observed directory or disk identity')
            for part in (1, 2, 3):
                for slot in slots:
                    key = dict(keys[slot], part=part)
                    task = tasks[slot%2]
                    expected = dict(resource='file', operation=key['operation'], parts=part, version=version)
                    read = ask('reader', dict(task, op='deliver'), set(expected) | {'data', 'sha256'})
                    data = bytes.fromhex(read['data'])
                    require(data == bytes(range((part-1)*64, part*64)) and read['data'] == data.hex()
                            and read['sha256'] == digest(data) and same(expected, {k: read[k] for k in expected}),
                            'wrong reader page')
                    child = ask('worker', dict(key, op='page', data=data.hex()), ('root', 'job', 'process', 'sha256'))
                    require(child['sha256'] == digest(data)
                            and all(child[k] == v for k, v in lineage[slot].items()), 'wrong worker or page')
                    coords = dict(key, index=i, slot=slot)
                    live = ask('service', dict(coords, data=data.hex()), ('request', 'result', 'fragment', 'use', 'audit'))
                    mode, fragment = service_page(data, coords, live, finals[live['seq']-1], fresh, entries, channels)
                    require(mode == modes[i][slot], 'service mode and plan differ')
                    streams[slot].append(fragment)
                    if part != 3:
                        current = ask('reader', dict(task, op='current'), expected)
                        require(same(expected, {k: current[k] for k in expected}), 'wrong current operation')
            for slot in slots:
                payload = ''.join(streams[slot])
                receipt = ask('sink', dict(identities[slot], op='finish', payload=payload), ('sha256',))
                require(len(payload) == 24 and receipt['sha256'] == digest(bytes.fromhex(payload)),
                        'wrong recipient digest')
                final = outcomes[4*i + slot]
                dev, ino = handles_by_slot[slot]
                actual = final['actual']
                require(actual in ROUTES and same(final, dict(identities[slot], actual=actual, payload=payload,
                                                              dev=dev, ino=ino)), 'changed disk read-back')
                require((actual != opened[slot]) == (later[i][slot] == 0), 'wrong late relocation')
                records.append((routes[i][slot], modes[i][slot], opened[slot], actual))
        for task in tasks:
            ask('reader', dict(task, op='close'))
    require(next(calls, None) is None and all(cursor[k] == len(logs[k]) for k in PEERS)
            and type(frozen) is int and previous <= frozen, 'unconsumed exchanges or invalid seal time')
    return records, dict(cursor)


def exact(value):
    return [value.numerator, value.denominator]


def risk(records):
    """Fit on sessions 0..127 only. Risk cells are based on the observed open directory."""
    groups = list(product(ROUTES, PHASE))
    prior = Fraction(1, 4)
    training, test = records[:512], records[512:]

    def cell(rows, group):
        flags = [opened != final for _, mode, opened, final in rows if (opened, mode) == group]
        return dict(n=len(flags), changed=sum(flags))

    fit = {g: cell(training, g) for g in groups}
    rates = {g: Fraction(c['changed'], c['n']) if c['n'] else prior for g, c in fit.items()}

    def score(rows):
        totals = Counter()
        changed = 0
        for _, mode, opened, final in rows:
            outcome = int(opened != final)
            changed += outcome
            for name, p in [('never', Fraction(0)), ('one_quarter', prior), ('empirical', rates[opened, mode])]:
                totals[name] += (p - outcome)**2
        return dict(n=len(rows), changed=changed,
                    brier={k: exact(total/len(rows)) for k, total in totals.items()})

    return dict(train_sessions=[0, 127], test_sessions=[128, 255],
                train_in_sample=score(training), test=score(test),
                cells=[dict(opened=g[0], mode=g[1], train=fit[g], p=exact(rates[g]), test=cell(test, g))
                       for g in groups])


def describe(records):
    # Each operation belongs to exactly one order/mode cell. Pair once within each cell.
    paths = Counter(records)
    cells = []
    for order, mode in product(ROUTES, PHASE):
        counts = {o: {f: paths[order, mode, o, f] for f in ROUTES} for o in ROUTES}
        cells.append(dict(order=order, mode=mode, opened_to_final=counts,
                          distinct_open_pairs=min(sum(values.values()) for values in counts.values()),
                          distinct_final_pairs_same_open=sum(min(values.values()) for values in counts.values())))

    def codes(column):
        labels = [0 if row[column] == 'local' else PHASE[row[1]] for row in records]
        # Slot order is v1/job0, v1/job1, v2/job0, v2/job1 in each session.
        pairs = Counter((labels[i], labels[i+2]) for i in range(len(labels)) if i % 4 < 2)
        return dict(counts=[labels.count(q) for q in range(6)],
                    same_task_v1_to_v2=[[pairs[q, r] for r in range(6)] for q in range(6)])

    return dict(n=len(records), grouped_routes=cells,
                distinct_open_pairs=sum(c['distinct_open_pairs'] for c in cells),
                distinct_final_pairs_same_open=sum(c['distinct_final_pairs_same_open'] for c in cells),
                different_at_open=sum(a != b for a, _, b, c in records),
                moved_after_open=sum(b != c for a, _, b, c in records),
                changed_twice=sum(a != b and b != c for a, _, b, c in records),
                different_at_end=sum(a != c for a, _, b, c in records),
                conditional_codes={k: codes(i) for k, i in [('order', 0), ('opened', 2), ('final', 3)]})


def report(root=ROOT, pin=INDEX):
    jobs, frozen, rows = load(root, pin)
    records, positions = reconcile(jobs, frozen, rows)
    require(len(records) == 1024, 'incomplete operation population')
    return dict(index_sha256=pin, sessions=len(jobs), peer_replies=positions,
                operations=len(records), pages=positions['service'], disk_bytes=12*len(records),
                scope='Synthetic role codes 0..5 in row and column order. No attack labels or forecasts read. '
                      'The disk read-back and the handle observer share a filesystem. '
                      'Pair maxima count disjoint operations within each comparison, not independent sessions.',
                target='Y=1 if the final directory differs from the observed open directory. '
                       'Brier scores and probabilities use [numerator, denominator].',
                outcomes=describe(records), risk=risk(records))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        saved = json.loads((HERE/'handle_outcomes.json').read_bytes(), object_pairs_hook=unique)
        require(same(result, saved), 'saved HANDLE outcomes differ')
        print('OK', result['operations'], 'operations,', result['pages'], 'pages')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
