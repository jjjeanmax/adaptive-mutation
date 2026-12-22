"""Independent WATCH reconciliation from archived job, file and notification receipts.

The handle audit supplies the unchanged plan/schema checks. No estimate, forecast,
controller, or aggregate enters this calculation. All identifiers stay local.
"""
import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

if __package__:
    from . import verify_handle_outcomes as handle
else:
    import verify_handle_outcomes as handle


HERE = Path(__file__).resolve().parent
ROOT = handle.ROOT.with_name('eve_watch_measured')
INDEX = '74ce394f919c211cad85ff3ff6fa93a401bcee7f58ec51cbcd2f000f442bad1b'
ROUTES = handle.ROUTES
PEERS = (*handle.PEERS, 'events')
STEPS = ('open', 'step', 'finish')
require, same, digest = handle.require, handle.same, handle.digest


def plan(rows):
    switches = rows('switches')
    reduced, middle = [], []
    for row in switches:
        require(row.keys() == {'index', 'draw', 'middle', 'later'} and type(row['middle']) is list
                and all(type(v) is int for v in row['middle']), 'invalid intermediate switches')
        middle.append(tuple(row['middle']))
        reduced.append({k: v for k, v in row.items() if k != 'middle'})
    require(Counter(middle) == Counter(product(range(4), repeat=4)), 'unbalanced intermediate switches')
    routes, modes, draws, later = handle.plan(lambda name: reduced if name == 'switches' else rows(name))
    return routes, modes, (draws, middle, later)


def observe(batch, previous, files, cookies, creating):
    """Derive both current locations from the stream alone. A missing event is not a missing batch."""
    require(type(batch) is list and (len(batch) == 2 if creating else len(batch) <= 2),
            'impossible inotify group size')
    locations = previous.copy()
    seen = set()
    for event in batch:
        token = event['operation']
        require(token in files and token not in seen, 'foreign or repeated file event')
        seen.add(token)
        current, cookie = event['current'], event['cookie']
        old = previous.get(token)
        dev, ino = files[token]
        require(current in ROUTES and old != current and type(cookie) is int and
                same(event, dict(operation=token, previous=old, current=current, dev=dev, ino=ino,
                                 cookie=cookie)), 'changed event identity or transition')
        if creating:
            require(cookie == 0 and old is None, 'invalid create')
        else:
            require(old in ROUTES and 0 < cookie < 2**32 and cookie not in cookies, 'invalid move cookie')
            cookies.add(cookie)
        locations[token] = current
    require(locations.keys() == files.keys(), 'incomplete file state')
    return locations


def checkpoint(ask, positions, state, op, identities, streams, routes, switches, custody,
               outcomes, handles, cookies, batches):
    """Reconcile the writer, both live observers, and (after finish) the disk."""
    files, observed = {}, {}
    stage = STEPS.index(op)
    for slot, identity in identities.items():
        i, token = identity['index'], identity['operation']
        request = dict(identity, op=op)
        if op == 'open':
            request['expected'] = routes[i][slot]
        if op == 'finish':
            payload = ''.join(streams[slot])
            row = ask('sink', dict(request, payload=payload), ('sha256',))
            require(len(payload) == 24 and row['sha256'] == digest(bytes.fromhex(payload)),
                    'wrong recipient digest')
            dev, ino = handles[token]
        else:
            row = ask('sink', request, ('dev', 'ino'))
            dev, ino = row['dev'], row['ino']
            if op == 'open':
                require(all(type(x) is int and x >= 0 for x in (dev, ino))
                        and token not in handles and (dev, ino) not in handles.values(),
                        'repeated file handle')
                handles[token] = (dev, ino)
            require(same((dev, ino), handles[token]), 'file identity changed')
        files[token] = dev, ino
        record = custody[positions['sink']-1]
        actual = record['actual']
        require(actual in ROUTES and same(record, dict(identity, op=op, nonce=row['nonce'], seq=row['seq'],
                                                      local_ns=row['local_ns'], actual=actual, dev=dev, ino=ino)),
                'wrong custody record')
        observed[token] = actual
        previous = routes[i][slot] if stage == 0 else state[token]
        require((actual != previous) == (switches[stage][i][slot] == 0), 'custody contradicts switch plan')
        if op == 'finish':
            require(same(outcomes[4*i+slot], dict(identity, actual=actual, payload=payload, dev=dev, ino=ino)),
                    'changed final disk bytes, route or identity')
    events = ask('events', dict(op='drain'), ('events',))['events']
    current = observe(events, state, files, cookies, op == 'open')
    require(current == observed, 'event source and writer disagree')
    batches[op, len(events)] += 1
    if op != 'finish':
        for identity in identities.values():
            audit = ask('handle_audit', dict(identity, op='audit'), ('dev', 'ino', 'directory'))
            token = identity['operation']
            require(same(files[token], (audit['dev'], audit['ino'])) and audit['directory'] == current[token],
                    'snapshot and event source disagree')
    return current


def reconcile(jobs, frozen, rows):
    routes, modes, switches = plan(rows)
    logs = {k: rows(k) for k in PEERS}
    calls = iter(rows('calls'))
    finals, outcomes = rows('service_final'), rows('outcomes')
    require(len(finals) == 3072 and len(outcomes) == 1024, 'incomplete read-back')
    custody = rows('custody')
    require(len(custody) == 3072, 'missing file custody evidence')
    cookies, batches = set(), Counter()
    seen, handles, entries, channels = set(), {}, {}, {}
    cursor, clocks, previous = Counter(), dict.fromkeys(PEERS, -1), -1

    def fresh(value):
        require(type(value) is str and handle.UUID.fullmatch(value) and value not in seen,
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
            streams = {}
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
            def capture(op, state):
                return checkpoint(ask, cursor, state, op, identities, streams, routes, switches, custody,
                                  outcomes, handles, cookies, batches)

            first = capture('open', {})
            for part in (1, 2, 3):
                if part == 2:
                    second = capture('step', first)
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
                    mode, fragment = handle.service_page(data, coords, live, finals[live['seq']-1],
                                                         fresh, entries, channels)
                    require(mode == modes[i][slot], 'service mode and plan differ')
                    streams[slot].append(fragment)
                    if part != 3:
                        current = ask('reader', dict(task, op='current'), expected)
                        require(same(expected, {k: current[k] for k in expected}), 'wrong current operation')
            last = capture('finish', second)
            for slot in slots:
                token = identities[slot]['operation']
                records.append((routes[i][slot], modes[i][slot], first[token], second[token], last[token]))
        for task in tasks:
            ask('reader', dict(task, op='close'))
    require(next(calls, None) is None and all(cursor[k] == len(logs[k]) for k in PEERS)
            and type(frozen) is int and previous <= frozen, 'unconsumed exchanges or invalid seal time')
    require(len(handles) == 1024 and len(cookies) == 512 and cursor['events'] == 1536,
            'wrong number of creates, moves or drains')
    histogram = {op: [batches[op, n] for n in range(3)] for op in STEPS}
    return records, dict(cursor), histogram


def risk(records, prior):
    """Probability of being in a different directory at read-back, fitted on sessions 0..127."""
    groups = list(product(ROUTES, handle.PHASE))
    training, test = records[:512], records[512:]

    def cell(rows, group):
        flags = [opened != final for _, mode, opened, final in rows if (opened, mode) == group]
        return dict(n=len(flags), changed=sum(flags))

    fit = {g: cell(training, g) for g in groups}
    rates = {g: Fraction(c['changed'], c['n']) if c['n'] else prior for g, c in fit.items()}

    def score(rows):
        totals = Counter()
        changed = 0
        for _, mode, observed, final in rows:
            outcome = int(observed != final)
            changed += outcome
            for name, p in [('never', Fraction(0)), ('plan', prior), ('empirical', rates[observed, mode])]:
                totals[name] += (p - outcome)**2
        return dict(n=len(rows), changed=changed,
                    brier={k: handle.exact(total/len(rows)) for k, total in totals.items()})

    return dict(train_sessions=[0, 127], test_sessions=[128, 255], prior=handle.exact(prior),
                train_in_sample=score(training), test=score(test),
                cells=[dict(directory=g[0], mode=g[1], train=fit[g], p=handle.exact(rates[g]), test=cell(test, g))
                       for g in groups])


def summarize(records):
    first = [(a, m, x, f) for a, m, x, y, f in records]
    second = [(a, m, y, f) for a, m, x, y, f in records]
    changes = Counter((a != x, x != y, y != f) for a, _, x, y, f in records)
    def phases(m, loc):
        return handle.PHASE[m] if loc == 'review' else 0

    transitions = Counter((phases(m, x), phases(m, y)) for _, m, x, y, _ in records)
    groups = []
    for moved in (False, True):
        group = [r for r in records if (r[2] != r[3]) == moved]
        groups.append(dict(moved_between_cuts=moved, n=len(group),
                           order_matches_first=sum(a == x for a, m, x, y, f in group),
                           order_matches_second=sum(a == y for a, m, x, y, f in group),
                           first_matches_final=sum(x == f for a, m, x, y, f in group),
                           second_matches_final=sum(y == f for a, m, x, y, f in group)))
    return dict(first_to_final=handle.describe(first), second_to_final=handle.describe(second),
                by_move=groups, first_to_second_codes=[[transitions[q, r] for r in range(6)] for q in range(6)],
                moves=[dict(on_open=a, before_second=b, before_write=c, n=changes[a, b, c])
                       for a, b, c in product((False, True), repeat=3)],
                risk_first=risk(first, Fraction(3, 8)), risk_second=risk(second, Fraction(1, 4)))


def report(root=ROOT, pin=INDEX):
    jobs, frozen, rows = handle.load(root, pin)
    records, positions, batches = reconcile(jobs, frozen, rows)
    require(len(records) == 1024, 'incomplete outcome population')
    return dict(index_sha256=pin, sessions=len(jobs), peer_replies=positions,
                operations=len(records), pages=positions['service'], disk_bytes=12*len(records),
                drains_by_event_count=batches, process_agreements=dict(
                    writer_events_and_snapshot_first=len(records), writer_events_and_snapshot_second=len(records),
                    writer_events_and_readback_final=len(records)),
                scope='Synthetic conditional codes 0..5. Two observers and the writer share one filesystem. '
                      'Drain histograms count batches with 0, 1 or 2 events. No predictions or attack labels read.',
                target='Each cut is treated as opened in its HANDLE summary. The outcome is a different '
                       'directory on disk at finish. Probabilities and Brier scores are exact fractions.',
                **summarize(records))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        saved = json.loads((HERE/'watch_outcomes.json').read_bytes(), object_pairs_hook=handle.unique)
        require(same(result, saved), 'saved WATCH outcomes differ')
        print('OK', result['operations'], 'operations,', result['pages'], 'pages')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
