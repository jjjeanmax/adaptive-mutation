"""Recount the linked EVE-NG delivery trial without predictions or estimator code."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random
import re
from statistics import median
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial/eve_linked_measured'
ARMS = ('open', 'initial', 'first', 'repeat')
MODES = ('healthy', 'missing_work', 'missing_review', 'neighbor',
         'both_lost', 'retry_no_work', 'retry_no_review', 'retry_neighbor')
PEERS = {'ledger': 'mandates', 'reader': 'journal', **{a: a for a in ARMS}}
PLAN = 'f9e8479e21db412ba16f5f9c633b0da9fd5d575f'
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')


def check(ok, reason='inconsistent primary records'):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    row = dict(pairs)
    check(len(row) == len(pairs), 'duplicate JSON key')
    return row


def schedule():
    rng = Random(221204)
    for _ in range(8):
        order = list(MODES)
        rng.shuffle(order)
        yield from order


def key(row):
    return row['session'], row['task'], row['operation'], row['resource']


def integer(n):
    return type(n) is int and n >= 0


def calls(logs):
    """Reconcile the six journals with exact calls. Compare remote times only within one peer."""
    host, ids = 0, set()
    position, previous = Counter(), Counter()
    by_peer = defaultdict(list)
    for call in logs['calls']:
        peer, req, reply = call['peer'], call['request'], call['reply']
        check(peer in PEERS and position[peer] < len(logs[PEERS[peer]]))
        row = logs[PEERS[peer]][position[peer]]
        position[peer] += 1
        check(reply == row and integer(row['seq']) and row['seq'] == position[peer])
        check(integer(call['sent_ns']) and integer(call['arrived_ns']) and host <= call['sent_ns'] <= call['arrived_ns'])
        check(integer(row['local_ns']) and previous[peer] <= row['local_ns'])
        host, previous[peer] = call['arrived_ns'], row['local_ns']
        check(all(UUID4.fullmatch(row[field]) for field in ('session', 'task', 'nonce')))
        check(row['nonce'] not in ids, 'reused request nonce')
        ids.add(row['nonce'])
        check(all(row[field] == value for field, value in req.items() if not (field == 'data' and peer in ARMS)))
        check({'session', 'task', 'nonce'}.issubset(req))
        if peer in ARMS:
            check(set(req) == {'session', 'task', 'nonce', 'operation', 'resource', 'part', 'data'})
        elif peer == 'ledger':
            base = {'session', 'task', 'nonce', 'op', 'version'}
            check(set(req) == (base if row['op'] == 'issue' else base | {'ticket', 'operation'}))
        else:
            base = {'session', 'task', 'nonce', 'op'}
            check(set(req) == (base | {'resource'} if row['op'] == 'begin' else base))
        by_peer[peer].append(call)
    check(all(position[p] == len(logs[f]) for p, f in PEERS.items()), 'unmatched peer records')
    return by_peer


def verify_clock(clock, records):
    """Compare request identities and coordinator times without accessing decisions or gates."""
    check(clock['plan'] == PLAN and len(clock['ids']) == len(set(clock['ids'])) == len(records) + 3*64)
    samples = clock['times']
    check(samples == sorted(samples) and all(integer(t) for t in samples))
    ids, times = iter(clock['ids']), iter(samples)
    last = None
    for call in records:
        req = call['request']
        if last != req['session']:
            last = req['session']
            check(last == next(ids))
            tasks = (next(ids), next(ids))
        check(req['task'] in tasks and req['nonce'] == next(ids))
        check(call['sent_ns'] == next(t for t in times if t >= call['sent_ns']))
        check(call['arrived_ns'] == next(times))
    check(next(ids, None) is None and next(times, None) is None)


def rights(ledger):
    """Derive the assigned condition and true rights from the ledger alone."""
    check(len(ledger) == 64 * 2 * 8)
    sessions, tasks, tickets, operations = set(), set(), set(), set()
    rows = {}
    for i, mode in enumerate(schedule()):
        group = ledger[16*i:16*(i+1)]
        session = group[0]['reply']['session']
        pair = [r['reply']['task'] for r in group[:2]]
        check(session not in sessions and len(set(pair)) == 2 and tasks.isdisjoint(pair))
        sessions.add(session)
        tasks.update(pair)
        resources = set()
        for version in (1, 2):
            part = group[8*(version-1):8*version]
            resource = part[0]['reply']['scope']
            check(resource in ('directory', 'file') and resource not in resources)
            resources.add(resource)
            for j, task in enumerate(pair):
                issue, lookup, review, confirm = part[j::2]
                ticket = issue['reply']['ticket']
                op = lookup['reply']['operation']
                check(UUID4.fullmatch(ticket) and UUID4.fullmatch(op) and ticket not in tickets and op not in operations)
                tickets.add(ticket)
                operations.add(op)
                for event, action in zip(part[j::2], ('issue', 'lookup', 'review', 'confirm'), strict=True):
                    r = event['reply']
                    check(integer(r['version']) and (r['session'], r['task'], r['version'], r['op']) ==
                          (session, task, version, action))
                    check(r['ticket'] == ticket and r['scope'] == resource)
                    check(('revoked' in r) == (action in ('review', 'confirm')))
                    check(('operation' not in r) if action == 'issue' else r['operation'] == op)
                withdrawn = review['reply']['revoked']
                check(type(withdrawn) is bool and confirm['reply']['revoked'] is withdrawn)
                rows[session, task, op, resource] = dict(mode=mode, version=version, revoked=withdrawn,
                    issue=issue['arrived_ns'], lookup=lookup['arrived_ns'], review=review['sent_ns'],
                    confirm=confirm['arrived_ns'], pair=(session, version))
            check(part[4]['reply']['revoked'] != part[5]['reply']['revoked'], 'expected one withdrawal')
    return rows


def fragment(resource, n):
    if resource == 'directory':
        return f'part{n-1}'.encode()
    return bytes(range((n-1)*64, n*64))


def deliveries(reader, enrolled):
    active, completed, outputs = {}, set(), {}
    for call in reader:
        r = call['reply']
        task = r['session'], r['task']
        if r['op'] == 'close':
            old = active.pop(task)
            check(enrolled[old]['version'] == 2 and (old, 3) in outputs)
            completed.add(task)
            continue
        k = key(r)
        record = enrolled[k]
        check(integer(r['version']) and r['version'] == record['version'] and integer(r['parts']))
        if r['op'] == 'begin':
            check(task not in completed and 'begin' not in record and record['issue'] <= call['sent_ns'])
            if task in active:
                check(record['version'] == 2 and (active[task], 3) in outputs)
            else:
                check(record['version'] == 1)
            active[task] = k
            record.update(begin=call['sent_ns'], parts=0)
        check(active[task] == k)
        if r['op'] == 'deliver':
            record['parts'] += 1
            n = record['parts']
            check(n <= 3 and record['lookup'] <= call['sent_ns'])
            data = fragment(r['resource'], n)
            check(r['data'] == data.hex() and r['sha256'] == sha256(data).hexdigest())
            if n == 3:
                check(record['confirm'] <= call['sent_ns'])
            outputs[k, n] = call
        check(record['parts'] == r['parts'])
    check(not active and len(completed) == 128 and len(outputs) == 768)
    return outputs


def outcome(row, k, numbers, earliest):
    check(key(row) == k and row['role'] == 'service' and integer(row['local_ns']) and row['local_ns'] >= earliest)
    check(row['parts'] == numbers and all(integer(n) for n in numbers))
    data = b''.join(fragment(k[3], n) for n in numbers)
    check(row['sha256'] == sha256(data).hexdigest() and row['complete'] is (numbers == [1, 2, 3]))
    return row['local_ns']


def receiver(arm, logs, receipts, enrolled, outputs):
    """Require a closure for every task, including those without a final delivery."""
    numbers, arrival = {}, {}
    results = iter(logs[arm + '_results'])
    last = 0
    for call in receipts:
        r, req = call['reply'], call['request']
        k, n = key(r), r['part']
        check(r['role'] == 'service' and integer(n) and n == 1 + len(numbers.setdefault(k, [])))
        sent = outputs[k, n]
        check(sent['arrived_ns'] <= call['sent_ns'] and last <= r['local_ns'])
        check(req['data'] == sent['reply']['data'] and r['sha256'] == sent['reply']['sha256'])
        numbers[k].append(n)
        last = r['local_ns']
        if n == 2:
            check(call['arrived_ns'] <= enrolled[k]['review'])
        if n == 3:
            last = outcome(next(results), k, numbers[k], last)
            arrival[k] = call['arrived_ns'] - enrolled[k]['begin']
    check(next(results, None) is None and numbers.keys() == enrolled.keys())
    complete = {}
    for (k, parts), row in zip(numbers.items(), logs[arm + '_closed'], strict=True):
        check(parts in ([1, 2], [1, 2, 3]))
        last = outcome(row, k, parts, last)
        complete[k] = row['complete']
    return complete, arrival


def latency(values):
    values = sorted(values)
    if not values:
        return None
    return dict(count=len(values), minimum=values[0], median=median(values),
                p95_nearest_rank=values[(95*len(values)-1)//100], maximum=values[-1])


def check_order(sequence, enrolled):
    """Reconstruct the programmed rotation and request order with the observed terminal outcomes."""
    cursor = iter(sequence)

    def expect(peer, k, action):
        record = next(cursor)
        r = record['reply']
        check(peer == record['peer'] and k[:2] == (r['session'], r['task']))
        check(action == (r['part'] if peer in ARMS else r['op']))

    keys = list(enrolled)
    for i in range(64):
        for v in (1, 2):
            pos = 4*i + 2*(v-1)
            pair = keys[pos:pos+2]
            for peer, action in (('ledger', 'issue'), ('reader', 'begin'), ('reader', 'current'), ('ledger', 'lookup')):
                for k in pair:
                    expect(peer, k, action)
            for n in (1, 2, 3):
                if n == 3:
                    for probe, review in (('probe', 'review'), ('inspect', 'confirm')):
                        for k in pair:
                            expect('reader', k, probe)
                        for k in pair:
                            expect('ledger', k, review)
                for j, k in enumerate(pair):
                    expect('reader', k, 'deliver')
                    offset = (i + v + j + n) % len(ARMS)
                    for arm in ARMS[offset:] + ARMS[:offset]:
                        if n < 3 or enrolled[k]['complete'][arm]:
                            expect(arm, k, n)
        for k in pair:
            expect('reader', k, 'close')
    check(next(cursor, None) is None)


def report(pairs):
    arms = {}
    successes = {}
    for arm in ARMS:
        states, by_session = Counter(), defaultdict(list)
        ok, times = set(), []
        for (session, version), pair in pairs.items():
            yes, no = pair[False], pair[True]
            kept, withdrawn = yes['complete'][arm], no['complete'][arm]
            states[kept, withdrawn] += 1
            by_session[session].append(kept and not withdrawn)
            if kept and not withdrawn:
                ok.add((session, version))
            times.extend(r['delay'][arm] for r in (yes, no) if r['complete'][arm])
        check(all(len(v) == 2 for v in by_session.values()))
        successes[arm] = ok
        arms[arm] = dict(allowed_complete=states[True, False]+states[True, True],
                         withdrawn_complete=states[False, True]+states[True, True],
                         both_complete=states[True, True], neither_complete=states[False, False],
                         only_withdrawn=states[False, True], successful_pairs=len(ok),
                         successful_sessions=sum(all(v) for v in by_session.values()),
                         begin_to_final_receipt_ns=latency(times))
    compared = {}
    for a, b in combinations(ARMS, 2):
        x, y = successes[a], successes[b]
        compared[a + '_to_' + b] = dict(gained=len(y-x), lost=len(x-y), both=len(y & x),
                                       neither=len(pairs)-len(x | y))
    return dict(pairs=len(pairs), sessions=len(pairs)//2, arms=arms, paired_success=compared)


def evaluate(logs):
    linked = calls(logs)
    enrolled = rights(linked['ledger'])
    outputs = deliveries(linked['reader'], enrolled)
    pairs = defaultdict(dict)
    for r in enrolled.values():
        r.update(complete={}, delay={})
        pairs[r['pair']][r['revoked']] = r
    check(len(pairs) == 128 and all(set(pair) == {False, True} for pair in pairs.values()))
    for arm in ARMS:
        complete, arrival = receiver(arm, logs, linked[arm], enrolled, outputs)
        for k, r in enrolled.items():
            r['complete'][arm] = complete[k]
            r['delay'][arm] = arrival.get(k)
    check_order(logs['calls'], enrolled)
    return dict(original_calls=len(logs['calls']), reader_parts=len(outputs),
                recipient_parts=sum(len(logs[a]) for a in ARMS),
                recipient_closures=sum(len(logs[a+'_closed']) for a in ARMS),
                overall=report(pairs), by_condition={m: report({k: p for k, p in pairs.items() if p[False]['mode'] == m})
                                                     for m in MODES})


def recount():
    names = ['calls', 'journal', 'mandates', *(arm + suffix for arm in ARMS for suffix in ('', '_closed', '_results'))]
    raw = {name: (ROOT / (name + '.jsonl')).read_bytes() for name in names}
    logs = {name: [json.loads(line, object_pairs_hook=unique) for line in data.splitlines()] for name, data in raw.items()}
    clock = (ROOT / 'clock.json').read_bytes()
    verify_clock(json.loads(clock, object_pairs_hook=unique), logs['calls'])
    return dict(pins={k: sha256(v).hexdigest() for k, v in raw.items()}, clock_sha256=sha256(clock).hexdigest(), plan=PLAN,
                reference='One original withdrawal per pair, observed receipt hashes and recipient closures',
                conditions='Ledger issuance order and prespecified shuffling with seed 221204',
                success='Only the authorized task completed assembly. Session success requires both versions.',
                timing='Coordinator begin send to receipt of the final fragment, conditional on delivery',
                incident_phase_accuracy=None, **evaluate(logs))


if __name__ == '__main__':
    result = recount()
    if sys.argv[1:] == ['--verify']:
        check(result == json.loads((HERE / 'linked.json').read_bytes()))
        print('Linked rights, transfers, outcomes and paired counts reproduced')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
