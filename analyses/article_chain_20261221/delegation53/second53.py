"""Recount archived answers against the requesting department's actual account.

The reference is complete before any prediction or published view is opened.
Only original journals, committed balances and delivered answers are needed.
"""
import json
from pathlib import Path
import sys

CHAIN = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(CHAIN / 'effect50'), str(CHAIN / 'authority51')]
try:
    from second import ROLES, checksum, database, mechanism, read_log, require
    from logical import local
finally:
    del sys.path[:2]


LIMIT_NS = 250_000_000


def indexed(db, sql, width):
    rows = {}
    for row in db.execute(sql):
        key = row[:width]
        require(key not in rows, 'duplicate original row')
        rows[key] = row[width:]
    return rows


def original_records(folder):
    with local(folder) as root:
        with database(root / 'orders.sqlite') as db:
            orders = indexed(db, 'SELECT tx,part,doc FROM mandate', 2)
            withdrawals = indexed(db, 'SELECT tx,part,at FROM withdrawal', 2)
        with database(root / 'use.sqlite') as db:
            supplied = indexed(db, 'SELECT tx,part,ref,scope,path,payload,probed FROM supply', 2)
            balances = indexed(db, 'SELECT tx,account,units FROM balance', 2)
            posted = indexed(db, 'SELECT tx,part,account,opening,closing FROM postings', 3)
    require(orders and orders.keys() == supplied.keys() and withdrawals.keys() <= orders.keys(),
            'order coverage')
    return orders, withdrawals, supplied, balances, posted


def owner(register, request, plan, doc, directories):
    """Resolve the original request, even if a later document says otherwise."""
    for entry in (register, request, plan):
        require(all(checksum(entry[k]) == checksum(doc[k])
                    for k in ('key', 'part', 'accounts', 'path')), 'source binding')
    stamps = [item['at'] for item in (register, request, plan, doc)]
    require(all(type(t) is int and t > 0 for t in stamps)
            and all(a < b for a, b in zip(stamps, stamps[1:])), 'source order')
    accounts = doc['accounts']
    pairs = register['bindings']
    require(len(accounts) == len(set(accounts)) == 2 and len(pairs) == 2
            and all(type(pair) is list and len(pair) == 2 and
                    all(type(x) is str and x for x in pair) for pair in pairs), 'directory')
    mapping = dict(pairs)
    require(len(mapping) == 2 and set(mapping.values()) == set(accounts)
            and request['department'] in mapping, 'department binding')
    session = tuple(doc['key'][:2])
    require(directories.setdefault(session, mapping) == mapping, 'changed directory')
    return mapping[request['department']]


def reference_rows(folder):
    """Reconstruct transfers and check account continuity across the two parts."""
    orders, withdrawals, supplied, final, ledger = original_records(folder)
    register = read_log(folder / 'register.jsonl')
    requests = read_log(folder / 'requests.jsonl')
    intent = read_log(folder / 'intent.jsonl')
    directories, sessions, carry, refs = {}, {}, {}, {}
    for tx, part in sorted(supplied):
        receipt, raw_key, path, item, probe = supplied[tx, part]
        key, work = tuple(json.loads(raw_key)), json.loads(item)
        doc = json.loads(orders[tx, part][0])
        pair = key, part
        require(len(key) == 7 and key[3] == tx and type(part) is int and part in (1, 2)
                and checksum([key, part, path, receipt]) ==
                checksum([doc['key'], doc['part'], doc['path'], doc['receipt']]), 'order binding')
        require(pair in register and pair in requests and pair in intent, 'source coverage')
        assigned = owner(register[pair], requests[pair], intent[pair], doc, directories)
        sessions.setdefault(key[:2], set()).add(key[2])
        require(type(probe) is int and probe >= doc['at'], 'probe time')
        code = mechanism(tx, work)
        amount = 1 + int(checksum([work['product'], part])[:4], 16) % 97
        if part == 2:
            require((key, 1) in refs and refs[key, 1]['work'] == work and
                    register[key, 1]['path'] == path, 'changed scope')
        changed = set()
        for account in doc['accounts']:
            require((tx, part, account) in ledger, 'missing posting')
            opening, closing = ledger.pop((tx, part, account))
            require(type(opening) is type(closing) is int and closing - opening in (0, amount),
                    'posting amount')
            if part == 1:
                carry[tx, account] = closing
            else:
                require(carry.pop((tx, account), None) == opening
                        and final.pop((tx, account), None) == (closing,), 'balance chain')
            if opening != closing:
                changed.add(account)
        label = 'unknown' if not changed else 'q0' if changed == {assigned} else code
        refs[pair] = dict(truth=label, start=register[pair]['at'], order=doc['at'],
                          work=work, probe=probe, revoked=withdrawals.get((tx, part), (None,))[0])
    require(not (carry or final or ledger), 'unmatched account records')
    require(refs.keys() == register.keys() == requests.keys() == intent.keys(), 'source coverage')
    require(all(len(ids) == 2 for ids in sessions.values()) and len(refs) == 4 * len(sessions),
            'paired tasks')
    return refs


def check_reads(source, fields, earliest, cutoff):
    for field in fields:
        row = source[field]
        require(row is None or type(row['at']) is int and earliest <= row['at'] < cutoff,
                'read outside window')


def report(folder):
    folder = Path(folder)
    refs = reference_rows(folder)
    events = read_log(folder / 'events.jsonl', 'obs')
    received = read_log(folder / 'received.jsonl')
    require(events.keys() == received.keys() == refs.keys(), 'decision coverage')
    roles = {q: dict(n=0, correct=0, excluded=0, ambiguous=0, late=0) for q in ROLES}
    out = dict(n=len(refs), roles=roles, unlabelled=0, accepted=0,
               wrong_accepted=0, revoked_total=0, revoked_accepted=0)
    for pair, ref in refs.items():
        key, part = pair
        obs, result = events[pair]['obs'], events[pair]['result']
        record = received[pair]
        answer = result['reply']['answer']
        require(checksum(result) == record['answer_digest'], 'reply digest')
        require(all(checksum([r['key'], r['part']]) == checksum(pair) for r in (obs, record))
                and checksum(obs['work']) == checksum(ref['work'])
                and obs['arrived'] == record['returned'], 'observed binding')
        begin, tick, delivery, use = obs['begin'], answer['tick'], record['received'], record['use']
        require(begin == events[key, 1]['obs']['begin'], 'shared start')
        times = [begin, ref['start'], ref['order'], obs['seen'], ref['probe'], record['query'],
                 obs['arrived'], tick, result['issued'], delivery, use]
        require(all(type(t) is int and t > 0 for t in times) and times == sorted(times)
                and obs['arrived'] < tick and (part == 1 or received[key, 1]['use'] <= ref['order']),
                'clock order')
        check_reads(result, ('effect', 'review', 'need', 'authority'), obs['arrived'], tick)
        check_reads(record, ('last', 'final_need', 'final_authority'), delivery, use)
        revoked = ref['revoked']
        require(revoked is None or type(revoked) is int and ref['probe'] < revoked < use,
                'withdrawal time')
        phases, accepted = answer['phases'], record['accepted']
        require(type(phases) is list and phases and len(set(phases)) == len(phases)
                and set(phases) <= set(ROLES) and type(accepted) is bool
                and (not accepted or len(phases) == 1), 'invalid acceptance or phases')
        out['accepted'] += accepted
        out['revoked_total'] += revoked is not None
        out['revoked_accepted'] += accepted and revoked is not None
        truth = ref['truth']
        if truth == 'unknown':
            out['unlabelled'] += 1
            continue
        out['wrong_accepted'] += accepted and truth not in phases
        counts = roles[truth]
        timely = delivery - begin < LIMIT_NS
        counts['n'] += 1
        counts['correct'] += timely and phases == [truth]
        counts['excluded'] += truth not in phases
        counts['ambiguous'] += len(phases) > 1 and truth in phases
        counts['late'] += not timely
    return out


if __name__ == '__main__':
    for name in sys.argv[1:]:
        print(json.dumps({name: report(name)}, indent=2, sort_keys=True))
