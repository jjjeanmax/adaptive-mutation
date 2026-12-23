"""Independent recount of the recorded bound answers, using only standard Python.

No grid, condition, task bit, observer or worker code is read. The reference
is the change in each recipient account relative to the original mandate.
"""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys


ROLES = tuple('q' + str(i) for i in range(6))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checksum(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return sha256(raw.encode()).hexdigest()


def mechanism(tx, work):
    """Derive the service step from the stored product and its operands."""
    key, value = work['page']
    require(key != value and isinstance(key, str) and isinstance(value, str), 'page')
    product = work['product']
    if product == [key]:
        role, source, field, arg, channel = 'q1', 'outside', 'items', key, None
    elif product == [True] and product[0] is True:
        role, source, field, arg, channel = 'q2', 'inside', 'access', key, None
    elif product == ['match', key]:
        role, source, field, arg, channel = 'q3', 'inside', 'content', key, None
    elif product == ['peer', tx, 'store']:
        role, source, field, arg, channel = 'q4', 'peer', 'channel', key, tx
    elif product == ['copy', value]:
        role, source, field, arg, channel = 'q5', 'inside', 'content', value, None
    else:
        raise ValueError('unknown product')
    require((work['source'], work['field'], work['arg'], work['channel']) ==
            (source, field, arg, channel), 'inconsistent product')
    return role


def database(path):
    return closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True))


def references(folder):
    """Reconstruct both parts before looking at any answer."""
    with database(folder / 'orders.sqlite') as owner:
        orders = {(tx, p): json.loads(doc) for tx, p, doc in
                  owner.execute('SELECT tx, part, doc FROM mandate')}
    with database(folder / 'use.sqlite') as receiver:
        balances = {(tx, a): amount for tx, a, amount in
                    receiver.execute('SELECT tx, account, units FROM balance')}
        ledger = {(tx, p, a): (lo, hi) for tx, p, a, lo, hi in
                  receiver.execute('SELECT tx, part, account, opening, closing FROM postings')}
        result = {}
        previous = {}
        query = ('SELECT tx, part, ref, scope, path, payload, probed '
                 'FROM supply ORDER BY tx, part')
        for tx, part, ref, raw, path, item, probe in receiver.execute(query):
            key, work = tuple(json.loads(raw)), json.loads(item)
            doc = orders.pop((tx, part))
            require(len(key) == 7 and key[3] == tx and tuple(doc['key']) == key
                    and doc['part'] == part and doc['receipt'] == ref
                    and doc['path'] == path and part in (1, 2), 'mandate binding')
            accounts = set(doc['accounts'])
            require(len(accounts) == 2 and doc['allowed'] in accounts, 'assignment')
            if part == 2:
                before, earlier, _, _ = result[key, 1]
                require(before['path'] == path and before['accounts'] == doc['accounts']
                        and earlier == work, 'changed scope')
            code = mechanism(tx, work)
            amount = 1 + int(checksum([work['product'], part])[:4], 16) % 97
            changed = set()
            for account in accounts:
                lo, hi = ledger.pop((tx, part, account))
                require(type(lo) is type(hi) is int and hi - lo in (0, amount), 'posting')
                if part == 1:
                    previous[tx, account] = hi
                else:
                    require(lo == previous.pop((tx, account))
                            and hi == balances.pop((tx, account)), 'balance chain')
                if lo != hi:
                    changed.add(account)
            require(changed or part == 1, 'no second effect')
            role = 'unknown' if not changed else 'q0' if changed == {doc['allowed']} else code
            result[key, part] = doc, work, probe, role
    require(result and not (orders or balances or ledger or previous), 'incomplete account data')
    return result


def read_log(path, section=None):
    rows = {}
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            source = row[section] if section else row
            k = tuple(source['key']), source['part']
            require(k not in rows, 'duplicate journal entry')
            rows[k] = row
    return rows


def pairs(folder):
    folder = Path(folder)
    source = references(folder)
    events = read_log(folder / 'events.jsonl', 'obs')
    receipts = read_log(folder / 'received.jsonl')
    require(source.keys() == events.keys() == receipts.keys(), 'journal coverage')
    for key, part in source:
        if part != 1:
            continue
        begin = events[key, 1]['obs']['begin']
        previous = begin
        pair = []
        for p in (1, 2):
            doc, work, probe, truth = source[key, p]
            row, receipt = events[key, p], receipts[key, p]
            obs, reply = row['obs'], row['reply']
            report = reply['result']
            require(checksum(reply) == receipt['answer_digest'], 'reply digest')
            require(obs['begin'] == begin and checksum(obs['work']) == checksum(work)
                    and obs['arrived'] == receipt['returned'], 'observation')
            received = receipt['received']
            times = [previous, doc['at'], obs['seen'], probe, receipt['query'],
                     receipt['returned'], report['tick'], reply['issued'], received]
            require(all(type(t) is int and t > 0 for t in times)
                    and times == sorted(times), 'clock order')
            answer = report['answers']['bound']
            require(type(answer) is list and answer and len(set(answer)) == len(answer)
                    and set(answer) <= set(ROLES), 'bound answer')
            pair.append((truth, answer, received - begin < 250_000_000))
            previous = received
        yield pair


def tally(folder):
    """Known references only. The deadline is strict and shared by both parts."""
    counts = {q: dict(n=0, correct=0, excluded=0, ambiguous=0, late=0) for q in ROLES}
    for pair in pairs(folder):
        for truth, answer, timely in pair:
            if truth == 'unknown':
                continue
            c = counts[truth]
            c['n'] += 1
            c['late'] += not timely
            c['correct'] += timely and answer == [truth]
            c['excluded'] += truth not in answer
            c['ambiguous'] += len(answer) > 1 and truth in answer
    return counts


def transitions(folder):
    """Per actual pair, compare reusing the first answer to taking the second.

    both_correct counts pairs with a timely singleton for each *own* truth.
    A zero first effect has no first truth, even if a guess was recorded.
    """
    counts = {}
    for (old, first, on1), (new, second, on2) in pairs(folder):
        c = counts.setdefault(old + '->' + new,
                              dict(n=0, carry_correct=0, repeat_correct=0, both_correct=0))
        c['n'] += 1
        c['carry_correct'] += on1 and first == [new]
        c['repeat_correct'] += on2 and second == [new]
        c['both_correct'] += on1 and on2 and first == [old] and second == [new]
    return counts


if __name__ == '__main__':
    for name in sys.argv[1:]:
        print(json.dumps(dict(folder=name, roles=tally(name), transitions=transitions(name)),
                         sort_keys=True, indent=2))
