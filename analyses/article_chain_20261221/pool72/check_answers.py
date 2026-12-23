"""Independently audit the seven exercise answers from the two input packets.

Only the local cut and the original observations enter each reconstruction.
No owner ledger, scenario condition, chosen lane or reference phase is read.
"""
from collections import Counter
from itertools import product
import json


AGE = 250_000_000


def check(ok, message):
    if not ok:
        raise ValueError(message)


def _wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _stamp(value):
    return type(value) is int and value >= 0


def _fresh(stamp, tick):
    return _stamp(stamp) and 0 < tick - stamp < AGE


def _names(values):
    return (type(values) is list and values
            and all(type(x) is str and x.strip() for x in values)
            and len(set(values)) == len(values))


def _receipt(p, tick):
    # A missing or inconsistent row withholds that vote only.
    records = {}
    for stamp, role, doc in p['receipts']:
        if not _stamp(stamp):
            return None
        if stamp >= tick:
            continue
        if (not _fresh(stamp, tick) or role not in ('dispatch', 'accepted', 'reread')
                or role in records or type(doc) is not dict):
            return None
        records[role] = (stamp, doc)
    if len(records) != 3:
        return None
    sent, dispatch = records['dispatch']
    seen, accepted = records['accepted']
    again, state = records['reread']
    token, unit = dispatch.get('transfer'), accepted.get('unit')
    if not (type(token) is str and token.strip() and unit in p['eligible']
            and again > max(sent, seen)):
        return None
    expected = dict(attempt=p['attempt'], transfer=token, revision=2)
    if _wire(dispatch) != _wire(expected):
        return None
    expected.update(active=True, unit=unit)
    if _wire(accepted) == _wire(state) == _wire(expected):
        return unit
    return None


def _message(entry, tick):
    if (type(entry) is list and len(entry) == 2 and _fresh(entry[0], tick)
            and type(entry[1]) is dict):
        return entry[1]
    return None


def _change(p, tick):
    note = _message(p['change'], tick)
    if note is None or type(note.get('reverse')) is not bool:
        return None
    expected = dict(attempt=p['attempt'], old=1, new=2, reverse=note['reverse'])
    if _wire(note) == _wire(expected):
        return p['queue'][-1 if note['reverse'] else 0]
    return None


def _pool(pair, i, tick):
    # Reconstitute both totals for each possible allocation. Never select
    # a single convenient solution in the presence of equal sizes.
    note = _message(pair[i]['pool'], tick)
    if note is None:
        return None
    keys = [x['attempt'] for x in pair]
    delta = note.get('delta')
    if not (type(delta) is list and len(delta) == 2 and all(map(_stamp, delta))
            and _wire(note) == _wire(dict(attempts=keys, revision=2, delta=delta))):
        return None
    choices = set()
    for allocation in product(range(2), repeat=2):
        measured = [0, 0]
        for request, slot in zip(pair, allocation):
            measured[slot] += request['size']
        if measured == delta:
            choices.add(pair[i]['eligible'][allocation[i]])
    return next(iter(choices)) if len(choices) == 1 else None


def _bits(values):
    check(type(values) is list and len(values) == 4 and all(type(b) is bool for b in values),
          'invalid comparison bits')
    return ''.join('1' if b else '0' for b in values)


def _operation(p, z, tick):
    actual = z['actual']
    check(actual['attempt'] == p['attempt'] and type(actual['version']) is int
          and actual['version'] == 2 and _stamp(actual['at']) and actual['at'] < tick,
          'missing or inapplicable first observation')
    base = {'1100': {'q1', 'q2', 'q3'}, '0011': {'q4', 'q5'}}
    candidates = base.get(_bits(actual['values']))
    check(candidates, 'unknown measured relation pattern')
    copy = z['copy']
    if (copy is not None and _stamp(copy['at']) and copy['at'] < tick
            and copy.get('attempt') == p['attempt'] and type(copy.get('version')) is int
            and copy['version'] == 2 and copy.get('page') == actual['page']
            and _wire(copy.get('base')) == _wire(actual['value'])):
        changes = {'0100': {'q1'}, '0001': {'q2'}, '1100': {'q3'},
                   '0000': {'q2', 'q3', 'q4'}, '0011': {'q5'}}
        candidates &= changes.get(_bits(copy['bits']), set())
    check(candidates, 'inconsistent measured comparison and copy')
    return candidates


def _answers(pair, i, z):
    p = pair[i]
    tick = z['receipt']
    check(_stamp(tick), 'invalid cutoff')
    candidates = _operation(p, z, tick)
    first = None if p['tied'] else p['queue'][0]
    mandatory = first if p['fixed'] else None
    accepted = _receipt(p, tick)
    changed = _change(p, tick)
    allocation = _pool(pair, i, tick)
    votes = Counter(x for x in (accepted, changed, allocation) if x is not None)
    quorum = next((unit for unit, count in votes.items() if count >= 2), None)
    assignments = dict(receipt=accepted, first=first, mandatory=mandatory,
                       change=changed, pool=allocation, quorum=quorum,
                       fused=mandatory if mandatory is not None else allocation)
    expected = {}
    for arm, who in assignments.items():
        phases = candidates | {'q0'} if who is None else (
            {'q0'} if who == p['destination'] else candidates)
        expected[arm] = dict(phases=sorted(phases),
                             reason='uncertain' if who is None else 'matched',
                             automatic_defender_action_authorized=False)
    return expected


def verify(pair, updates):
    """Raise ValueError on a mismatch. Ledger provenance and timing are checked separately."""
    check(len(pair) == len(updates) == 2, 'expected a pair of tasks')
    for p in pair:
        check(_names(p['attempt']) and _names(p['accounts']) and len(p['accounts']) == 3
              and p['eligible'] == p['accounts'][:2] == pair[0]['eligible']
              and _names(p['queue']) and set(p['queue']) == set(p['eligible'])
              and p['destination'] in p['eligible'] and type(p['size']) is int
              and p['size'] > 0 and type(p['fixed']) is bool and type(p['tied']) is bool,
              'invalid task pair')
    check(pair[0]['attempt'] != pair[1]['attempt'], 'repeated attempt in pair')
    for i, z in enumerate(updates):
        expected = _answers(pair, i, z)
        check(_wire(expected) == _wire(z['answers']), f'answer mismatch on task {i}')
