"""Passive two-task diagnostic. Source receipts are local, not producer clocks.

A registered constraint can imply a unique permitted assignment, but does not
prove it was honoured. Billing and acceptance can carry one common mistake.
No observation here can authorize a defensive action.
"""
from itertools import permutations

from .task_acceptance import Finding, number, qualify
from .task_capacity import AGE, beneficiaries
from .task_continuation import names, require
from .task_pool_usage import allocation, amendment
from .task_properties import answer, properties, support
from .task_response import COMPARISONS
from .task_source_agreement import compatible, SHARED

POOL = ('aggregate', 'exact', 'direct', 'match', 'veto', 'strict',
        'no_bill', 'no_revision', 'no_acceptance', 'revision_only', 'no_binding')
SLOTS = ('bounded', 'handed', 'source', 'missing_row', 'no_source')


def _preview(key, copy, opened, cut):
    require(number(opened) and number(cut) and number(copy['at']))
    require(opened <= copy['at'] <= cut < opened + AGE)
    require(names(key, 7) and copy['attempt'] == key)
    require(type(copy['version']) is int and copy['version'] == 2)
    require(type(copy['page']) is list and len(copy['page']) == 2)
    a, b = copy['page']
    require(key[4] == a and type(b) is str and b)
    bits = copy['bits']
    require(type(bits) is list and len(bits) == 4 and all(type(x) is bool for x in bits))
    possible = support('relations', properties(a, b, copy['base'], ('from_a_to_b',)))
    possible.intersection_update(COMPARISONS[tuple(bits)])
    require(possible)
    return possible


def _pair(keys, units, i):
    require(type(i) is int and i in (0, 1))
    require(names(units, 2) and type(keys) is list and len(keys) == 2)
    require(all(names(k, 7) for k in keys))
    require(keys[0][:3] == keys[1][:3] and keys[0][3] != keys[1][3])


def _fresh(entry, cut):
    return (type(entry) is list and len(entry) == 2 and number(entry[0]) and
            0 < cut - entry[0] < AGE and type(entry[1]) is dict)


def journal_target(keys, units, costs, entry, i, cut):
    """The transaction must match both accounts, amounts, ordered keys and revision."""
    held = Finding(None, 'unverified')
    try:
        _pair(keys, units, i)
        if not number(cut) or not _fresh(entry, cut):
            return held
        stamp, row = entry
        require(set(row) == {'entry', 'accounts', 'sizes', 'before', 'after', 'targets'})
        delta = row['entry']
        require(type(delta) is dict and set(delta) == {'attempts', 'revision', 'delta'})
        require(delta['attempts'] == keys and type(delta['revision']) is int and delta['revision'] == 2)
        require(row['accounts'] == units and row['sizes'] == costs)
        targets = row['targets']
        require(type(targets) is list and len(targets) == 2 and all(u in units for u in targets))
        for values in (costs, row['sizes'], row['before'], row['after'], delta['delta']):
            require(type(values) is list and len(values) == 2 and all(map(number, values)))
        require(min(costs) > 0 and sum(costs) <= 65536)
        spent = [sum(n for n, u in zip(costs, targets) if u == v) for v in units]
        require(spent == delta['delta'] == [x-y for x, y in zip(row['before'], row['after'])])
        return Finding(targets[i], 'committed_line', stamp + AGE)
    except (ValueError, KeyError, TypeError):
        return held


def _answers(votes, dest, kinds):
    return {r: answer(kinds | {'q0'} if not who else {'q0'} if dest == who else kinds,
                      reason='candidate_only') for r, who in votes.items()}


def charges(pair, i, entry, copy, opened, cut, *, exercise=False):
    """Use a direct journal only with the explicit two-attempt exercise profile."""
    unknown = {key: answer() for key in POOL}
    if exercise is not True:
        return unknown
    try:
        keys, costs = ([p[k] for p in pair] for k in ('attempt', 'size'))
        p = pair[i]
        units = p['eligible']
        _pair(keys, units, i)
        require(all(q['eligible'] == units and number(q['received']) and
                    q['received'] <= opened and cut - q['received'] < AGE for q in pair))
        require(p['destination'] in units and names(p['queue'], 2) and set(p['queue']) == set(units))
        require(type(p['fixed']) is bool and type(p['tied']) is bool)
        require(not (p['fixed'] and p['tied']))
        kinds = _preview(keys[i], copy, opened, cut)
        params = dict(at=cut, max_age=AGE)
        receipt = qualify(keys[i], units, p['receipts'], **params)
        rev = amendment(keys[i], p['queue'], p['change'], **params)
        net = allocation(keys[i], keys, costs, units, p['pool'], **params)
        bill = journal_target(keys, units, costs, entry, i, cut)
        absent = Finding(None, 'lost')

        def safe(a, b, c):
            return compatible(units, dict(receipt=a, charge=b, revision=c), SHARED, at=cut).unit

        match = bill.unit if bill.unit == receipt.unit else None
        votes = dict(aggregate=safe(receipt, net, rev), exact=safe(receipt, bill, rev),
                     direct=bill.unit, match=match, veto=match if rev.unit in (None, match) else None,
                     strict=match if rev.unit == match else None, no_bill=safe(receipt, absent, rev),
                     no_revision=safe(receipt, bill, absent), no_acceptance=safe(absent, bill, rev),
                     revision_only=safe(absent, absent, rev), no_binding=None)
        if p['fixed']:
            votes = dict.fromkeys(POOL, p['queue'][0])
            votes['no_binding'] = None
        return _answers(votes, p['destination'], kinds)
    except (ValueError, IndexError, KeyError, TypeError):
        return unknown


def _slot(keys, units, entry, i, cut):
    if not (type(entry) is list and len(entry) == 2 and number(entry[0])
            and 0 < cut - entry[0] < AGE):
        return None
    data = entry[1]
    if type(data) is not list or len(data) != 2:
        return None
    for key, row in zip(keys, data):
        if not (type(row) is dict and set(row) == {'attempt', 'revision', 'allowed'}
                and row['attempt'] == key and type(row['revision']) is int and row['revision'] == 2
                and type(row['allowed']) is list and len(row['allowed']) in (1, 2)
                and names(row['allowed'], len(row['allowed'])) and set(row['allowed']) <= set(units)):
            return None
    choices = {v[i] for v in permutations(units)
               if all(u in r['allowed'] for u, r in zip(v, data))}
    return next(iter(choices)) if len(choices) == 1 else None


def slots(frame, i, entry, copy, opened, cut, *, exercise=False):
    """Only for exhaustive one-to-one assignment, authentic and final revision two."""
    unknown = {key: answer() for key in SLOTS}
    if exercise is not True:
        return unknown
    try:
        keys, units, stamp = frame['keys'], frame['units'], frame['stamp']
        _pair(keys, units, i)
        require(number(stamp) and stamp <= opened and cut - stamp < AGE)
        kinds = _preview(keys[i], copy, opened, cut)
        target = frame['destination'][i]
        require(target in units)
        v = beneficiaries(keys, units, frame['ledger'], frame['receipts'], i, stamp=stamp, tick=cut)
        old = next(iter(v['bounded'])) if v and len(v['bounded']) == 1 else None
        source = _slot(keys, units, entry, i, cut)
        dropped = [entry[0], entry[1][:1]] if source else None
        votes = dict(bounded=old, handed=_slot(keys, units, [stamp, frame['ledger']], i, cut),
                     source=source, missing_row=_slot(keys, units, dropped, i, cut), no_source=None)
        return _answers(votes, target, kinds)
    except (ValueError, IndexError, KeyError, TypeError):
        return unknown
