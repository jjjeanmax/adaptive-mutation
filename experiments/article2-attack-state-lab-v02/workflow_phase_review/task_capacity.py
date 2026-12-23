"""Passive two-job attribution under slot restrictions. No ground truth input."""
from itertools import permutations

ARMS = ('local', 'receipts', 'slots', 'single_fault', 'bounded')
AGE = 250_000_000


def _identifier(x):
    return type(x) is str and bool(x.strip())


def _list(x, n):
    return type(x) is list and len(x) == n


def _valid(row, key):
    return (type(row) is dict and _list(row.get('attempt'), 7)
            and all(type(a) is str and a == b for a, b in zip(row['attempt'], key))
            and type(row.get('revision')) is int and row['revision'] == 2)


def _votes(keys, units, ledger, receipts):
    possible = set(permutations(units))
    if _list(ledger, 2):
        for k, row in zip(keys, ledger):
            if not _valid(row, k):
                break
            allowed = row.get('allowed')
            if not (type(allowed) is list and 1 <= len(allowed) <= 2
                    and all(_identifier(u) and u in units for u in allowed)
                    and len(set(allowed)) == len(allowed)):
                break
        else:
            legal = {p for p in possible if all(
                u in row['allowed'] for u, row in zip(p, ledger))}
            if not legal:
                return None
            possible = legal
    votes = [None, None]
    if _list(receipts, 2):
        for i, (k, row) in enumerate(zip(keys, receipts)):
            if (_valid(row, k) and _identifier(row.get('unit'))
                    and row['unit'] in units):
                votes[i] = row['unit']
    return possible, votes


def beneficiaries(keys, units, ledger, receipts, lane, *, stamp, tick):
    """Sets of possible beneficiaries, or None for an invalid frame.

    Caller checks the scope and lifetime again on use. A slot has capacity one.
    This is not valid for incomplete groups, shared slots or more than two jobs.
    """
    if not (_list(keys, 2) and all(_list(k, 7) and all(map(_identifier, k)) for k in keys)
            and keys[0][:3] == keys[1][:3] and keys[0][3] != keys[1][3]
            and _list(units, 2) and all(map(_identifier, units)) and units[0] != units[1]
            and type(lane) is int and lane in (0, 1)
            and type(stamp) is int and type(tick) is int and 0 <= stamp < tick
            and tick - stamp < AGE):
        return None
    data = _votes(keys, units, ledger, receipts)
    if data is None:
        return None
    allowed, votes = data
    result = {arm: set() for arm in ARMS}
    for p in permutations(units):
        mismatch = [s is not None and s != u for s, u in zip(votes, p)]
        tests = (not mismatch[lane], not any(mismatch), p in allowed,
                 sum(mismatch) + (p not in allowed) <= 1,
                 not any(mismatch) or p in allowed)
        for arm, ok in zip(ARMS, tests):
            if ok:
                result[arm].add(p[lane])
    return {arm: frozenset(values or units) for arm, values in result.items()}
