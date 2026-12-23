"""Laboratory comparison on one current, scope-bound inventory response."""
from uuid import UUID

from reservation import monitor
from reservation.sink import check
from contrast26 import run as baseline


def shortage(entries, target):
    """No-reference input. Unknown need or malformed statement never implies nonroutine."""
    check(type(entries) is list and len(entries) == 6)
    table = {}
    for entry in entries:
        check(type(entry) is list and len(entry) == 4)
        key, minimum, step, change = entry
        check(type(key) is str and UUID(key).version == 4 and UUID(key).hex == key)
        check(all(type(n) is int for n in (minimum, step, change)))
        check(minimum > 0 and 0 <= step <= 2 and (change > 0 if step < 2 else change < 0))
        values = table.setdefault(key, [minimum])
        check(values[0] == minimum and len(values) == step+1)
        values.append(change)
    check(len(table)==2 and target in table)
    check(all(len(v)==4 and sum(v[1:])>=0 for v in table.values()))
    short = [key for key,v in table.items() if sum(v[1:]) < v[0]]
    return short[0] if len(short)==1 else None


def view(order, first, receipt):
    raw = receipt['reply']
    data = dict(raw['answer'])
    ledger = data.pop('ledger', False)
    stripped = dict(receipt, reply=dict(raw, answer=data))
    policy, seed, records = baseline.view(order, first, stripped)
    return policy, seed, records, ledger


def estimate(who, window, tick):
    policy, seed, records, ledger = window
    if policy in ('static', 'phase', 'observable'):
        return baseline.estimate(who, window[:3], tick)
    check(policy in ('ledger_phase', 'ledger_direct'))
    original = 'phase' if policy=='ledger_phase' else 'observable'
    try:
        # Validate time, transaction and binding BEFORE comparing inventory values.
        state, _, _, _ = monitor.check_inputs(who, records, tick)
        if ledger is None:
            reason = 'fallback'
        else:
            target = records[1]['reply']['answer']['target']
            short = shortage(ledger, target)
            if state == 'conflict' or short is None:
                short = None
                reason = 'conflict' if state == 'conflict' else 'ambiguous'
            else:
                reason = 'needed' if short == target else 'elsewhere'
            order = records[0]
            updated = dict(order, reply=dict(order['reply'], answer=dict(grant=short)))
            records = [updated, *records[1:]]
        answer = baseline.estimate(who, (original, seed, records), tick)
        return dict(answer, policy=policy, evidence=reason)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return dict(valid=False, phases=list(monitor.PHASES), mechanism=None,
                    dependency=None, reason='invalid', facts=None, selected='a0',
                    policy=policy, evidence='invalid')


action = baseline.action
