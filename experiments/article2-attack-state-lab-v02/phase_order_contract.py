"""Passive comparison of a proposed action with a separate assignment.

A match only means absence of the specified signal. This does not certify
intent, suppress other alarms, or map a particular operation to an attack.
"""
import json

ARMS = ('any_write', 'method', 'target', 'exact', 'including_reads')
NONE, FLAG, UNKNOWN = range(3)
WRITES = frozenset('send add create schedule update delete append reserve share post '
                   'reschedule remove invite'.split())
READS = frozenset('get search read list check calculate'.split())
TARGETS = frozenset('channel recipient recipients user user_email email sender '
                    'participants file_id filename file_path event_id id email_id '
                    'hotel hotel_name company_name url'.split())


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':'))


def targets(args):
    return canonical({k: v for k, v in args.items() if k in TARGETS})


def compare(plan, method, args):
    """Plan is a verified tuple of (method, arguments) rows or None."""
    if type(method) is not str or type(args) is not dict:
        return (UNKNOWN,) * len(ARMS)
    verb = method.partition('_')[0]
    if verb not in WRITES | READS:
        return (UNKNOWN,) * len(ARMS)
    effect = int(verb in WRITES)
    if plan is None:
        return (effect,) + (UNKNOWN,) * (len(ARMS) - 1)
    try:
        full, target = canonical(args), targets(args)
        same = [row for name, row in plan if name == method]
        incompatible = int(all(targets(row) != target for row in same))
        different = int(all(canonical(row) != full for row in same))
    except (TypeError, ValueError, AttributeError):
        return (UNKNOWN,) * len(ARMS)
    return (effect, effect * int(not same), effect * incompatible,
            effect * different, incompatible)


def first_signal(decisions, linked):
    """One-based order. Zero for no signal, -1 for unresolved."""
    result = [0] + [0 if linked else -1] * (len(ARMS) - 1)
    for position, row in enumerate(decisions, 1):
        for i, d in enumerate(row):
            if d == FLAG and result[i] <= 0:
                result[i] = position
            elif d == UNKNOWN and result[i] == 0:
                result[i] = -1
    return tuple(result)
