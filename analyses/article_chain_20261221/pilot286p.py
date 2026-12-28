"""Passive recency check at the recipient of a frozen pilot132 answer.

One trusted, previously bound snapshot/answer pair. This guard never changes
the observation window, infers a role or extends the initial deadline.
"""
import pilot132 as pilot

ALL = tuple(range(6))


def at_use(snapshot, reply, elapsed_ns, *, last_tick_only=False):
    """Preserve the frozen label only if no later event awaits evaluation.

    elapsed_ns must include the complete elapsed time to actual use.
    Zero is suitable for the offline, at-snapshot diagnostic only.
    All time comparisons below are on integer ticks of the snapshot clock.
    """
    pilot.check(type(last_tick_only) is bool and type(reply) is dict
                and set(reply) == {'session', 'until_ns', 'tasks'}
                and pilot.alias(reply['session']) and type(reply['until_ns']) is int
                and type(reply['tasks']) is list and len(reply['tasks']) == 2)
    for row in reply['tasks']:
        pilot.check(type(row) is dict and set(row) ==
                    {'task', 'request_ns', 'possible', 'reason', 'label'}
                    and pilot.alias(row['task']) and type(row['request_ns']) is int
                    and type(row['reason']) is str and type(row['possible']) is list
                    and all(type(q) is int and q in ALL for q in row['possible']))
        if row['reason'] in ('immediate', 'refreshed'):
            pilot.check(len(row['possible']) == 1
                        and row['label'] == ('quiet' if row['possible'] == [0] else 'active'))
        else:
            pilot.check(row['label'] is None and tuple(row['possible']) == ALL)
    info = pilot.at_use(snapshot, reply, elapsed_ns)
    rows = {r['task']: r for r in reply['tasks']}
    boundary = snapshot['until_ns'] // pilot.STEP * pilot.STEP
    results = {}
    for task in snapshot['tasks']:
        key = task['task']
        row = rows[key]
        old = info[key]
        use = old['label'] is not None
        cut = row['request_ns'] + pilot.STEP * int(row['reason'] == 'refreshed')
        pilot.check(cut <= boundary)
        threshold = boundary if last_tick_only else cut
        later = any(e['received_ns'] >= threshold for e in task['events'])
        changed = use and later
        results[key] = dict(label=None if changed else old['label'],
                            reason='new_observation' if changed else old['reason'],
                            possible=tuple(row['possible']) if use and not changed else ALL,
                            age_bound_ns=old['age_bound_ns'], withheld=changed)
    return results
