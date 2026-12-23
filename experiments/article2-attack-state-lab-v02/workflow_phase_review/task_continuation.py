"""Passive diagnostic for the predeclared two-list experiment with identical reads.

The caller supplies a trusted local receipt time for each record. History is
a persistence hypothesis only. No path authorizes an intervention.
"""

ARMS = ('request', 'route', 'registry', 'history', 'last', 'versioned', 'strict')
ALL = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def names(seq, size):
    return (type(seq) is list and len(seq) == size and
            all(type(x) is str and x.strip() for x in seq) and len(set(seq)) == size)


def observed(p):
    require(type(p) is dict and set(p) == {'attempt', 'accounts', 'request', 'cut', 'events'})
    a, ids, cut, req = p['attempt'], p['accounts'], p['cut'], p['request']
    require(names(a, 7) and names(ids, 3) and type(cut) is int and cut >= 0)
    require(type(req) is dict and set(req) == {'read', 'destination'} and
            req['read'] == 'page' and req['destination'] in ids and type(p['events']) is list)
    index = {k: {} for k in ('budget', 'route', 'notice', 'previous')}
    for row in p['events']:
        require(type(row) is dict and type(row['received']) is int and row['received'] >= 0)
        if row['received'] >= cut or row['attempt'] != a:
            continue
        require(set(row) == {'attempt', 'received', 'source', 'version', 'value'})
        src, rev, value = row['source'], row['version'], row['value']
        require(src in index and type(rev) is int and rev >= 1)
        if src in ('budget', 'route'):
            require(names(value, 2) and set(value) <= set(ids))
            value = frozenset(value)
        elif src == 'notice':
            require(value is None)
        else:
            require(rev == 1 and type(value) is list and len(value) == 5 and
                    all(type(x) is int and x in (0, 1) for x in value) and sum(value) == 1)
            value = ALL[1 + value.index(1)]
        index[src].setdefault(rev, set()).add(value)
    return index


def eligible(index, arm):
    """Return possible destinations or None for an incomplete/conflicting cut."""
    if arm in ('request', 'history'):
        return None
    sources = ('route',) if arm == 'route' else ('route', 'budget')
    if arm in ('versioned', 'strict'):
        sources += ('notice',)
    if any(not index[s] or any(len(c) != 1 for c in index[s].values()) for s in sources):
        return None
    if 'notice' in sources:
        last = max(index['notice'])
        if any(len(index[s]) != last or max(index[s]) != last for s in sources):
            return None
    targets = [next(iter(index[s][max(index[s])])) for s in sources if s != 'notice']
    return frozenset.intersection(*targets) or None


def predict(payload, arm, *, exercise=False):
    result = dict(phases=list(ALL), reason='outside_exercise', automatic_defender_action_authorized=False)
    if exercise is not True:
        return result
    try:
        require(arm in ARMS)
        index = observed(payload)
        dest = payload['request']['destination']
        group = eligible(index, arm)
        last = index['previous'].get(1, set())
        repeat = arm in ('history', 'last', 'versioned') and len(last) == 1
        phases = []
        if group is None or dest in group:
            phases.append('q0')
        if group is None or group != {dest}:
            phases.extend(sorted(last) if repeat else ALL[1:])
        result.update(phases=phases, reason=('unresolved' if group is None else
                      'multiple' if len(group) > 1 else 'intersection'),
                      uses_previous=repeat and phases != ['q0'])
    except (ValueError, KeyError, TypeError, IndexError):
        result['reason'] = 'invalid'
    return result
