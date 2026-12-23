"""Passive paired exercise. Counts are [correct singleton, excluded, unresolved].

Every row is one operation. Two tasks share each envelope and elapsed clock.
Only the optional direct service query has its own per-operation round trip.
"""
from collections import Counter

from policy40 import AGE, PHASES, OLD, EXTRA, MODES


RULES = ('direct', 'blind', 'confirmed')
STAGES = ('sent', 'received', 'applied')
CLOCKS = ('initial_issue', 'initial_receipt', 'initial_age', 'issue', 'receipt', 'age')


def _validate(rows):
    if not rows or len(rows) % 4:
        raise ValueError('incomplete paired session')
    for start in range(0, len(rows), 4):
        pairs = rows[start:start+4]
        a, b, c, d = [r['key'] for r in pairs]
        if (any(len(k) != 5 for k in (a, b, c, d)) or a[:2] != b[:2] or a[2] == b[2]
                or a[:3] != c[:3] or b[:3] != d[:3] or len({a[3], b[3], c[3], d[3]}) != 4
                or [a[4], b[4], c[4], d[4]] != ['1', '1', '2', '2']
                or len({r['mode'] for r in pairs}) != 1):
            raise ValueError('misaligned task versions')
    for r in rows:
        if r['q'] not in PHASES or r['mode'] not in MODES:
            raise ValueError('unknown phase or condition')
        if any(type(r[k]) is not bool for k in ('query', 'sent_query', 'same')):
            raise ValueError('invalid query or operation flag')
        if r['sent_query']:
            if not r['query'] or type(r['latency']) is not int or r['latency'] < 0:
                raise ValueError('unmatched service exchange')
        elif r['latency'] is not None:
            raise ValueError('latency without actual request')
        stamps = [r[k] for k in CLOCKS]
        if any(type(n) is not int or n < 0 for n in stamps) or sorted(stamps) != stamps:
            raise ValueError('invalid elapsed times')
        for stage in STAGES:
            for rule in RULES:
                roles = r[stage][rule]
                if (not isinstance(roles, list) or not roles or len(set(roles)) != len(roles)
                        or not set(roles).issubset(PHASES)):
                    raise ValueError('invalid candidate set')


def quantiles(values):
    """Integer nearest ranks, including for even-length medians. Units are ns."""
    data = sorted(values)
    n = len(data)
    result = {'n': n, 'max': data[-1] if n else None}
    for p in (50, 95, 99):
        result['p'+str(p)] = data[(n*p-1)//100] if n else None
    return result


def _timing(rows):
    result = {k:dict(quantiles(r[k] for r in rows), late=sum(r[k] >= AGE for r in rows))
              for k in CLOCKS}
    result['latency'] = quantiles(r['latency'] for r in rows if r['sent_query'])
    # An unqueried operation can still wait for a sibling's query.
    added = {'all': [], 'own': [], 'peer_only': [], 'neither': []}
    for i, r in enumerate(rows):
        extra = r['age'] - r['initial_age']
        added['all'].append(extra)
        group = 'own' if r['sent_query'] else 'peer_only' if rows[i ^ 1]['sent_query'] else 'neither'
        added[group].append(extra)
    result['added'] = {name:quantiles(seq) for name,seq in added.items()}
    return result


def _queries(rows):
    return dict(requested=sum(r['query'] for r in rows), sent=sum(r['sent_query'] for r in rows),
                skipped=sum(r['query'] and not r['sent_query'] for r in rows),
                late_after_query=sum(r['sent_query'] and r['age'] >= AGE for r in rows))


def _outcome(q, roles):
    # Each stage already contains the expiry handling for that rule.
    return 0 if roles == [q] else 1 if q not in roles else 2


def _counts(rows, rule, stage, modes):
    outcomes = {'same':[0,0,0], 'different':[0,0,0]}
    for r in rows:
        q, mode, roles = r['q'], r['mode'], r[stage][rule]
        index = _outcome(q, roles)
        operation = 'same' if r['same'] else 'different'
        for label in ('total', q, mode, mode+'_'+q, operation, operation+'_'+q):
            outcomes.setdefault(label, [0,0,0])[index] += 1
    passed = {k for k,(c,e,u) in outcomes.items() if c+e+u and 5*c >= 4*(c+e+u) and 20*e <= c+e+u}
    phases = [q for q in PHASES if q in passed]
    conditions = [m for m in modes if all(m+'_'+q in passed for q in PHASES)]
    return dict(counts=outcomes, passed_phases=phases, passed_modes=conditions,
                passed=len(phases)==len(PHASES) and len(conditions)==len(modes))


def _paired(rows, baseline):
    """Same operation at two actual consumer cuts. Rows/columns use C,E,U order."""
    counts = {}
    for r in rows:
        before = _outcome(r['q'], r['applied'][baseline])
        after = _outcome(r['q'], r['applied']['confirmed'])
        for label in ('total', r['mode'], 'same' if r['same'] else 'different'):
            if label not in counts:
                counts[label] = [[0,0,0] for _ in range(3)]
            counts[label][before][after] += 1
    return counts


def _transitions(rows, rule):
    clock = 'age' if rule == 'confirmed' else 'initial_age'
    changes = Counter(all=0, confirmed=0, nonzero=0, both=0)
    by_mode, by_pair, delays = {}, {}, []
    for i,a in enumerate(rows):
        if i % 4 >= 2:
            continue
        b = rows[i+2]
        if a['q'] == b['q']:
            continue
        hit = all(r['applied'][rule] == [r['q']] and r[clock] < AGE for r in (a,b))
        changes['all'] += 1
        changes['confirmed'] += hit
        if 'q0' not in (a['q'], b['q']):
            changes['nonzero'] += 1
            changes['both'] += hit
            if hit:
                delays.append(b[clock])
            for table, key in ((by_mode, a['mode']), (by_pair, a['q']+'->'+b['q'])):
                pair = table.setdefault(key, [0,0])
                pair[0] += hit
                pair[1] += 1
    return dict(changes=dict(changes), by_mode=by_mode, by_pair=by_pair,
                passed=bool(changes['nonzero'] and 5*changes['both'] >= 4*changes['nonzero']),
                max_delay_ns=max(delays, default=None))


def _group(rows, modes):
    selected = [r for r in rows if r['mode'] in modes]
    queries = _queries(selected)
    queries['by_mode'] = {m:_queries([r for r in selected if r['mode']==m]) for m in modes}
    report = dict(operations=len(selected), sessions=len(selected)//4, timing=_timing(selected),
                  queries=queries, paired={rule:_paired(selected,rule) for rule in ('direct','blind')})
    for rule in RULES:
        result = {stage:_counts(selected,rule,stage,modes) for stage in STAGES}
        result['transitions'] = _transitions(selected, rule)
        result['passed'] = result['applied']['passed'] and result['transitions']['passed']
        report[rule] = result
    return report


def summary(rows):
    """Use after archive verification, which separately checks the scheduled grid."""
    _validate(rows)
    return {name:_group(rows,modes) for name,modes in [('old', OLD), ('extra', EXTRA), ('full', MODES)]}
