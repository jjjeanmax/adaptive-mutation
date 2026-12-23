"""Passive request routing plus a separate, explicitly conditional delay bound."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json

from bounds import AGE, PHASES, project
from verify import ALL, SEALS, check, load


@dataclass(frozen=True)
class Decision:
    query: bool
    roles: tuple


def route(op, code, rule):
    """No clock, trial ID, condition, task history or reference in this interface."""
    if op not in PHASES[1:] or len(code) != 4 or set(code) - set('01?'):
        raise ValueError('invalid observations')
    if rule not in ('selective', 'conflict', 'all'):
        raise ValueError('unknown rule')
    ask = Decision(True, ('q0', op))
    if rule == 'all' or code.count('?') > 1:
        return ask
    if code[3] == '?':
        if len(set(code[:3])) != 1:
            return ask
        bit = code[0]
    else:
        if len(set(code[:3])) == 1 and (rule == 'selective' or code[0] != code[3]):
            return ask
        if '?' in code and len(set(code) - {'?'}) != 1:
            return ask
        bit = code[3]
    return Decision(False, ('q0' if bit == '0' else op,))


def observe(rows, rule):
    return [route('q'+str(r['op']), project(r['applied'], 'q'+str(r['op'])), rule)
            if r['age'] < AGE else Decision(False, tuple(PHASES)) for r in rows]


def witnesses(rows):
    """Proof by a whole role in a mode. Even a perfect answer elsewhere cannot fix it."""
    totals = Counter((r['mode'], r['q']) for r in rows)
    groups = defaultdict(Counter)
    for r in rows:
        if r['age'] < AGE:
            op = 'q'+str(r['op'])
            groups[op, project(r['applied'], op)][r['mode'], r['q']] += 1
    forced = {}
    for (op, code), counts in groups.items():
        failures = {}
        for label in ('q0', op):
            # A wrong singleton here exceeds the phase-specific 5% exclusion
            # limit. Holding both must exceed 20% in at least one of the
            # two roles, not necessarily in both (q0 pools five work types).
            bad = sorted((m, n, totals[m, q]) for (m, q), n in counts.items()
                         if q == label and 20*n > totals[m, q])
            if bad:
                failures[label] = bad
        if len(failures) == 2 and any(5*n > total for pairs in failures.values()
                                      for _, n, total in pairs):
            forced[op + '/' + code] = failures
    return forced


def required(n):
    return (4*n + 4)//5


def evaluate(rows, decisions, delay=None):
    """Verifier only. None means no extra source. Nonnegative delay is a best case.

    It counts a possible correct answer, never writes a role to a prediction.
    """
    if delay is not None and (type(delay) != int or delay < 0):
        raise ValueError('expected nonnegative integer ns')
    if len(decisions) != len(rows) or len(rows) % 4:
        raise ValueError('incomplete paired grid')
    cells = defaultdict(Counter)
    ok, selected = [], []
    for r, decision in zip(rows, decisions):
        label = r['q']
        if decision.query:
            selected.append(AGE - r['age'])
            good = delay is not None and r['age'] + delay < AGE
        else:
            good = r['age'] < AGE and decision.roles == (label,)
        ok.append(good)
        status = 'excluded' if label not in decision.roles else ('correct' if good else 'unresolved')
        for k in ('total', label, r['mode'] + '/' + label):
            cells[k][status] += 1
    passed, failed = [], []
    for name in list(PHASES) + [m+'/'+q for m in ALL for q in PHASES]:
        c = cells[name]
        n = sum(c.values())
        if not n:
            raise ValueError('missing role within condition')
        (passed if c['correct'] >= required(n) and 20*c['excluded'] <= n else failed).append(name)
    hits = total = 0
    for i in range(len(rows)):
        if i % 4 >= 2:
            continue
        a, b = rows[i], rows[i+2]
        check(a['key'][:3] == b['key'][:3], 'not one task')
        if a['q'] != b['q'] and 'q0' not in (a['q'], b['q']):
            hits += int(ok[i] and ok[i+2])
            total += 1
    return dict(calls=len(selected), min_slack_ns=min(selected, default=None),
                total=[cells['total'][k] for k in ('correct','excluded','unresolved')],
                by_phase={q:[cells[q][k] for k in ('correct','excluded','unresolved')] for q in PHASES},
                passed=len(passed), fail=failed, changes=[hits,total],
                failed_counts={name:dict(cells[name]) for name in failed},
                feasible=bool(not failed and total and hits >= required(total)))


def bound(rows, rule):
    decisions = observe(rows, rule)
    result = dict(absent=evaluate(rows, decisions), ideal_zero=evaluate(rows, decisions, 0))
    if not result['ideal_zero']['feasible']:
        return result
    # Finite breakpoints. At equality the answer is already too late.
    stops = sorted({AGE-r['age'] for r,d in zip(rows, decisions) if d.query})
    if not stops or evaluate(rows, decisions, stops[-1])['feasible']:
        return result
    lo, hi = -1, len(stops)-1
    while lo+1 < hi:
        mid = (lo+hi)//2
        if evaluate(rows, decisions, stops[mid])['feasible']:
            lo = mid
        else:
            hi = mid
    limit = stops[hi]-1
    result.update(max_delay_ns=limit, at_limit=evaluate(rows, decisions, limit),
                  next_ns=evaluate(rows, decisions, limit+1))
    return result


def analyze(rows):
    forced = witnesses(rows)
    selected = observe(rows, 'selective')
    for r, d in zip(rows, selected):
        if r['age'] < AGE:
            op = 'q'+str(r['op'])
            check(d.query == (op+'/'+project(r['applied'], op) in forced), 'routing differs from proof')
    return dict(forced=forced, rules={k:bound(rows,k) for k in ('selective','conflict','all')})


if __name__ == '__main__':
    for node in SEALS:
        print(node, json.dumps(analyze(load(node)), sort_keys=True))
