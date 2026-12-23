"""Retrospective limits for a stated projection of the two published archives.

This is not a new trial or a classifier. It uses no test labels in constructing
a prefix and does not change the recorded delivery times or answer sets.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent / 'authority51'
sys.path.insert(0, str(ROOT))
import audit
from audit import require, LIMIT


def prefix_item(event):
    """Own task only, ignoring clocks, arbitrary names and numeric payloads.

    Retain the operation kind, part, and whether the only changed account
    is the currently approved one. Validate all channel equalities assumed
    constant on this two-condition subset.
    """
    data, result = event['obs'], event['result']
    doc = data['assignment']
    review, effect = result['review'], result['effect']
    require(review['doc'] == doc and review['revoked'] is False, 'unreconciled order')
    for copy in (data['pointer'], data['reread']):
        require(dict(copy, at=effect['at']) == effect, 'inconsistent operational read')
    selected = [account for account, amount in effect['effects'] if amount]
    require(len(selected) == 1 and selected[0] in doc['accounts'], 'not a single use')
    return (audit.mechanism(data['key'][3], data['work']), data['part'],
            selected[0] == doc['allowed'])


def paired(groups):
    """The conditions clean and shared_error are evaluation strata only."""
    counts = Counter()
    for prefix, rows in groups.items():
        kind, _, match = prefix[-1]
        a, b = ('q0', kind) if match else (kind, 'q0')
        matched = rows['clean', a]
        require(matched and rows == Counter({('clean', a): matched, ('shared_error', b): matched}),
                'not balanced within observed prefix')
        counts[kind] += matched
    return counts


def best_at_cap(groups, n):
    """Choosing one candidate for a whole prefix costs one exclusion
    per pair in the opposite role. Returning both costs no exclusions.
    """
    costs = defaultdict(list)
    for prefix, rows in groups.items():
        costs[prefix[-1][0]].append(sum(rows.values()) // 2)
    shared = n['q0'] // 20
    feasible = {0: 0}
    for kind, sizes in costs.items():
        # (q0 exclusions, kind exclusions) reachable for this kind.
        local = {(0, 0)}
        for size in sizes:
            local = local | {(a+size,b) for a,b in local if a+size <= shared} | {
                (a,b+size) for a,b in local if b+size <= n[kind]//20}
        merged = {}
        for spent, correct in feasible.items():
            for a,b in local:
                if spent+a <= shared:
                    merged[spent+a] = max(merged.get(spent+a, 0), correct+a+b)
        feasible = merged
    return max(feasible.values())


def mandatory(case, part):
    # Retain this implementation's policy on unavailable or invalid evidence.
    return case in ('no_order', 'no_effect') or (part == 2 and case in ('withdraw', 'stale'))


def analyse(root):
    events = audit.second.read_log(root/'events.jsonl', 'obs')
    prefixes, groups = {}, defaultdict(Counter)
    n, unavailable, late = Counter(), Counter(), Counter()
    for case, key, part, record in audit.observations(root):
        truth = record['truth']
        if truth == 'unknown':
            continue
        n[truth] += 1
        if mandatory(case, part):
            require(len(record['answers']['verified']) > 1, 'changed availability rule')
            unavailable[truth] += 1
        elif record['elapsed'] >= LIMIT:
            late[truth] += 1
        if case in ('clean', 'shared_error'):
            item = prefix_item(events[key, part])
            prefix = prefixes.pop(key, ()) + (item,)
            require(len(prefix) == part, 'prefix order')
            if part == 1:
                prefixes[key] = prefix
            groups[prefix][case, truth] += 1
    by_kind = paired(groups)
    count = sum(by_kind.values())
    require(not prefixes and count == 320 and sum(unavailable.values()) == 960, 'design')
    required = {q:(4*v+4)//5 for q,v in n.items()}
    resolved = best_at_cap(groups, n)
    free = sum(n.values()) - sum(unavailable.values()) - 2*count
    print(root.name, 'prefix groups', len(groups), 'opposite pairs', count,
          'max correct ignoring time', free+count,
          'upper bound given exclusion cap', free+resolved,
          'required', sum(required.values()))
    print('role n unavailable late_other timely_ceiling required shortfall')
    for q in sorted(n):
        best = n[q] - unavailable[q] - late[q]
        print(q, n[q], unavailable[q], late[q], best, required[q], max(0, required[q]-best))
    print('ceiling with perfect new source but same availability and timing',
          sum(n.values()) - sum(unavailable.values()) - sum(late.values()))


if __name__ == '__main__':
    for node in audit.PINS:
        analyse(ROOT/node)
