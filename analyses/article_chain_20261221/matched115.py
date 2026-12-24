"""Paired holder diagnostics with separate reference clocks and deadlines."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matched114 as matching
import external105 as ex


BUDGETS = ('event', 'request')


def comparison(answer, reference):
    if type(reference) is not int:
        return reference
    if answer == ex.UNKNOWN:
        return 'uncertain'
    return 'correct' if answer == reference else 'wrong'


def deadline(arrival, start, early_end, late_end):
    if arrival is None:
        return 'missing'
    lo, hi = arrival
    if hi <= start + ex.LIMIT and hi < early_end:
        return 'on_time'
    if lo <= start + ex.LIMIT and lo < late_end:
        return 'clock_boundary'
    return 'late'


def inspect(side, mode, ref, calls, times):
    ids, event, request = side
    key = ids, mode, request
    cut = request * ex.STEP
    q, early, late = ref.at_cut(cut)
    ex.require(type(q) is int and matching.phase_at_operation(ref, event, request) == q,
               'unbound event')
    answer = calls[key][1][1]
    arrival = times.get(key)
    actual = ref.at_receipt(*arrival) if arrival else 'missing'
    if arrival is None:
        continuity = 'missing'
    elif arrival[1] < early:
        continuity = 'same'
        ex.require(actual == q, 'inconsistent receipt reference')
    elif arrival[0] >= ref.end:
        continuity = 'beyond'
    elif arrival[0] >= late:
        continuity = 'interrupted'
    else:
        continuity = 'boundary'
    out = dict(cut=comparison(answer, q), receipt=comparison(answer, actual),
               receipt_phase=str(actual), continuity=continuity)
    # Timeliness of the original decision requires its uninterrupted interval.
    # A correct new phase at receipt after a change cannot rescue that decision.
    for name, start in zip(BUDGETS, (event, cut)):
        out[name] = deadline(arrival, start, early, late)
    return out


def bundle():
    def side():
        return {key: Counter() for key in ('cut', 'receipt', 'receipt_phase',
                                           'continuity', *BUDGETS)}
    return dict(pairs=0, routine=side(), incident=side(),
                cut=Counter(), receipt=Counter(), either_wrong_cut=0,
                either_wrong_receipt=0, both_correct_cut=0, both_correct_receipt=0,
                both_continuous=0, **{name: Counter(both_on_time=0, clock_boundary=0,
                                                   late=0, missing=0, not_both_correct_cut=0)
                                      for name in BUDGETS})


def account(group, left, right):
    group['pairs'] += 1
    for name, row in (('routine', left), ('incident', right)):
        for field, value in row.items():
            group[name][field][value] += 1
    for moment in ('cut', 'receipt'):
        u, v = left[moment], right[moment]
        group[moment][u + '/' + v] += 1
        group['either_wrong_' + moment] += int('wrong' in (u, v))
        group['both_correct_' + moment] += int(u == v == 'correct')
    group['both_continuous'] += int(left['continuity'] == right['continuity'] == 'same')
    for budget in BUDGETS:
        values = (left[budget], right[budget])
        if left['cut'] != 'correct' or right['cut'] != 'correct':
            status = 'not_both_correct_cut'
        elif 'missing' in values:
            status = 'missing'
        elif 'late' in values:
            status = 'late'
        elif 'clock_boundary' in values:
            status = 'clock_boundary'
        else:
            status = 'both_on_time'
        group[budget][status] += 1


def eligibility(left, right, meta, origin, clock, observer):
    for side, expected in ((left, 'routine'), (right, 'autonomous_incident')):
        item, _ = meta[side[0]]
        if ex._candidate(item, origin, clock, observer) != expected:
            return 'unverified'
    a = matching.phase_at_operation(meta[left[0]][1], *left[1:])
    b = matching.phase_at_operation(meta[right[0]][1], *right[1:])
    if a != 0:
        return 'routine_' + str(a)
    if type(b) is not int or b == 0:
        return 'incident_' + str(b)
    return b


def score(plan_bytes, pin, answers, sealed, labels, labels_pin, receipts, receipts_pin,
          pairing, roster_pin):
    plan, counts = ex.decode_plan(plan_bytes, pin)
    pairs, unused = matching.roster(pairing, roster_pin, pin, labels_pin, counts)
    origin, meta = ex._labels(plan, labels, labels_pin, pin, counts)
    _, calls = ex._predictions(plan, counts, pin, answers, sealed)
    clock, observer, times = ex._delivery(plan, receipts, receipts_pin, pin, sealed, calls)
    modes = ex.CONTRACTS[plan['version']]
    excluded, included = Counter(), Counter()
    planned = Counter(case for case, _, _ in pairs)
    results = {m: dict(total=bundle(), phases=[bundle() for _ in range(6)]) for m in modes}
    groups = {m: defaultdict(Counter) for m in modes}
    for case, left, right in pairs:
        phase = eligibility(left, right, meta, origin, clock, observer)
        if type(phase) is not int:
            excluded[phase] += 1
            continue
        included[case] += 1
        for mode in modes:
            u, v = (inspect(side, mode, meta[side[0]][1], calls, times)
                    for side in (left, right))
            for group in (results[mode]['total'], results[mode]['phases'][phase]):
                account(group, u, v)
            g = groups[mode][case]
            for moment in ('cut', 'receipt'):
                g[moment] += int('wrong' in (u[moment], v[moment]))
            for name in BUDGETS:
                g[name] += int(u['cut'] == v['cut'] == 'correct'
                               and u[name] == v[name] == 'on_time')
    n = sum(included.values())
    ex.require(n + sum(excluded.values()) == len(pairs), 'missing pair')
    for mode, target in results.items():
        total, by_case = target['total'], groups[mode]
        ex.require(total['pairs'] == sum(x['pairs'] for x in target['phases']) == n,
                   'phase totals')
        for field in ('cut', 'receipt', *BUDGETS):
            ex.require(sum(total[field].values()) == n, 'incomplete pairs')
        for moment in ('cut', 'receipt'):
            target['cases_with_wrong_' + moment] = sum(g[moment] > 0 for g in by_case.values())
        for name in BUDGETS:
            ex.require(total[name]['both_on_time'] == sum(g[name] for g in by_case.values()),
                       'case totals')
            target[name] = dict(
                cases_all_eligible_timely=sum(g[name] == included[c] for c, g in by_case.items()),
                cases_all_planned_timely=sum(g[name] == planned[c] for c, g in by_case.items()))
        ex.require(total['event']['both_on_time'] <= total['request']['both_on_time']
                   <= min(total['both_continuous'], total['both_correct_cut'],
                          total['both_correct_receipt']), 'inconsistent success totals')
    return dict(version='paired_diagnostic115/1', status='descriptive_only',
                origin=origin, clock=clock, planned=len(pairs), unused_tasks=unused,
                excluded=excluded, eligible=n, cases=len(included), planned_cases=len(planned),
                cases_with_exclusions=sum(included[c] < count for c, count in planned.items()),
                models=results, inputs=dict(plan=pin, answers=sealed, labels=labels_pin,
                                           receipts=receipts_pin, matched=roster_pin))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    names = ('plan', 'answers', 'labels', 'receipts', 'matched')
    for name in names:
        cli.add_argument(name, type=Path)
        cli.add_argument(name + '_sha256')
    args = cli.parse_args()
    inputs = []
    for name in names:
        inputs.extend((getattr(args, name).read_bytes(), getattr(args, name + '_sha256')))
    print(ex.pack(score(*inputs)).decode('ascii'))
