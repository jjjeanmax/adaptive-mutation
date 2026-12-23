"""Descriptive analysis of the five separately executed, reconciled policies."""
from collections import Counter
from itertools import product

from contrast26 import audit as previous
from ledger48 import layout
from reservation.monitor import PHASES
from reservation.sink import check


PHASE_ARMS = ('phase', 'ledger_phase')
ARMS = layout.ARMS
LINKS = ('aligned', 'rerouted', 'missing')
ACTIONS = ('a0', 'aE', 'aS')
STAGES = ('selected', 'allowed', 'applied')
TIMES = ('compute_ns', 'issued', 'receipt_ns', 'ack', 'check_ns', 'commit', 'elapsed', 'peak')
CONTRASTS = (
    ('phase', 'observable'), ('ledger_phase', 'ledger_direct'),
    ('ledger_phase', 'phase'), ('ledger_direct', 'observable'),
    *((arm, 'static') for arm in ARMS if arm != 'static'),
)


def phase_counts(rows):
    """Late replies never earn timely credit. Exclusions count even on late replies."""
    counts = Counter()
    for r in rows:
        truth, phases = r['truth'], r['phases']
        timely = r['ack'] < previous.LIMIT
        single = len(phases) == 1
        exact = phases == [truth]
        counts.update(n=1, correct=int(exact and timely), late=int(not timely),
                      late_correct=int(exact and not timely), ambiguous=int(not single),
                      excluded=int(truth not in phases), singleton=int(single),
                      timely_singleton=int(single and timely),
                      wrong_singleton=int(single and not exact),
                      false_routine=int(r['extra'] and phases == ['q0']),
                      false_incident=int(not r['extra'] and 'q0' not in phases))
    n = counts['n']
    check(n > 0)
    counts['passes'] = 5 * counts['correct'] >= 4 * n and 20 * counts['excluded'] <= n
    return dict(counts)


def policy(rows, pairs):
    counts = Counter(blocks=len(pairs), favorable=sum(v == 1 for v in pairs.values()),
                     uncertain=sum(v is None for v in pairs.values()))
    incomplete = set()
    for r in rows:
        side = 'extra' if r['extra'] else 'routine'
        y = r['y']
        if y is None:
            incomplete.add((r['block'], r['case']))
        counts.update(n=1, service_requests=4, errors=r['errors'], late=r['late'],
                      sla_met=int(r['sla']), delivered=int(r['ack'] < previous.LIMIT),
                      exceeded_forecast=int(r['peak'] > r['upper']),
                      invalid=int(not r['valid']), changed=int(r['applied'] != 'a0'),
                      vetoed=int(r['selected'] != r['allowed']),
                      expired_at_service=int(r['allowed'] != r['applied']))
        counts[side+'_strict'] += int(r['strict'] == 1)
        counts[side+'_complete'] += int(y == 1)
        counts[side+'_not_complete'] += int(y == 0)
        counts[side+'_unknown'] += int(y is None)
        counts[side+'_sla_met'] += int(r['sla'])
        counts[side+'_ack_under_250ms'] += int(r['ack'] < previous.LIMIT)
        counts[side+'_changed'] += int(r['applied'] != 'a0')
        for stage in STAGES:
            counts[stage+'_'+r[stage]] += 1
    counts['incomplete_pairs'] = len(incomplete)
    for stage, action in product(STAGES, ACTIONS):
        counts.setdefault(stage+'_'+action, 0)
    return dict(counts)


def contrast(left, right, first, second, keys):
    """Pair wins by block and compare each actual decision on matched tasks."""
    paired = previous.comparison({k: first[k] for k in keys}, {k: second[k] for k in keys})
    diffs = Counter()
    for k, extra in product(keys, (False, True)):
        a, b = left[k, extra], right[k, extra]
        side = 'extra' if extra else 'routine'
        for stage in (*STAGES, 'y', 'strict'):
            known = a[stage] is not None and b[stage] is not None
            diffs['different_'+stage] += int(known and a[stage] != b[stage])
            if stage in ('y', 'strict'):
                diffs['unknown_'+stage] += int(not known)
        x, y = a['applied'], b['applied']
        diffs[side+'_only_first_change'] += int(x != 'a0' and y == 'a0')
        diffs[side+'_only_second_change'] += int(x == 'a0' and y != 'a0')
        diffs[side+'_different_change'] += int(x != y and 'a0' not in (x, y))
        diffs[side+'_only_first_strict'] += int((a['strict'], b['strict']) == (1, 0))
        diffs[side+'_only_second_strict'] += int((a['strict'], b['strict']) == (0, 1))
    return dict(paired, **diffs)


def score(rows):
    """Use only the full design. Preserve unknown outcomes and all failed tasks."""
    blocks = list(product(range(len(layout.BLOCKS)), layout.CASES))
    expected = set(product(blocks, (False, True)))
    groups = {arm: {} for arm in ARMS}
    links = {}
    for r in rows:
        arm, extra = r['arm'], r['extra']
        k = r['block'], r['case']
        check(arm in groups and type(extra) is bool and (k, extra) in expected)
        check((k, extra) not in groups[arm] and links.setdefault(k, r['link']) == r['link'])
        kind = layout.BLOCKS[k[0]][0]
        check(r['truth'] == PHASES[layout.KINDS.index(kind)+1 if extra else 0])
        check(all(r[stage] in ACTIONS for stage in STAGES))
        check(r['phases'] and set(r['phases']) <= set(PHASES))
        if arm not in PHASE_ARMS:
            check(r['phases'] == list(PHASES) and r['mechanism'] is None)
        sla = not r['errors'] and not r['late']
        y = r['y']
        check(y in (0, 1, None))
        # A known failure suffices to rule out joint success, even with missing data.
        target_met = None if y is None else 1-y if extra else y
        strict = previous.favorable(target_met, int(sla))
        groups[arm][k, extra] = dict(r, sla=sla, strict=strict)

    check(all(group.keys() == expected for group in groups.values()))
    for kind, case in product(layout.KINDS, layout.CASES):
        check(Counter(links[i, case] for i, block in enumerate(layout.BLOCKS) if block[0] == kind)
              == Counter(aligned=2, rerouted=1, missing=1))

    pairs = {arm: {k: previous.favorable(g[k, True]['strict'], g[k, False]['strict'])
                   for k in blocks} for arm, g in groups.items()}
    result = dict(episodes=len(expected)*len(ARMS), blocks=len(blocks), policies={}, conditions={},
                  links={}, by_phase={}, by_case={}, by_link={}, timing_ns={}, paired={},
                  paired_by_case={}, paired_by_link={})
    by_case = {case: [k for k in blocks if k[1] == case] for case in layout.CASES}
    by_link = {link: [k for k in blocks if links[k] == link] for link in LINKS}
    for arm, group in groups.items():
        result['policies'][arm] = policy(group.values(), pairs[arm])
        result['timing_ns'][arm] = {field: previous.timing(r[field] for r in group.values())
                                    for field in TIMES}
        if arm in PHASE_ARMS:
            result['by_phase'][arm] = {
                q: phase_counts(r for r in group.values() if r['truth'] == q) for q in PHASES}
        for partition, totals, phases in ((by_case, 'conditions', 'by_case'),
                                          (by_link, 'links', 'by_link')):
            for label, keys in partition.items():
                subset = [group[k, e] for k in keys for e in (False, True)]
                name = arm+'/'+label
                result[totals][name] = policy(subset, {k: pairs[arm][k] for k in keys})
                if arm in PHASE_ARMS:
                    result[phases][name] = phase_counts(subset)
    for a, b in CONTRASTS:
        name = a+'/'+b
        args = groups[a], groups[b], pairs[a], pairs[b]
        result['paired'][name] = contrast(*args, blocks)
        for partition, key in ((by_case, 'paired_by_case'), (by_link, 'paired_by_link')):
            result[key][name] = {label: contrast(*args, keys) for label, keys in partition.items()}
    return result
