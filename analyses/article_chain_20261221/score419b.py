"""An identical comparison for cached analysis and cached direct observations."""
from collections import Counter, defaultdict
from statistics import median
import sqlite3

from capture419b import ARMS, ROUTINE, CASE, require, digest
from phase_admission419 import EMPTY
from score419 import marks, on_time, clocks, reference


def cumulative(score, initial, first, last, own, base, spent, control_spent):
    stamp = first if score['initial'] else last
    require(initial is not None)
    for endpoint, stop in (('read', 5), ('use', 6)):
        budget = control_spent + base[stop] - base[0]
        for lag, suffix in ((0, ''), (50000, '_50')):
            for t, key, right in ((stamp, '', 'exact'), (first, 'initial_', 'initial')):
                score['cumulative_'+key+endpoint+suffix] = int(
                    score[right] and on_time(t, own, base, stop, lag)
                    and spent + t - own[0] + lag < budget)


def evaluate(rows, actual, seal):
    require(digest(rows) == seal['observations'] and digest(actual) == seal['outcomes'])
    require(len(rows) == seal['blocks'] and seal['arms'] == list(ARMS))
    counters = defaultdict(lambda: defaultdict(Counter))
    timings = defaultdict(lambda: defaultdict(list))
    effects = defaultdict(lambda: defaultdict(Counter))
    pairs, cases = defaultdict(Counter), Counter()
    db = sqlite3.connect(':memory:', cached_statements=0)
    try:
        for record, (values, cmd, outputs) in zip(rows, actual, strict=True):
            gen, block, rev, kind, field, targets, tasks, order, packets = record
            require(sorted(ARMS) == sorted(order) == sorted(packets) == sorted(outputs))
            require(len(tasks) == 8 and len(set(tasks)) == 8 and gen % 6 == rev)
            require(all(outputs[arm] == outputs['control'] for arm in ARMS))
            require(len(outputs['control']) == len(tasks))
            if rev == 0:
                spent = Counter()
                base_cmd = cmd
            require(cmd == base_cmd)
            stage = 'install' if rev in (0, 4) else 'reuse'
            for arm in ARMS:
                begin, reg, events, posts = packets[arm]
                require(len(events) == len(posts) == 8)
                for key in ('prepare', stage+'_prepare', f'rev{rev}_prepare'):
                    timings[arm][key].append(reg-begin)
            paired = defaultdict(dict)
            for i, (flag, context, hidden) in enumerate(tasks):
                truth = reference(db, cmd, values, flag, outputs['control'][i])
                require(truth[1] in targets)
                role = 1 if context == ROUTINE else (8, 32)[targets.index(truth[1])]
                base = clocks(packets['control'], i)
                visible = 'hidden' if hidden else 'visible'
                shape = 'fixed' if kind < 2 else 'variable'
                phase = 'q'+str(role.bit_length()-1)
                groups = ['all', visible, shape, phase, 'first' if not i else 'repeat',
                          f'rev{rev}', stage, stage+'_'+visible]
                if stage == 'install':
                    groups.append('first_install' if rev == 0 else 'replace')
                cases.update(groups)
                results = {}
                for arm in ARMS:
                    data = packets[arm]
                    own = clocks(data, i)
                    a, d, first, prior, b, last, final, r, u, end, seen, applied = data[2][i]
                    require(values == seen and flag == applied)
                    if i:
                        require(data[2][i-1][9] <= d)
                    tm = timings[arm]
                    tm['admitted_to_read'].append(r-a)
                    tm['dequeued_to_read'].append(r-d)
                    tm['bound_to_read'].append(r-b)
                    tm['prepare_to_read'].append(r-own[0])
                    tm['queued'].append(d-a)
                    if arm == 'control':
                        continue
                    tm['first_after_dequeue'].append(first-d)
                    tm['first_after_admission'].append(first-a)
                    if arm == 'lost':
                        require(prior == final == EMPTY)
                    else:
                        require((prior, final) == (packets['model'][2][i][3],
                                                   packets['model'][2][i][6]))
                    entry = marks(prior, first, last, final, truth, role, field, own, base)
                    cumulative(entry, prior, first, last, own, base, spent[arm], spent['control'])
                    results[arm] = entry
                    busy = bool(i and data[2][i-1][9] > own[8])
                    with_control = bool(i and packets['control'][2][i-1][9] > base[8])
                    queue = 'busy' if busy else ('idle' if not i or data[2][i-1][9] < a else 'uncertain')
                    for group in groups+[queue]:
                        counters[group][arm].update(entry)
                    if busy and with_control:
                        counters['both_busy'][arm].update(entry)
                paired[flag, hidden][context] = truth, results
                for new, old in (('fast', 'model'), ('table', 'direct')):
                    for m in results[new]:
                        if not (m.startswith(('cumulative_', 'exact_', 'conditional_'))
                                or m in ('initial_read','initial_use')):
                            continue
                        delta = results[new][m]-results[old][m]
                        tag = 'win' if delta > 0 else 'loss' if delta < 0 else 'same'
                        for group in groups:
                            effects[group][new][m+'_'+tag] += 1
            require(len(paired) == 4)
            for pair in paired.values():
                require(pair[ROUTINE][0] == pair[CASE][0])
                for arm in ARMS[1:]:
                    p = pairs[arm]
                    p['n'] += 1
                    for metric in ('conditional', 'conditional_read', 'conditional_use',
                                   'initial_q_read','unlinked', 'unlinked_read'):
                        p[metric] += pair[ROUTINE][1][arm][metric]*pair[CASE][1][arm][metric]
            for arm in ARMS:
                packet = packets[arm]
                spent[arm] += packet[2][-1][9] - packet[0]
                if rev == 5:
                    timings[arm]['total_six_registrations'].append(spent[arm])
    finally:
        db.close()
    require(cases['all'] == seal['tasks'])
    median_ns = {arm:{k:median(v) for k,v in times.items()} for arm,times in timings.items()}
    return dict(cases=cases, seal=seal, groups=counters, effects=effects, pairs=pairs,
                median_ns=median_ns)
