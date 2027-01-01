"""Post-hoc audit of q2 errors in 444D. No fitting on the scored rows.

The original projected lines are reconstructed only for the comparison with
444D. The separate two-line enumeration reads all server registrations and
return marks in order without using statuses, attribution labels or times
from later registrations. Only aggregate counts leave memory.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require

VIEWS = ('full', 'all_hidden')
METHODS = ('support', 'mode', 'cut', 'entire', 'server')


def prefixes(events, returns):
    """At registration, consider all currently idle lines, before any response."""
    updates = [(t, op, None) for t, op in events]
    updates.extend((t, None, lane) for lane, seq in enumerate(returns) for t in seq)
    updates.sort(key=lambda r: r[0])
    require(all(x[0] < y[0] for x, y in zip(updates, updates[1:])))
    states = {((), (), None, None)}
    for t, op, lane in updates:
        following = set()
        if lane is None:
            histories = (set(), set())
            for a, b, x, y in states:
                if x is None:
                    histories[0].add(a)
                    following.add((a, b, op, y))
                if y is None:
                    histories[1].add(b)
                    following.add((a, b, x, op))
            yield t, histories
        else:
            for a, b, x, y in states:
                if lane == 0 and x is not None:
                    following.add((a[-2:]+(x,), b, None, y))
                if lane == 1 and y is not None:
                    following.add((a, b[-2:]+(y,), x, None))
        require(following)
        states = following


def rows(train):
    for name, _, row, rec in c.inputs(train):
        events = sorted((e['received_s'], c.operation(e)) for e in c.calls(row).values())
        times = [t for t, _ in events]
        returns = [sorted(x['time_s'] for x in row['clients'] if x['actor'] == role
                          and x['time_s'] < row['observation_end_s']) for role in c.ref.ACTORS]
        options = dict(prefixes(events, returns))
        for lane, role in enumerate(c.ref.ACTORS):
            assigned = {}
            stamps = returns[lane]
            last_q = None
            for r in rec['rows']:
                if r[5] != role:
                    continue
                t = r[7]
                op = c.a.operation(r)
                done = bisect_right(stamps, t)
                require(done not in assigned and options[t][lane])
                prior, slots = [], []
                for j in range(max(0, done-3), done):
                    prior.append(assigned.get(j))
                    if j in assigned:
                        slots.append((assigned[j][0],))
                    else:
                        left = bisect_right(times, stamps[j-1]) if j else 0
                        right = bisect_right(times, stamps[j])
                        require(left < right and stamps[j] < t)
                        slots.append(tuple(sorted({o for _, o in events[left:right]})))
                known = frozenset(options[t][lane])
                both = frozenset.union(known, options[t][1-lane])
                yield (name, tuple(prior), tuple(slots), op, known, both,
                       bool(options[t][1-lane]), r[6], last_q)
                assigned[done] = (op, r[4])
                last_q = r[6]


def projections(h):
    for item in h:
        if item is None:
            yield (None,)
        else:
            yield (None, (item[0], None), item)


def label(h):
    return ''.join(v[0] if v else '?' for v in h)


def masks(counts):
    n = counts.total()
    if not n:
        return (63,)*3
    return (sum(1 << q for q in counts),
            1 << max(range(6), key=counts.__getitem__),
            sum(1 << q for q, x in counts.items() if 20*x >= n))


def signature(counts):
    return ','.join(str(counts[i]) for i in range(6))


def fit():
    projected, complete, sources = (defaultdict(Counter) for _ in range(3))
    components = defaultdict(Counter)
    totals = Counter()
    for name, h, _, op, known, both, _, q, _ in rows(True):
        require(name in ('r04', 'r05'))
        totals['training'] += 1
        totals['partial_training'] += None in h
        for key in product(*projections(h)):
            projected[key, op][q] += 1
            if None not in h:
                complete[key, op][q] += 1
            if all(not item or item[1] is None for item in key):
                components[label(key)+'>'+op][label(h)+'_q'+str(q)] += 1
        sources['bound', known, op][q] += 1
        sources['union', both, op][q] += 1
    return projected, complete, sources, totals, components


def evaluate(h, slots, op, projected, complete, hidden):
    key = tuple((v[0], None) if v and hidden else v for v in h)
    counts = projected.get((key, op), Counter())
    whole = complete.get((key, op), Counter())
    variants = [(v,) if v else tuple((candidate, None) for candidate in slot)
                for v, slot in zip(key, slots, strict=True)]
    server = Counter()
    unsupported = 0
    for choice in product(*variants):
        support = complete.get((choice, op), Counter())
        server.update(support)
        unsupported += not support
    answers = (*masks(counts), masks(whole)[0], masks(server)[0])
    return answers, counts, unsupported


def classify(support):
    if not support:
        return 'unseen'
    if not support[2]:
        return 'no_q2'
    return 'q2_only' if len(support) == 1 else 'mixed'


def audit():
    ref = json.loads((HERE/'results444d.json').read_bytes())
    projected, complete, sources, totals, components = fit()
    require(all(ref['seal']['checks'][k] == v for k, v in totals.items()))
    scores = defaultdict(Counter)
    counts = defaultdict(Counter)
    support = {}
    examples = defaultdict(Counter)
    conflicts = defaultdict(Counter)
    damage = Counter()
    lost = Counter()
    server = defaultdict(Counter)
    mixed = {}
    separated = defaultdict(Counter)
    for name, h, slots, op, known, both, open_line, q, previous in rows(False):
        totals['control'] += 1
        examples['bound', known, op][q] += 1
        examples['union', both, op][q] += 1
        if None not in h:
            continue
        totals['gap'] += 1
        code = label(h)+'>'+op
        examples['projected', code][q] += 1
        examples['projected_bound', code, known][q] += 1
        examples['projected_union', code, both][q] += 1
        if q != 2:
            continue
        totals['gap_q2'] += 1
        for view in VIEWS:
            answers, tally, absent = evaluate(h, slots, op, projected, complete, view == 'all_hidden')
            for source in (name, 'total'):
                on = scores[source+'/'+view]
                on['n'] += 1
                for method, answer in zip(METHODS, answers, strict=True):
                    on[method+'_H'] += answer == 4
                    on[method+'_E'] += (answer & 4) == 0
            stored = support.setdefault(code, {}).setdefault(view, signature(tally))
            require(stored == signature(tally))
            counts[code][view+'_support'] += answers[0] == 4
            counts[code][view+'_cut_exclusions'] += (answers[2] & 4) == 0
            counts[code][view+'_server_H'] += answers[-1] == 4
            if view == 'full':
                continue
            counts[code]['n'] += 1
            group = 'cut_excluded' if not answers[2] & 4 else 'cut_retained'
            row = server[group]
            row['n'] += 1
            row['other_line_possible'] += open_line
            row['first_position_absent'] += h[0] is None
            row['first_after_other_label'] += previous is not None and previous != q
            row['from_q1'] += previous == 1
            row['server_H'] += answers[-1] == 4
            row['server_H_with_unseen_candidate'] += answers[-1] == 4 and absent > 0
            for scope, seq in (('bound', known), ('union', both)):
                key = (scope, seq, op)
                row[scope+'_'+classify(sources[key])] += 1
                training = [complete.get((tuple((o, None) for o in variant), op), Counter())
                            for variant in seq]
                phases = set().union(*(set(entry) for entry in training))
                row[scope+'_all_supported'] += all(training)
                row[scope+'_all_supported_only_q2'] += all(training) and phases == {2}
                row[scope+'_both_q0_q2'] += {0, 2} <= phases
                row[scope+'_only_q2_and_unknown'] += not all(training) and phases == {2}
                conflicts[group, scope][key] += 1
                conflicts[group, 'projected_'+scope]['projected_'+scope, code, seq] += 1
            conflicts[group, 'projected']['projected', code] += 1
            if group == 'cut_excluded':
                mixed[code] = components[code]
                lost[''.join(slots[0])] += 1
                text = code+'/'+'/'.join(sorted(''.join(v) for v in known))
                damage[text] += 1
                separated[text] = examples['projected_bound', code, known]
        require(answers[2] == answers[1])
    require(totals['control'] == 202466 and totals['gap'] == 6227)
    for key, tab in scores.items():
        src, view = key.split('/')
        old = ref['groups'][src][view]['gap_q2']
        require(old['n'] == tab['n'])
        for method in METHODS:
            idx = ref['seal']['methods'].index(method)
            for kind in ('H', 'E'):
                require(old[kind.lower()][idx] == tab[method+'_'+kind])
    overlap = {}
    for (group, scope), bucket in conflicts.items():
        tab = Counter()
        for key, n in bucket.items():
            obs = examples[key]
            tab['q2'] += n
            if obs[0]:
                tab['q2_with_q0'] += n
                tab['other_q0'] += obs[0]
                tab['pairs'] += min(n, obs[0])
            tab['q2_with_another_phase'] += n * (len(obs) > 1)
        overlap[group+'/'+scope] = tab
    return dict(sample=totals, scores=scores, histories=counts, training_q0_to_q5=support,
                first_slot=lost, feasible_at_cut_errors=damage, server=server, overlap=overlap,
                mixed_training=mixed, shared_q0={k: v[0] for k, v in separated.items()})


if __name__ == '__main__':
    require(sys.argv[1:] in (['--verify'], ['--calculate']))
    target = HERE/'q2445.json'
    result = audit()
    if sys.argv[1:] == ['--verify']:
        require(result == json.loads(target.read_bytes()))
    else:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    print(result['sample'], result['scores']['total/all_hidden'])
