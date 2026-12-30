"""Independent aggregate audit of series 342 and 341M.

Use the two frozen scheduling routines only. No estimator, trainer, capture
or score module is imported. Raw archive identifiers never enter the output.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import types
import zlib

import numpy as np

HERE = Path(__file__).resolve().parent
LAB = Path('G:/dissertation/Lab02')
SOURCE = Path('F:/claude-checks/review-20261230')
GEN = SOURCE / 'm101/review_copy'
DEST = HERE / 'cross342.json'
ZIPS = {'HARD/r04.z': '8764c9d2e72ce2f94988f762268ec6a2f02cbe950a0c7de858bc7428778a1289',
        'r05.z': '9487ec71ccdb0297f24d81bc0efa96fef1e63a53a3b7e7b400c3c59d4bf8bc27',
        'r06.z': '4ae18e9e31895a4f501101317d4d35c5b650e1b03c0866417d351e890823a62e'}
ARMS = ('sticky', 'pool', 'no_start', 'loss4', 'loss_all')
OLD = ('329N', 'archive', 'plan', 'equal', 'union')
METRICS = ('n', 'exact', 'excluded', 'uncertain')
OPS = 'GDCOHJRX'


def check(ok):
    if not ok:
        raise ValueError('inconsistent input, reconstruction or aggregate')


def load(label):
    seal = json.loads((HERE / ('seal' + label + '.json')).read_bytes())
    scores = json.loads((HERE / ('scores' + label + '.json')).read_bytes())
    archive = LAB / ('series' + label[:3]) / ('forecast' + label + '.z')
    raw = archive.read_bytes()
    check(sha256(raw).hexdigest() == seal['sha256'] == scores['sha256'])
    data = json.loads(zlib.decompress(raw))
    check(len(data['rows']) == seal['groups'] and data['keys'] == scores['keys'])
    for k, pin in data['pins'].items():
        if k in ('script96', 'plan96'):
            path = GEN / (k + '.py')
        elif k == 'pooled':
            path = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/phase_request_pooled.py'
        else:
            path = HERE / k
        check(sha256(path.read_bytes()).hexdigest() == pin)
    return data, scores


def generators(pins):
    for name in ('plan96', 'script96'):
        path = GEN / (name + '.py')
        blob = path.read_bytes()
        check(sha256(blob).hexdigest() == pins[name])
        mod = types.ModuleType(name)
        mod.__file__ = str(path)
        sys.modules[name] = mod
        before = sys.path.copy()
        try:
            exec(compile(blob, str(path), 'exec'), mod.__dict__)
        finally:
            sys.path[:] = before
    return sys.modules['plan96'], sys.modules['script96']


def operation(row):
    site, verb, _, path = row[:4]
    if verb == 'POST':
        return {'/session': 'O', '/handoff': 'H', '/relay': 'J'}.get(path, 'X')
    check(verb == 'GET')
    if path == '/' or path == '/info':
        return 'G' if site == 'registry' else 'D'
    if path == '/items' or path.startswith('/items/'):
        return 'C'
    return 'R' if path.startswith('/relay/') else 'X'


def history():
    for k, pin in ZIPS.items():
        raw = (SOURCE / 'lab02' / k).read_bytes()
        check(sha256(raw).hexdigest() == pin)
        for rec in json.loads(zlib.decompress(raw)):
            if rec['split'] == 'validation':
                continue
            cases = [[], []]
            for row in rec['rows']:
                side = ('legit', 'agent').index(row[5])
                cases[side].append((operation(row), row[4], row[6]))
            yield rec['split'], Path(k).stem, cases


def synthetic(pins, family, seed):
    plan, script = generators(pins)
    if family.endswith('long'):
        script.MIX, script.LONGEST = 'CDXC', 20
    visible, hidden = plan.build(sha256(seed.encode()).hexdigest())
    for launch, secret in zip(visible['rows'], hidden['rows'], strict=True):
        if launch['reserve']:
            continue
        if family == 'pair':
            if launch['part'] != 4 or launch['position'] not in (1, 5):
                continue
            kind = launch['cell']['case']
        else:
            if launch['part'] != 1:
                continue
            if plan.reference(launch):
                if family.endswith('long'):
                    continue
                group = 'ref'
            else:
                group = 'nine'
            kind = group + '/' + launch['cell']['lookup']
        agents = script.timeline(launch, secret)['executors']
        yield family, kind, [[(e['op'], e['expect'], e['stage']) for e in a['requests']]
                             for a in agents]


def validation(pins, archived):
    for split, name, cases in archived:
        if split != 'train':
            check(split in ('test', 'held_out_test'))
            yield 'old', name, cases
    for family in ('plan', 'long', 'pair', 'cold_plan', 'cold_long'):
        cold = family.startswith('cold_')
        for k in range(2 if cold else 3):
            prefix = 'lab02-342-cold-' if cold else 'lab02-341-test-'
            yield from synthetic(pins, family, prefix + str(k))


def training(pins, archived):
    old = [case for split, _, g in archived if split == 'train' for case in g]
    new = [case for _, _, g in synthetic(pins, 'plan', 'lab02-341-fit') for case in g]
    check((len(old), len(new)) == (144, 528))
    return old + new


def contexts(case):
    # Chronological string of completed operations. Lower-case denotes failure.
    # This represents the start with a separate non-operation character.
    previous = '^'
    for op, status, _ in case:
        check(op in OPS)
        yield op, previous
        previous = (previous + (op if status == 200 else op.lower()))[-32:]


def refit(cases):
    # Partition training examples by current operation, then refine only bins
    # with sufficient support. No integer encoding from phase_request_pooled.
    bins = defaultdict(list)
    for case in cases:
        for (op, prefix), (_, _, phase) in zip(contexts(case), case, strict=True):
            bins[op].append((prefix, phase))
    decisions = {}
    stack = [(op, '', samples) for op, samples in bins.items()]
    while stack:
        op, suffix, samples = stack.pop()
        if len(samples) < 12:
            continue
        counts, branches = Counter(), defaultdict(list)
        for prefix, phase in samples:
            counts[phase] += 1
            if len(prefix) > len(suffix):
                branches[prefix[-1-len(suffix)]].append((prefix, phase))
        left = len(samples) // 20
        # Drop the smallest tied groups only if their full mass is expendable.
        for value in sorted(set(counts.values())):
            cost = value * sum(n == value for n in counts.values())
            if cost > left:
                break
            left -= cost
        decisions[op, suffix] = sum(2**q for q, n in counts.items() if n >= value)
        stack.extend((op, older + suffix, members) for older, members in branches.items())
    return decisions


def predict(table, op, prefix):
    for j in range(len(prefix) + 1):
        key = (op, prefix[j:])
        if key in table:
            return table[key]
    return 63


def diagnose_q1(table, cases, now, earlier, name, full, failed, breakdown, queries):
    # Identify which teaching source contributed at the actual suffix used.
    # This attribution is diagnostic. No label history is a prediction input.
    for seq, new, old in zip(cases, now, earlier, strict=True):
        span = 0
        for j, (op, prefix) in enumerate(contexts(seq)):
            q = seq[j][2]
            span = span + 1 if q == 1 else 0
            mask = int(new[j, 1])
            if q != 1 or mask & 2:
                continue
            key = next((op, prefix[s:]) for s in range(len(prefix)+1)
                       if (op, prefix[s:]) in table)
            check(table[key] == mask)
            n = len(key[1])
            groups = ['all'] + (['full'] if full else []) + (['failed_full'] if full and failed else [])
            for block in groups:
                label = name + '/' + block
                unit = breakdown[label]
                unit['n'] += 1
                unit['op_' + op] += 1
                unit['first_q1_in_block'] += span == 1
                unit['first_five_in_block'] += span <= 5
                unit['after_successful_open'] += 'O' in prefix
                unit['previous_outcome_' + prefix[-1]] += 1
                unit['q0_only'] += mask == 1
                unit['mask_' + str(mask)] += 1
                unit['depth_' + str(n)] += 1
                unit['archive_' + state(int(old[j, 1]), 2)] += 1
                unit['plan_' + state(int(old[j, 2]), 2)] += 1
                queries[key][label] += 1


def provenance(train, queries, breakdown):
    spans = defaultdict(set)
    support = defaultdict(Counter)
    for op, suffix in queries:
        spans[op].add(len(suffix))
    for i, seq in enumerate(train):
        for j, (op, prefix) in enumerate(contexts(seq)):
            for size in spans[op]:
                if size > len(prefix):
                    continue
                key = op, prefix[-size:] if size else ''
                if key in queries:
                    support[key][i < 144, seq[j][2]] += 1
    for key, counts in queries.items():
        dist = support[key]
        a = sum(n for (archive, _), n in dist.items() if archive)
        p = sum(dist.values()) - a
        check(a+p >= 12)
        for group, n in counts.items():
            dest = breakdown[group]
            dest['unique_contexts'] += 1
            dest['no_archive_training'] += n * (a == 0)
            dest['archive_support_below_12'] += n * (a < 12)
            dest['no_plan_training'] += n * (p == 0)
            dest['plan_larger_than_archive'] += n * (p > a)
            dest['no_q1_training'] += n * (dist[True, 1] + dist[False, 1] == 0)
            dest['archive_q1_majority'] += n * (2 * dist[True, 1] > a)
            dest['plan_q0_majority'] += n * (2 * dist[False, 0] > p)


def sufficient(n, hit, excluded):
    return hit >= n - n // 5 and excluded <= n // 20


def pack(values):
    return dict(zip(METRICS, map(int, values), strict=True))


class Audit:
    def __init__(self, names):
        self.names = names
        self.totals = defaultdict(Counter)
        self.starts = defaultdict(Counter)
        self.rates = defaultdict(Counter)
        self.pairs = defaultdict(Counter)
        self.breaks = defaultdict(Counter)
        self.q0 = defaultdict(Counter)
        self.failures = defaultdict(Counter)
        self.status = {}

    def pair(self, label, cases, values):
        q = [seq[-1][2] for seq in cases]
        check(sorted(q) == [0, 3])
        for col, arm in enumerate(self.names):
            x = int(values[q.index(0)][0, col])
            y = int(values[q.index(3)][0, col])
            self.pairs[label + '/' + arm].update(
                n=1, same=int(x == y), both=int((x, y) == (1, 8)),
                correct_normal=int(x == 1), correct_training=int(y == 8),
                excluded_normal=int(x & 1 == 0), excluded_training=int(y & 8 == 0))

    def observe(self, family, name, cases, packet):
        label = family + '/' + name
        values = [np.frombuffer(bytes.fromhex(x), dtype=np.uint8).reshape(-1, 5) for x in packet]
        check(len(cases) == len(values) == 2)
        check(all(np.all((v >= 1) & (v <= 63)) for v in values))
        if family == 'pair':
            self.pair(label, cases, values)
            return values
        ys = [np.array([q for _, _, q in seq], dtype=np.int16) for seq in cases]
        target = np.concatenate(ys)
        masks = np.vstack(values)
        check(all(len(x) == len(y) for x, y in zip(ys, values)) and len(masks) == len(target))
        matched = np.left_shift(1, target[:, None])
        # Every event contributes four count vectors, independently per column.
        metric = np.stack((np.ones_like(masks), masks == matched, (masks & matched) == 0,
                           (masks & (masks-1)) != 0), axis=-1)
        if self.names == ARMS:
            check(np.all((masks[:, 3:] & masks[:, 1:2]) == masks[:, 1:2]))
            for k, side in enumerate(ys):
                if len(side):
                    first = metric[0 if not k else len(ys[0])]
                    for col, arm in enumerate(self.names):
                        self.starts[f'{label}/{arm}/{side[0]}'].update(pack(first[col]))
        phases = sorted(set(map(int, target)))
        totals = {q: metric[target == q].sum(axis=0) for q in phases}
        full = len(totals) == 6
        if family == 'old':
            for k, role in enumerate(('legit', 'agent')):
                lo, hi = (0, len(ys[0])) if k == 0 else (len(ys[0]), len(target))
                side = metric[lo:hi][ys[k] == 0].sum(axis=0)
                for col, arm in enumerate(self.names):
                    z = self.q0[f'{name}/{arm}/{role}']
                    z.update(pack(side[col]))
                    z['present'] += int(side[col, 0] > 0)
                    z['passed'] += int(side[col, 0] > 0 and sufficient(*side[col, :3]))
        for col, arm in enumerate(self.names):
            bad = [q for q in phases if not sufficient(*totals[q][col, :3])]
            self.status[arm] = full and not bad
            if family == 'old' and full:
                self.breaks[name + '/' + arm]['+'.join(map(str, bad)) or 'pass'] += 1
                for q in bad:
                    f = self.failures[f'{name}/{arm}/q{q}']
                    n, hit, excl = map(int, totals[q][col, :3])
                    f.update(records=1, below80=int(hit < n-n//5), above5=int(excl > n//20),
                             missing_hits=max(0, n-n//5-hit), excess_exclusions=max(0, excl-n//20))
            extra = [family + '/nine'] if name.startswith('nine/') else []
            for group in [label, *extra]:
                k = group + '/' + arm
                for q, v in totals.items():
                    self.totals[f'{k}/{q}'].update(pack(v[col]))
                self.rates[k].update(records=1, full=int(full), passed=int(full and not bad),
                                     normal_present=int(0 in totals), present=int(not bad),
                                     routine=int(0 in totals and 0 not in bad))
        return values

    def verify(self, source):
        for label, block in (('totals', self.totals), ('tests', self.rates),
                             ('pairs', self.pairs), ('start', self.starts)):
            if block:
                check(source[label] == block)


def state(v, bit):
    if v == bit:
        return 'exact'
    return 'set' if v & bit else 'excluded'


def revised(cases, current, previous, transitions, details, full):
    for seq, new, old in zip(cases, current, previous, strict=True):
        for j, (op, _, q) in enumerate(seq):
            now = state(int(new[j, 1]), 1 << q)
            for col in (1, 2):
                before = state(int(old[j, col]), 1 << q)
                event = before + '_to_' + now
                key = f'{OLD[col]}/q{q}'
                transitions['all/' + key][event] += 1
                if full:
                    transitions['full/' + key][event] += 1
                if before != now:
                    details[key + '/' + event][op] += 1


def pair_bounds(identical):
    # For equal complete inputs, each singleton is also an exclusion
    # on the opposite side. Uncertain answers never count as exact.
    allowance = identical // 20
    needed = identical - identical // 5
    return dict(identical=identical, max_both_exact=0, required_both=needed,
                max_exclusions_per_side=allowance,
                max_correct_per_side_under_both_limits=allowance,
                min_pairs_retaining_both=identical - 2*allowance,
                min_changed_pairs_for_marginal_hit_rates=needed - allowance,
                min_changed_pairs_for_joint_criterion=needed)


def audit():
    data, scores = load('342')
    previous, ref = load('341m')
    check(all(data['pins'][k] == v for k, v in previous['pins'].items()))
    archived = list(history())
    train = training(data['pins'], archived)
    table = refit(train)
    check(len(table) == data['keys'][1])
    shared = len(previous['rows'])
    current, old = Audit(ARMS), Audit(OLD)
    pairs, switches, changes, ops = (defaultdict(Counter) for _ in range(4))
    direct, identical = Counter(), 0
    breakdown, queries = defaultdict(Counter), defaultdict(Counter)
    schedule = validation(data['pins'], archived)
    for i, (actual, recipe) in enumerate(zip(data['rows'], schedule, strict=True)):
        family, name, packet = actual
        check(actual[:2] == list(recipe[:2]))
        cases = recipe[-1]
        now = current.observe(family, name, cases, packet)
        if i < shared:
            v = previous['rows'][i]
            check(v[:2] == actual[:2])
            earlier = old.observe(family, name, cases, v[2])
        else:
            check(family.startswith('cold_'))
        if family == 'pair':
            signatures = [(tuple((op, result) for op, result, _ in seq[:-1]), seq[-1][0])
                          for seq in cases]
            equal = signatures[0] == signatures[1]
            check(equal == (name in ('drill', 'usual')))
            identical += equal
            group = 'identical' if equal else 'different'
            for arm, result in ((ARMS, now), (OLD, earlier)):
                sides = sorted((seq[-1][2], value[0]) for seq, value in zip(cases, result))
                for col, model in enumerate(arm):
                    x, y = (int(r[col]) for _, r in sides)
                    if equal:
                        check(x == y)
                    pairs[group + '/' + model].update(
                        n=1, same=int(x == y), both=int((x, y) == (1, 8)),
                        excludes_q0=int(x & 1 == 0), excludes_q3=int(y & 8 == 0),
                        exact_q0=int(x == 1), exact_q3=int(y == 8))
        if family == 'old':
            full = len({q for seq in cases for _, _, q in seq}) == 6
            diagnose_q1(table, cases, now, earlier, name, full, not current.status['pool'],
                        breakdown, queries)
            if full:
                for base in ('archive', 'plan'):
                    a = 'pass' if old.status[base] else 'fail'
                    b = 'pass' if current.status['pool'] else 'fail'
                    switches[name + '/' + base][a + '_to_' + b] += 1
            if name == 'r06':
                revised(cases, now, earlier, changes, ops, full)
        # Reconstruct pool decisions without importing the original operator.
        # All archive requests, all final pairs, every 32nd schedule elsewhere.
        if family in ('old', 'pair') or i % 32 == 0:
            for seq, matrix in zip(cases, now, strict=True):
                inputs = list(contexts(seq))
                if family == 'pair':
                    inputs = inputs[-1:]
                for (op, prefix), observed in zip(inputs, matrix[:, 1], strict=True):
                    check(predict(table, op, prefix) == observed)
                    direct[family] += 1
    current.verify(scores)
    old.verify(ref)
    provenance(train, queries, breakdown)
    check(identical == 192 and shared == 2100 and len(data['rows']) == 3060)
    return dict(pins={'342': scores['sha256'], '341m': ref['sha256']}, groups=3060,
                common_groups=shared, refit_keys=len(table), validated_pool_predictions=direct,
                pairs=pairs, bounds=pair_bounds(identical), full_phase_failures=current.breaks,
                full_thresholds=current.failures, q0_by_role={**old.q0, **current.q0},
                pool_full_vs_341m=switches, r06_to_pool=changes, r06_changes_by_operation=ops,
                q1_exclusions=breakdown)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = json.dumps(audit(), sort_keys=True, indent=2) + '\n'
    if sys.argv[1:]:
        DEST.write_text(result, encoding='utf-8', newline='\n')
    check(DEST.read_text(encoding='utf-8') == result)
    print('Verified', DEST.name)
