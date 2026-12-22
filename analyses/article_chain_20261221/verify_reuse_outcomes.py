"""Independent audit of synthetic reuse from four primary logs, without observer imports.

Run without arguments for JSON. Add --verify to check reuse_outcomes.json.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
        / 'workflow_phase_review/change_trial/eve_reuse_measured')
INDEX = '433b032b775cf8457210a5e4946db7bb10ec9e355d1980179496302b3e8ae673'
MODES = ('separate', 'mistake', 'shared')
ROLES = (0, 3, 5)
PARTS = (1, 2, 3)
STEP = 2
SOURCE = bytes(range(192))
IDENTITY = {'session', 'task', 'version', 'operation'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def key(row):
    require(type(row['version']) is int and row['version'] in (1, 2), 'invalid version')
    return row['session'], row['task'], row['version']


def observed_change(part, grant, report, final):
    # Decode the observer's two digests without consulting the assigned role,
    # scenario or disclosed operands. Column 0 is the ID, column 1 the value.
    data = SOURCE[64*(part-1):64*part]
    fields = {}
    for row in range(4):
        for column, offset in enumerate((0, 12)):
            start = 16 * row + offset
            raw = data[start:start+4]
            fields[sha256(raw).hexdigest()] = (column, row, raw)
    prints = report['fingerprints']
    require(isinstance(prints, list) and len(prints) == 2 and prints == sorted(prints)
            and all(isinstance(s, str) and s in fields for s in prints), 'unrecognized field digest')
    operands = sorted(fields[s] for s in prints)
    require([c for c, _, _ in operands] == [0, 1], 'expected both columns')
    active, pairs = grant['active'], grant['pairs']
    changed = []
    for c, row, _ in operands:
        require(row in (pairs[0][c], pairs[1][c]), 'field outside both work orders')
        if row != pairs[active][c]:
            changed.append((3, 5)[c])
    require(len(changed) <= 1, 'both columns changed')

    # Independently disclosed operands check the fingerprints and the sum.
    raw_id, raw_value = (v for _, _, v in operands)
    require((raw_id.hex(), raw_value.hex()) == (final['identifier'], final['value']), 'operand mismatch')
    total = int.from_bytes(raw_id, 'big') + int.from_bytes(raw_value, 'big')
    require(type(final['total']) is int and final['total'] == total, 'wrong arithmetic result')
    return changed[0] if changed else 0


def audit(mode, pins, used):
    def rows(name):
        filename = name + '.jsonl'
        data = (ROOT / mode / filename).read_bytes()
        require(sha256(data).hexdigest() == pins[filename], f'changed {mode}/{filename}')
        return [json.loads(line) for line in data.splitlines()]

    def fresh(value):
        require(isinstance(value, str) and UUID4.fullmatch(value) and value not in used, 'duplicate or invalid id')
        used.add(value)

    def journal(name, extra):
        previous = -1
        for seq, row in enumerate(rows(name), 1):
            require(set(row) == IDENTITY | {'nonce', 'seq', 'local_ns'} | extra, 'wrong ' + name + ' schema')
            require(type(row['seq']) is int and row['seq'] == seq and
                    type(row['local_ns']) is int and row['local_ns'] > previous, 'invalid journal sequence')
            previous = row['local_ns']
            fresh(row['nonce'])
            yield row

    plan = rows('truth')
    roster = {}
    for job in plan:
        require(set(job) == {'session', 'tasks', 'resource', 'bits'} and job['resource'] == 'file'
                and len(job['tasks']) == 2 and len(job['bits']) == 4, 'wrong roster')
        fresh(job['session'])
        for t in job['tasks']:
            fresh(t)
        for pos, role in enumerate(job['bits']):
            require(type(role) is int and role in ROLES, 'unknown role')
            roster[job['session'], job['tasks'][pos % 2], 1 + pos // 2] = role
    require(Counter(tuple(job['bits']) for job in plan) == Counter(product(ROLES, repeat=4)),
            'incomplete factorial plan')

    grants = {}
    for row in journal('grant', {'active', 'pairs'}):
        k = key(row)
        fresh(row['operation'])
        require(k in roster and k not in grants, 'missing or repeated grant identity')
        require(k[2] == 1 or (*k[:2], 1) in grants, 'grant versions out of order')
        a, b = row['pairs']
        require(type(row['active']) is int and row['active'] in (0, 1) and len(a) == len(b) == 2
                and all(type(v) is int for v in a + b) and sorted(a + b) == [0, 1, 2, 3], 'invalid grant')
        grants[k] = row
    require(grants.keys() == roster.keys(), 'grant coverage')

    final = {}
    for row in rows('consumer_final'):
        require(set(row) == IDENTITY | {'seq', 'part', 'identifier', 'value', 'total'}, 'final schema')
        require(type(row['seq']) is int and row['seq'] not in final and type(row['part']) is int,
                'duplicate or malformed final result')
        final[row['seq']] = row
    require(set(final) == set(range(1, len(roster) * 3 + 1)), 'incomplete final log')

    evidence = defaultdict(list)
    for row in journal('consumer', {'part', 'fingerprints'}):
        k, part = key(row), row['part']
        require(k in grants and grants[k]['operation'] == row['operation'], 'foreign grant')
        require(type(part) is int and 1 <= part <= 3 and part == len(evidence[k]) + 1, 'wrong part order')
        require(k[2] == 1 or len(evidence[(*k[:2], 1)]) == 3, 'unfinished previous version')
        outcome = final[row['seq']]
        require(key(outcome) == k and outcome['operation'] == row['operation'] and outcome['part'] == part,
                'foreign result')
        change = observed_change(part, grants[k], row, outcome)
        evidence[k].append((change, tuple(row['fingerprints'])))
    require(evidence.keys() == roster.keys() and all(len(e) == 3 for e in evidence.values()),
            'incomplete consumer series')

    sample = []
    for k, role in roster.items():
        history = evidence[k]
        change, prints = history[STEP - 1]
        require(all(c == change for c, _ in history), 'column changed between parts')
        expected = (0,) if mode == 'shared' else (3, 5) if mode == 'mistake' and not role else (role,)
        require(change in expected, 'observed column conflicts with sealed role or plan')
        grant = grants[k]
        # The part number and all source bytes at step two are invariant.
        before = (tuple(map(tuple, grant['pairs'])), grant['active'])
        after = (*before, prints)
        sample.append((before, after, change, role))
    return sample


def groups(sample, position):
    counts = defaultdict(Counter)
    for row in sample:
        counts[row[position]][row[3]] += 1
    return counts


def bounds(sample, position):
    """In-sample combinatorial ceiling. Never use these counts as held-out predictions."""
    cells = list(groups(sample, position).values())
    mixed = [c for c in cells if len(c) > 1]
    correct = sum(max(c.values()) for c in cells)
    return dict(groups=len(cells), mixed_groups=len(mixed), groups_with_all_roles=sum(len(c) == 3 for c in cells),
                operations_in_mixed_groups=sum(sum(c.values()) for c in mixed),
                groups_mixing_q0_and_additional=sum(0 in c for c in mixed),
                disjoint_q0_additional_pairs=sum(min(c[0], c[3] + c[5]) for c in mixed),
                max_correct=correct, min_errors=len(sample) - correct)


def contrast(sample):
    before, after = (bounds(sample, position) for position in (0, 1))
    require(before['max_correct'] <= after['max_correct'], 'unexpected coarsening of evidence')
    return dict(operations=len(sample), before=before, after=after,
                gain_in_max_correct=after['max_correct'] - before['max_correct'])


def fit_majority(sample):
    # max() selects the first of tied values in the fixed role order.
    return [{feature: max(ROLES, key=cell.__getitem__) for feature, cell in groups(sample, i).items()}
            for i in (0, 1)]


def frozen_comparison(sample, models):
    counts = Counter(operations=len(sample))
    for before, after, _, role in sample:
        hit = []
        for feature, model, tag in zip((before, after), models, ('before', 'after')):
            hit.append(model.get(feature, 0) == role)
            counts[tag + '_correct'] += int(hit[-1])
            counts[tag + '_unseen'] += int(feature not in model)
        counts['after_only_correct'] += int(hit[1] and not hit[0])
        counts['before_only_correct'] += int(hit[0] and not hit[1])
    counts['gain_in_correct'] = counts['after_correct'] - counts['before_correct']
    return dict(counts)


def observations(sample):
    result = {}
    for y in ROLES:
        changes = Counter(change for _, _, change, role in sample if y == role)
        require(sum(changes.values()) == 108, 'role balance')
        result[f'q{y}'] = dict(operations=108, unchanged=changes[0],
                               identifier_switched=changes[3], value_switched=changes[5])
    return result


def report():
    raw = (ROOT / 'index.json').read_bytes()
    require(sha256(raw).hexdigest() == INDEX, 'index differs from seal')
    index = json.loads(raw)
    require(set(index) == set(MODES), 'unexpected modes')
    used = set()
    reference = audit('separate', index['separate'], used)
    models = fit_majority(reference)
    samples = {'separate': reference}
    for mode in ('mistake', 'shared'):
        samples[mode] = audit(mode, index[mode], used)
    pooled = [row for sample in samples.values() for row in sample]
    return {
        'index_sha256': INDEX,
        'plan': '1fae68590b7fca305576dee7e3315531c8188692',
        'scope': 'Synthetic assignment and secondary use only. No timestamps across guests, decision '
                 'latencies, attack labels or independently adjudicated outcomes.',
        'checks': 'Four logs per series: truth, grant, consumer, consumer_final. Each operation has '
                  'three pages with the same change class, matched by session, task, version, operation, '
                  'part and audit sequence. Both operands, their SHA-256 digests and their unsigned '
                  'big-endian sum are checked against the fixed source page.',
        'operations': len(pooled), 'verified_sums': 3 * len(pooled), 'verified_digests': 6 * len(pooled),
        'primary_step': STEP,
        'features': 'Before: two ordered pairs and active index. Page two and input bytes are constant. '
                    'After: add both sorted second-page fingerprints. Identifiers, mode and roles omitted.',
        'empirical': 'Descriptive maximum correct single labels is the sum of largest role counts by '
                     'feature group. A mixed group contains at least two distinct roles. Pooled groups '
                     'are constructed from scratch across all three series without a series indicator.',
        'combined': contrast(pooled),
        'by_mode': {m: contrast(s) for m, s in samples.items()},
        'observed_by_role': {m: observations(s) for m, s in samples.items()},
        'diagnostic': 'Separate majority lookup for each feature set fitted only on separate. Priority '
                      'q0, q3, q5 for ties and q0 for unseen inputs. Separate is in-sample, other modes '
                      'are evaluated with frozen maps. This is not the primary phase estimator.',
        'frozen_majority': {m: frozen_comparison(s, models) for m, s in samples.items()},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        require(json.loads((HERE / 'reuse_outcomes.json').read_bytes()) == result, 'reuse audit differs')
        print('OK: 972 operations, 2916 verified sums, 5832 digests, frozen majority transfer')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
