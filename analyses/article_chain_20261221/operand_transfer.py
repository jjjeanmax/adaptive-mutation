"""Transfer a distribution learned only from DEPENDENCY probes to OPERAND.

The inputs in the control series are the original one-mask decisions. No
control re-execution, reference or block identifier enters the forecast.
This is a diagnostic reconstruction, with no measured probability latency.
"""
import argparse
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial'
TRAIN = '57a706f6c95eac5acb58c348fa5aa8bfc4a30d0fd97ecfe08ec73893aa319fd1'
TEST = 'f88dcd679f4f813c7fcfad0f2b455f281df16fa077a63cb599e419b15e0dd5d6'
TRAIN_PLAN = 'f8ac402c2ef1c10f44c1f573a447729a8ecdce53'
TEST_PLAN = 'ce75b53a990645ebcc160c56cffcf141298c426c'
BLOCKS = ('clear', 'mistake', 'shared', 'collision', 'both', 'shift')
ROLES = ('q0', 'q3', 'q5')
POSITIONS = tuple(product(range(81 * len(BLOCKS)), range(4)))
# Recorded before viewing OPERAND. Rows are masks 0,1,2,3. Columns follow ROLES.
COUNTS = ((469, 108, 108), (94, 432, 0), (85, 0, 432), (0, 108, 108))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(x):
    return [x.numerator, x.denominator]


def parse(raw):
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items), 'duplicate JSON field')
        return obj
    return json.loads(raw, object_pairs_hook=unique)


def pinned(path, pin):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == pin, 'changed ' + path.name)
    return data


def inputs(suite, pin, plan):
    root = ROOT / ('eve_' + suite + '_measured')
    index = parse(pinned(root / 'index.json', pin))

    def raw(name):
        return pinned(root / name, index[name])

    public = parse(raw('public.json'))
    frozen = parse(raw('frozen.json'))
    require(public['plan'] == plan and public['truth_sha256'] == index['truth.jsonl']
            and frozen['pins']['predictions'] == index['predictions.jsonl'], 'seal mismatch')

    def read_rows(name):
        result = {}
        for line in raw(name + '.jsonl').splitlines():
            row = parse(line)
            key = row['index'], row['slot']
            require(all(type(x) is int for x in key) and key not in result, 'invalid position')
            result[key] = row
        require(result.keys() == set(POSITIONS), 'missing or unexpected operation')
        return result
    return read_rows, frozen['frozen_ns']


def labels(read):
    rows = read('truth')
    require(all(set(r) == {'index', 'slot', 'phase'} for r in rows.values()), 'truth fields')
    result = {key: ROLES.index(row['phase']) for key, row in rows.items()}
    for offset in range(0, len(BLOCKS)*81, 81):
        groups = [tuple(result[i, j] for j in range(4)) for i in range(offset, offset+81)]
        require(Counter(groups) == Counter(product(range(3), repeat=4)), 'role balance')
    return result


def fit():
    read, _ = inputs('dependency', TRAIN, TRAIN_PLAN)
    truth = labels(read)
    hist = [Counter() for _ in range(4)]
    for pos, probe in read('probe').items():
        base, key, value = (probe[k] for k in ('base', 'probe_key', 'probe_value'))
        mask = int(key != base) + 2 * int(value != base)
        require(base in ([77, 21], [84, 21], [77, 22], [84, 22]) and
                key == [91 if mask & 1 else base[0], base[1]] and
                value == [base[0], 23 if mask & 2 else base[1]], 'invalid paired replacement')
        hist[mask][truth[pos]] += 1
    counts = tuple(tuple(h[i] for i in range(3)) for h in hist)
    require(counts == COUNTS, 'unexpected training frequencies')
    rates = tuple(tuple(Fraction(k, sum(row)) for k in row) for row in counts)
    require(len(set(map(sum, zip(*counts)))) == 1, 'expected a tie in overall training frequencies')
    winners = [tuple(i for i, x in enumerate(p) if x == max(p)) for p in rates]
    rules = {
        'empirical': rates,
        'uniform': ((Fraction(1, 3),) * 3,) * 4,
        'global_mode_first': ((Fraction(1), Fraction(0), Fraction(0)),) * 4,
        'mode_first': [tuple(Fraction(i == w[0]) for i in range(3)) for w in winners],
        'mode_split': [tuple(Fraction(i in w, len(w)) for i in range(3)) for w in winners],
    }
    return rules, winners


def predict(read, frozen, rules):
    predictions = {}
    seen = set()
    for (i, j), row in read('predictions').items():
        masks = row['masks']
        require(type(masks) is list and len(masks) == 1 and type(masks[0]) is int
                and masks[0] in range(4), 'control requires one observed mask')
        require(row['version'] == j//2+1 and row['operation'] not in seen and
                row['start_ns'] < row['tick_ns'] <= row['issued_ns'] <= row['received_ns'] < frozen,
                'incorrect identity or unsealed control prediction')
        seen.add(row['operation'])
        mask = masks[0]
        predictions[i, j] = mask, {name: table[mask] for name, table in rules.items()}
    return predictions


def score(points, rules, winners):
    n = len(points)
    errors = [[0]*3 for _ in range(3)]
    by_mask = [[0]*3 for _ in range(4)]
    brier = dict.fromkeys(rules, Fraction())
    tied, compatible = 0, 0
    for (mask, forecasts), label in points:
        by_mask[mask][label] += 1
        errors[label][winners[mask][0]] += 1
        tied += len(winners[mask]) > 1
        compatible += label in winners[mask]
        for name, p in forecasts.items():
            brier[name] += sum((x - int(i == label))**2 for i, x in enumerate(p))
    calibration = {}
    reliability = Fraction()
    q0_gap = Fraction()
    upper = 0
    first = 0
    for mask, counts in enumerate(by_mask):
        size = sum(counts)
        if not size:
            continue
        p = rules['empirical'][mask]
        observed = [Fraction(x, size) for x in counts]
        diff = observed[0] - p[0]
        q0_gap += size * abs(diff)
        reliability += size * sum((a-b)**2 for a, b in zip(observed, p))
        good = counts[winners[mask][0]]
        first += good
        upper += max(counts)
        calibration[str(mask)] = dict(
            n=size, labels=counts, q0_expected=exact(p[0]), q0_observed=exact(observed[0]),
            q0_observed_minus_expected=exact(diff), mode_first_errors=size-good,
            empirical_max_correct=max(counts))
    require(first == sum(errors[k][k] for k in range(3)) and first <= upper and
            brier['mode_first'] == 2*(n-first) and brier['uniform'] == Fraction(2*n, 3),
            'inconsistent counts or Brier')
    return dict(n=n, calibration=calibration, mode_first_confusion_true_by_predicted=errors,
                global_mode_first_correct=sum(errors[0]), global_mode_first_errors=n-sum(errors[0]),
                mode_first_errors_by_role=[sum(row)-row[i] for i, row in enumerate(errors)],
                mode_first_correct=first, mode_first_errors=n-first, mode_tied=tied,
                truth_among_mode_candidates=compatible, empirical_max_correct=upper,
                brier={k: exact(v/n) for k, v in brier.items()},
                empirical_multiclass_reliability=exact(reliability/n),
                empirical_q0_mean_absolute_calibration_gap=exact(q0_gap/n))


def report():
    rules, winners = fit()
    read, frozen = inputs('operand', TEST, TEST_PLAN)
    predictions = predict(read, frozen, rules)
    truth = labels(read)
    points = [(predictions[pos], truth[pos]) for pos in POSITIONS]
    def describe(m):
        return dict(counts=COUNTS[m], probability=[exact(x) for x in rules['empirical'][m]],
                    modes=[ROLES[k] for k in winners[m]], first=ROLES[winners[m][0]])
    return dict(
        training_index=TRAIN, control_index=TEST, role_order=ROLES,
        scope='Synthetic transfer only. Reconstructed probabilities, no measured timing. '
              'No control labels, block or control probes in the forecasts.',
        scoring='Fractions are [numerator, denominator]. Multiclass Brier is the mean sum of three '
                'squared errors. Mode-first chooses the first tied role. Mode-split divides mass '
                'among all maximizers. Reliability uses exact probability groups. Empirical maxima '
                'use labels retrospectively and apply only to deterministic functions of the mask '
                'on the stated sample; block-specific maxima are not pooled.',
        global_training_counts=list(map(sum, zip(*COUNTS))),
        global_mode_tie='All three roles tie. Choosing the first always assigns q0. '
                        'Dividing mass among all global winners is identical to uniform.',
        by_training_mask={str(m): describe(m) for m in range(4)},
        overall=score(points, rules, winners),
        by_block={name: score(points[b*324:(b+1)*324], rules, winners)
                  for b, name in enumerate(BLOCKS)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    text = json.dumps(report(), indent=2, sort_keys=True)
    if args.verify:
        require(text == json.dumps(parse((HERE/'operand_transfer.json').read_bytes()),
                                   indent=2, sort_keys=True), 'transfer audit differs')
        print('OK 1944 training and 1944 control operations, five fixed probability rules')
    else:
        print(text)
