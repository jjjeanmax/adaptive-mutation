"""Independent arithmetic for the EVE note. No reliance on the estimator or its scoring code."""
from collections import defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial'
ARMS = ('control', 'registered', 'latest', 'retry')
MODELS = ('overall', 'policy', 'policy_and_estimate')


def require(condition):
    if not condition:
        raise ValueError('inconsistent EVE evidence')


def load(folder, pin):
    raw = (folder / 'summary.json').read_bytes()
    require(sha256(raw).hexdigest() == pin)
    summary = json.loads(raw)
    records = {}
    for name, digest in summary['sha256'].items():
        data = (folder / name).read_bytes()
        require(sha256(data).hexdigest() == digest)
        records[name] = [json.loads(row) for row in data.splitlines()]
    targets = {}
    for side in ('service', 'exercise'):
        for lane in (0, 1):
            prefix = side + str(lane)
            seen = defaultdict(list)
            for receipt in records[prefix + '.jsonl']:
                seen[receipt['operation']].append(receipt['part'])
            for row in records[prefix + '_closed.jsonl']:
                op = row['operation']
                parts = seen.pop(op)
                require(row['parts'] == parts and row['complete'] is (parts == [1, 2, 3]))
                targets[op] = targets.get(op, 0) + int(row['complete'])
            require(not seen)
    frozen = records['frozen.jsonl']
    require(len(targets) == len(frozen) and set(targets) == {row['operation'] for row in frozen})
    require(set(targets.values()) <= {0, 1})
    for row, final in zip(frozen, records['raw.jsonl'], strict=True):
        require(row['operation'] == final['operation'] and row['received_ns'] < row['start_ns'] + 500000000)
        if 'predictions' in row:
            require(row['predictions'] == final['predictions'] and row['forecast_ns'] < final['use_ns'])
    return frozen, targets, summary


def features(row):
    arm = row['policy']
    choice = 'registered' if arm in ('control', 'registered') else 'latest'
    return arm, row['result'][choice]['phase']


def decompose(values):
    groups = defaultdict(list)
    for probability, target in values:
        groups[probability].append(target)
    n = len(values)
    rate = Fraction(sum(y for p, y in values), n)
    uncertainty = rate * (1 - rate)
    resolution = reliability = Fraction()
    for p, ys in groups.items():
        local = Fraction(sum(ys), len(ys))
        weight = Fraction(len(ys), n)
        resolution += weight * (local - rate) ** 2
        reliability += weight * (p - local) ** 2
    brier = sum((p - y) ** 2 for p, y in values) / n
    require(brier == uncertainty - resolution + reliability)
    return brier, resolution, reliability


def verify():
    train, labels, _ = load(LAB / 'eve_effect_measured',
                            '22cd9af72f80333b3b341e22d8a3ef33c71d4f296daa0f5acaf5266941423c00')
    test, outcomes, result = load(LAB / 'eve_forecast_measured',
                                  'c72e43fb89f740afa7cc2d4043e8cbc3f049686fa0864d3ecc087e1c4c35a9ae')
    require(len(train) == 256 and len(test) == 288 and not set(labels).intersection(outcomes))
    require({r['session'] for r in train}.isdisjoint(r['session'] for r in test))
    groups = defaultdict(list)
    for row in train:
        for i in range(3):
            groups[features(row)[:i]].append(labels[row['operation']])
    output = {}
    for block in (1, 2):
        output[block] = {}
        for arm in ('all', *ARMS):
            sample = [r for r in test if r['block'] == block and arm in ('all', r['policy'])]
            table = {}
            for i, method in enumerate(MODELS):
                pairs = []
                for row in sample:
                    key = features(row)[:i]
                    ys = groups.get(key, groups[key[:1]])
                    p = Fraction(sum(ys) + 1, len(ys) + 2)
                    require(str(p) == row['predictions'][method])
                    pairs.append((p, outcomes[row['operation']]))
                b, r, c = decompose(pairs)
                require(str(b) == result['results'][str(block)][arm][method]['brier'])
                table[method] = dict(brier=str(b), resolution=str(r), calibration_loss=str(c))
            output[block][arm] = table
    return output


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
