"""Paired sensitivity to a common failure in destination and accessed field."""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
import sys
from sources130 import HERE, PINS, METHODS, SourceBounds, check, prefix

# Both comparisons use the destination. If that field and the operation
# metadata are observed in one process, one failure can invalidate all.
ROOTS = {'order': ('assignment', 'sensor'), 'copy': ('assignment', 'sensor'),
         'fields': 'sensor', 'kind': 'sensor'}
MODELS = {'trusted_destination': METHODS['two_roots'],
          'shared_sensor': SourceBounds(ROOTS),
          'independent_kind_if_available': SourceBounds(dict(ROOTS, kind='other'))}


def views(m):
    def evaluate(**replaced):
        return next(prefix(dict(m, **replaced), MODELS))[1]
    yield 'clean', evaluate()
    for dest in range(3):
        if dest != m['receiver']:
            yield 'receiver', evaluate(receiver=dest)
            yield 'receiver_and_field', evaluate(receiver=dest, used=(0, 2, 1, 3)[m['used']])


def measure(folder):
    files = [folder / (name + '.jsonl.gz') for name in ('seen', 'truth')]
    check(tuple(sha256(f.read_bytes()).hexdigest() for f in files) == PINS, 'archives')
    summary = defaultdict(Counter)
    with gzip.open(files[0]) as x, gzip.open(files[1]) as y:
        for xx, yy in zip(x, y, strict=True):
            guesses = [list(views(m)) for m in json.loads(xx)]
            for cases, ref in zip(guesses, json.loads(yy), strict=True):
                q = 0 if ref['owner'] == ref['receiver'] else ref['handler']
                for scenario, results in cases:
                    for mode, codes in results.items():
                        row = summary[scenario + '/' + mode]
                        row['n'] += 1
                        row['size_' + str(len(codes))] += 1
                        row['excluded'] += q not in codes
                        row['excluded_q' + str(q)] += q not in codes
                        row['singleton'] += len(codes) == 1
    check(len(summary) == 9, 'missing cases')
    for key, row in summary.items():
        check(row['n'] == (12800 if key.startswith('clean/') else 25600), 'total')
        if not key.endswith('/trusted_destination'):
            check(row['excluded'] == 0, 'coverage under one shared failure')
    return dict(descriptive_only=True, timing_verified=False, independent_kind_observed=False,
                rows={k: dict(v) for k, v in sorted(summary.items())})


if __name__ == '__main__':
    data = measure(HERE / 'receiver130b')
    path = HERE / 'shared130_result.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x', encoding='utf8') as out:
            json.dump(data, out, indent=2, sort_keys=True)
            out.write('\n')
    else:
        check(not sys.argv[1:] and data == json.loads(path.read_bytes()), 'changed report')
    for k, v in data['rows'].items():
        print(k, v['n'], v['excluded'], v['singleton'],
              [v.get('size_' + str(i), 0) for i in range(1, 7)])
