"""Post-seal audit of the frozen Rucio retry predictions. RAM only.

Run with python -I -B audit359r.py. The prefix for one current request
contains earlier retries of its group and itself, never a same-second peer.
Completeness here concerns observed retries and their referenced parents.
Neither it nor the endpoint times establish actual notification delivery.
"""
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import rucio359 as original


def supplement(calls, truth, visible):
    index = {x[0]: x for x in visible}
    assert len(index) == len(visible)
    assert {x[0] for x in visible if x[3] > 0} == truth.keys()
    uses = Counter(parent for parent, _ in truth.values() if parent)
    duplicate = dict(repeated_ids=sum(n > 1 for n in uses.values()),
                     affected_retries=sum(n for n in uses.values() if n > 1),
                     extra_uses=sum(n - 1 for n in uses.values()))
    groups = defaultdict(list)
    receipts = set()
    for call in calls:
        key, lag = call[:2]
        assert lag in (0, 60) and key in truth and (key, lag) not in receipts
        receipts.add((key, lag))
        _, rule, dst, retry, _, _, _ = index[key]
        groups[lag, rule, dst, retry].append(call)
    assert len(receipts) == len(truth) * 2
    counts = defaultdict(Counter)
    results = defaultdict(lambda: defaultdict(Counter))
    for (lag, rule, dst, retry), batch in groups.items():
        prefix = str(lag)
        s = counts[prefix]
        s['groups'] += 1
        previous = Counter()
        flags = Counter()
        prior = 0
        first_three = False

        def instant(call):
            return index[call[0]][5]

        for at, simultaneous in groupby(sorted(batch, key=instant), key=instant):
            # Only commit histories after evaluating every peer of this second.
            updates = []
            for key, _, pred, n, joint, sized, *_ in simultaneous:
                assert n == prior + 1
                parent = truth[key][0]
                row = index.get(parent)
                known = row is not None
                single = bool(parent) and not previous[parent]
                same = known and (row[1], row[2], row[3]+1) == (rule, dst, retry)
                equal = known and row[4] == index[key][4]
                failed = known and row[6] is not None
                earlier = failed and row[6] + lag < at
                valid = same and equal and earlier
                complete = known and flags['missing'] == 0
                unique = single and flags['reused'] == 0
                consistent = valid and flags['invalid'] == 0
                full = complete and unique and consistent
                if full and n <= 128:
                    # The true edges themselves constitute an injection.
                    assert joint and sized
                s.update(n=1, no_id=int(not parent), outside=int(bool(parent) and not known),
                         known=int(known), same_group_size_failed_earlier=int(valid),
                         prefix_complete=int(complete), prefix_complete_unique=int(complete and unique),
                         prefix_valid=int(full), prefix_valid_three=int(full and n >= 3),
                         prefix_valid_over_limit=int(full and n > 128))
                if full and n >= 3 and not first_three:
                    s['groups_with_valid_three'] += 1
                    first_three = True
                labels = ['all', 'valid' if full else 'invalid']
                labels.append('known' if known else 'outside' if parent else 'no_id')
                if full and n >= 3:
                    labels.append('valid_three')
                for label in labels:
                    for method, guess in zip(original.METHODS, pred, strict=True):
                        z = results[prefix + '/' + label][method]
                        # A nonempty reference outside the slice still proves
                        # a guessed in-slice identifier wrong. A blank cannot.
                        z['n'] += 1
                        if guess is None:
                            z['unknown'] += 1
                        elif not parent:
                            z['unverifiable'] += 1
                        else:
                            z['correct' if guess == parent else 'wrong'] += 1
                updates.append((parent, known, valid))
            for parent, known, valid in updates:
                prior += 1
                flags['missing'] += int(not known)
                flags['invalid'] += int(not valid)
                flags['reused'] += int(bool(parent) and previous[parent] > 0)
                previous[parent] += 1
    for s in counts.values():
        assert s['n'] == len(truth) == s['no_id'] + s['outside'] + s['known']
    for methods in results.values():
        for z in methods.values():
            for field in ('correct', 'wrong', 'unknown', 'unverifiable'):
                z.setdefault(field, 0)
            assert z['n'] == z['correct'] + z['wrong'] + z['unknown'] + z['unverifiable']
    return dict(parent_reuse_in_slice=duplicate, counts=counts, results=results)


def main():
    if not __debug__ or len(sys.argv) != 1:
        raise SystemExit('use python -I -B audit359r.py')
    expected = json.loads((HERE / 'rucio359.json').read_text('utf8'))
    visible, truth, meta = original.data(False)
    calls = list(original.predict(visible))
    pins = dict(n=len(calls), forecasts_sha256=original.digest(calls), **meta)
    assert pins == expected['pins'], 'input or forecast changed'
    assert pins['forecasts_sha256'] in (HERE / 'SEAL359R.md').read_text('utf8')
    replay = dict(pins=pins, **original.audit(calls, truth, visible))
    assert original.encode(replay) == original.encode(expected), 'original audit changed'
    print(original.encode(dict(pins=pins, **supplement(calls, truth, visible))))


if __name__ == '__main__':
    main()
