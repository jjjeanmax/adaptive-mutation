"""Independent check of consumer-local work, observation order and first signals."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
RULES = ('timer', 'shared', 'individual')
LIMIT = 250_000_000


def load(name):
    return json.loads((HERE / name).read_text('utf8'))


def check(ok):
    if not ok:
        raise ValueError('inconsistent 325B series')


def result(signal, end):
    if not signal:
        return 'absent'
    if signal < end:
        return 'early'
    return 'timely' if signal <= end + LIMIT else 'late'


def score():
    data = load('records325b.json')
    paths = (HERE / 'PLAN325B.md', HERE / 'live325b.py', Path(__file__),
             LAB / 'phase_consumer_retirement.py', LAB / 'tests' / 'test_phase_consumer_retirement.py')
    check(data['pins'] == {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
                            for p in paths})
    truth = [load(f'outcomes325b_{s}.json') for s in range(2)]
    expected = list(product((1, 2), (25, 32), (0, 1), (0, 1), range(1, 6)))
    random.Random(32502).shuffle(expected)
    check(all(len(rows) == len(expected) for rows in (*truth, data['pairs'])))
    tallies = defaultdict(Counter)
    mixed = defaultdict(Counter)
    pauses = []
    previous = 0
    for index, row in enumerate(data['pairs']):
        run, v, mask, left, right, mode, dispatch, sent, resume, events, signals, stop = row
        check(run == index + 1 and tuple(row[1:6]) == expected[index])
        check(previous < dispatch < sent < resume < stop)
        previous = stop
        work = (left, right)
        check(len(events) == 6 and len(signals) == 2)
        receipt = [events[s][2] for s in range(2)]
        check(events[2][2] >= max(receipt) + 265_000_000)
        check(events[3][4] <= resume and resume >= max(receipt) + 320_000_000)
        payload = [(j + run) * (j + v) for j in range(512)]
        digest = sha256(b''.join(x.to_bytes(4, 'little') for x in payload)).hexdigest()
        ends = []
        for s in range(2):
            key, sealed, arrival, actual_digest, parts = truth[s][index]
            check(key == [run, s, v] and actual_digest == digest)
            check(dispatch <= sealed <= sent <= arrival <= receipt[s])
            check(len(parts) == 1 + work[s])
            for k, (part, start, end, number) in enumerate(parts):
                check(k == part and start < end)
                check((resume if k else arrival) <= start < end <= events[4 * k + s][2])
                check(number == sum(x * (j + s) ** (k + 1)
                                    for j, x in enumerate(payload, 1)))
                if k:
                    pause = start - parts[0][2]
                    check(pause >= 300_000_000)
                    pauses.append(pause)
            ends.append(parts[-1][2])
            check(len(signals[s]) == 3)
            check(max(receipt[s] + 225_000_000, events[1][4]) <= signals[s][0] <= events[2][2])
        check(signals[0][0] <= signals[1][0])
        last = sent
        first = [None, None]
        group = None
        for seq, (stage, side, seen, ledger, recorded) in enumerate(events):
            check((stage, side) == divmod(seq, 2))
            check(last <= seen <= recorded <= stop)
            last = recorded
            if stage == 2:
                check(resume <= seen)
            cut = mode in (3, 4) or (mode == 2 and stage == 0)
            items = [0, 1] if work[side] and not cut else [0]
            done = items if stage == 2 else [0]
            closed = mode != 5 or stage > 0
            reliable = mode != 3 and not (mode == 2 and stage == 0)
            check(ledger == [[run, side, v], closed, reliable, items, done])
            if closed and reliable and items == done and not first[side]:
                first[side] = (seen, recorded)
            if all(first) and not group:
                group = (seen, recorded)
        for s in range(2):
            for i, window in enumerate((group, first[s]), 1):
                signal = signals[s][i]
                check(window[0] <= signal <= window[1] if window else signal == 0)
        check(signals[0][1] == signals[1][1])
        for r, rule in enumerate(RULES):
            states = [result(signals[s][r], ends[s]) for s in range(2)]
            for s, state in enumerate(states):
                for label in ('all', f'm{mode}', f'm{mode}/mask{mask}/extra{work[s]}',
                              f'm{mode}/pair{left}{right}/side{s}'):
                    tallies[label, rule][state] += 1
            if left != right:
                short, long = work.index(0), work.index(1)
                check(ends[short] + LIMIT < ends[long])
                key = 'both_timely' if states == ['timely', 'timely'] else 'other'
                for label in ('all', f'm{mode}', f'm{mode}/mask{mask}/extra_side{long}'):
                    mixed[label, rule][key] += 1

    def summary(counts, labels):
        return {key: {rule: {label: counts[key, rule][label] for label in labels}
                      for rule in RULES} for key in sorted({k for k, r in counts})}

    return {'pairs': len(expected), 'continued': len(pauses), 'min_pause_ns': min(pauses),
            'signals': summary(tallies, ('early', 'timely', 'late', 'absent')),
            'mixed': summary(mixed, ('both_timely', 'other'))}


if __name__ == '__main__':
    report = score()
    (HERE / 'scores325b.json').write_text(json.dumps(report, indent=2) + '\n', 'utf8')
    print(report['pairs'], report['continued'], report['min_pause_ns'])
    for k in ('all', 'm1', 'm2', 'm3', 'm4', 'm5'):
        print(k, report['signals'][k], report['mixed'][k])
