"""Paired timing comparisons of the same issued decisions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture165 as capture
import score164 as base
import score164b as previous
from capture165 import check, save

TIME = '94c6102ba35f34ebf8c0568b83fac4ea9d686ad659a96e63046817a5f457f6ba'
METHODS = capture.NAMES[2:5]


def validate(arm, mode, expected):
    check(type(mode) is int and 0 <= mode < len(capture.NAMES))
    if mode == 3:
        check(arm[0][0] == arm[0][1])
    previous.validate(arm, (0, 1, 2, 3, 3, 0)[mode], expected)


def measurements():
    yield from base.measurements(t=capture, stem='times165', stamp=TIME, validate=validate)


def classify(row, phase, raw, repeat):
    correct = row[10] == 1 << phase and bool(row[11])
    live = correct and row[1] < row[2] < min(row[4], row[7], capture.LIMIT)
    a, b = live and row[2] < raw[7], live and row[2] < repeat[7]
    return a, b, a and b


def compare(root):
    counts, matches, wins = (defaultdict(Counter) for _ in range(3))
    times = defaultdict(list)
    data = measurements()
    tests = ('first', 'repeat', 'both')
    for i, run in enumerate(base.p.m.source(root)):
        refs = base.reference(run)
        pairs = list(base.matching(refs, False))
        for n in capture.SIZES:
            idx, size, groups, _ = next(data)
            check((i, n) == (idx, size))
            scores = defaultdict(list)
            for order, arms in groups:
                for k, method in enumerate(METHODS, 2):
                    head = arms[k][0]
                    if k > 2:
                        times[f'{n}/{method}/intake_and_answer'].append(head[0] - head[4])
                for j, raw in enumerate(arms[0][1]):
                    repeat = arms[5][1][j]
                    times[f'{n}/control_delta'].append(repeat[7] - raw[7])
                    q = refs[len(scores[METHODS[0]])][3]
                    for k, method in enumerate(METHODS, 2):
                        scores[method].append(classify(arms[k][1][j], q, raw, repeat))
                        for part in ('all', 'q'+str(q),
                                     'earlier' if order.index(k)<order.index(0) else 'later'):
                            out = counts[f'{n}/{method}/{part}']
                            out['n'] += 1
                            for name, yes in zip(tests, scores[method][-1]):
                                out[name] += int(yes)
                    for other in ('before', 'separate'):
                        a, b = scores['joined'][-1], scores[other][-1]
                        for test, x, y in zip(tests, a, b):
                            wins[f'{n}/joined_vs_{other}/{test}'][
                                'both' if x and y else 'joined_only' if x else
                                'other_only' if y else 'neither'] += 1
            for method, values in scores.items():
                check(len(values)==len(refs))
                for _, l, r in pairs:
                    out = matches[f'{n}/{method}']
                    out['n'] += 1
                    for test, x, y in zip(tests, values[l], values[r]):
                        out[test] += int(x and y)
    check(next(data, None) is None)
    return dict(control=counts, matched=matches, discordance=wins,
                intervals_ns={k:base.describe(v) for k,v in times.items()})


def five_arms():
    for run,n,groups,expected in measurements():
        # Control 5 has already been validated. Keep the relative order.
        yield run,n,[([x for x in order if x!=5],arms[:5]) for order,arms in groups],expected


def evaluate(root):
    summary = base.evaluate(root, source=five_arms, names=capture.NAMES[:5],
                            stamp=TIME, at_service=True)
    paired = compare(root)
    for n in capture.SIZES:
        joined = summary['delays_ns'][f'{n}/joined']
        check(joined.pop('inference')['max']==0)
        joined['decode_and_infer'] = joined.pop('decode')
        for method in METHODS:
            mode = f'{n}/{method}'
            check(paired['matched'][mode]['first']==summary['pairs'][mode+'/all']['strict'])
            for part in ['all', *('q'+str(i) for i in range(6))]:
                a = paired['control'][mode+'/'+part]
                b = summary['groups'][mode+'/primary/'+part]
                check(a['n']==b['n'] and a['first']==b['strict'])
                check(a['both'] <= min(a['first'], a['repeat']))
    return summary | paired


if __name__ == '__main__':
    save('score165', evaluate(Path(sys.argv[1])), sys.argv[2:])
