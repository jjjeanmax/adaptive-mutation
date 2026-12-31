"""Audit concurrency of check intervals, not simultaneous CPU or clients.

Six groups as in external407.py. Rows [start, end, closure, conclusion]
with integer seconds on the same origin. Inputs stay in memory.
"""
from collections import Counter
import json
from pathlib import Path
import sys


def overlaps(intervals, margin):
    transitions = Counter()
    for start, end in intervals:
        if start+margin < end-margin:
            transitions[start+margin] += 1
            transitions[end-margin] -= 1
    total, peak, running, previous = 0, 0, 0, 0
    for t, change in sorted(transitions.items()):
        if running > 2:
            total += t-previous
        running += change
        peak = max(peak, running)
        previous = t
    if running:
        raise ValueError('incomplete intervals')
    return dict(peak=peak, above_two_seconds=total)


def audit(data):
    if len(data) != 6:
        raise ValueError('expected six requests')
    result = {}
    for item, begin in [('incident', 0), ('comparison', 3)]:
        records = [row for group in data[begin:begin+3] for row in group]
        intervals = [(s, e) for s, e, c, status in records if status != 'skipped' and s < c]
        if any(e <= s or type(s) is not int or type(e) is not int for s, e in intervals):
            raise ValueError('inconsistent interval')
        result[item] = dict(n=len(intervals), direct=overlaps(intervals, 0),
                            inward=overlaps(intervals, 1))
    return result


if __name__ == '__main__':
    if overlaps([(1, 4), (2, 4), (4, 6), (4, 7)], 0)['peak'] != 2:
        raise ValueError('touching intervals')
    if overlaps([(1, 4), (2, 6), (3, 5)], 0)['above_two_seconds'] != 1:
        raise ValueError('wrong duration')
    result = audit(json.load(sys.stdin))
    if sys.argv[1:] == ['--verify']:
        if json.loads(Path(__file__).with_suffix('.json').read_bytes()) != result:
            raise ValueError('changed intervals')
    elif sys.argv[1:]:
        raise ValueError('bad arguments')
    print(json.dumps(result, sort_keys=True))
