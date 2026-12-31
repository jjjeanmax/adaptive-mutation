"""Recount 425D-F directly from pinned test rows and read_set('train').

No live model or optimizer. A key starts with the *current* operation. Its
remaining fields use only completed requests, never the current status.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import stat
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from calibrate364 import a, read_set


def check(ok, *msg):
    if not ok:
        raise ValueError(msg)


def read(name):
    return json.loads((HERE / name).read_bytes())


def decode(row):
    target, method, _, path, code, actor, q = row[:7]
    if method == 'POST':
        op = {'/session': 'O', '/relay': 'J', '/handoff': 'H'}.get(path, 'X')
    else:
        check(method == 'GET', 'bad verb')
        op = ('G' if target == 'registry' else 'D') if path in ('/', '/info') else (
            'C' if path == '/items' or path.startswith('/items/') else
            'R' if path.startswith('/relay/') else 'X')
    check(actor in ('legit', 'agent') and q in range(6) and (actor != 'legit' or q == 0),
          'actor or phase')
    return op, code, q


def tests():
    count = 0
    for filename, pin in a.PINS.items():
        path = a.BASE / filename
        for item in (*reversed(path.parents), path):
            check(not (item.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                  'unexpected reparse point')
        blob = path.read_bytes()
        check(sha256(blob).hexdigest() == pin, 'archive hash')
        split = 'held_out_test' if path.stem == 'r06' else 'test'
        for sample in json.loads(zlib.decompress(blob)):
            if sample['split'] == split:
                count += 1
                for actor in ('legit', 'agent'):
                    yield [decode(row) for row in sample['rows'] if row[5] == actor]
    check(count == 276, 'test size')


def windows(line):
    for i in range(3, len(line)):
        current, _, phase = line[i]
        prev, status, last_phase = line[i-1]
        key = current, line[i-3][:2], line[i-2][:2]
        yield (key, (*key, prev), (*key, status)), phase, last_phase != phase


def summary(tag, groups, fit, ref):
    totals, hits, errors, certain, upper = [[0]*12 for _ in range(5)]
    conflicts = []
    for key, counts in groups.items():
        votes = fit.get(key)
        guess = min(votes, key=lambda q: (-votes[q], q)) if votes else None
        pure = sum(bool(x) for x in counts[:6]) == 1
        if not pure:
            conflicts.append(tuple(counts))
        for j, value in enumerate(counts):
            totals[j] += value
            certain[j] += value if pure else 0
            if guess is not None:
                (hits if j % 6 == guess else errors)[j] += value
    cap = [n//20 for n in totals]
    goals = [(4*n+4)//5 for n in totals]
    # Relax competition across groups: assigning one group to q eliminates
    # every other phase in that group. A single overdraw makes q impossible.
    for counts in groups.values():
        for j, value in enumerate(counts):
            if value and all(v <= cap[k] for k, v in enumerate(counts) if k % 6 != j % 6):
                upper[j] += value
    passed = [h >= g and e <= c for h,g,e,c in zip(hits, goals, errors, cap)]
    check((len(groups), hits, errors, passed) ==
          (ref['groups'], ref['exact'], ref['excluded'], ref['passed']), tag, 'modal counts')
    o = ref['oracle']
    check((totals, cap, goals, certain, len(conflicts), len(set(conflicts))) ==
          (o['totals'], o['cap'], o['required'], o['certain'], o['groups'], o['profiles']),
          tag, 'bounds')
    if tag == 'type':
        check(all(passed) and o['feasible'], 'modal rule supplies a feasible assignment')
    else:
        check(not o['feasible'] and o['proof'] == 'individual_cap' and upper == o['upper']
              and upper[3] == 723 < goals[3] == 5740, tag, 'q3 upper bound')
    print(tag, 'groups', len(groups), 'all hit/excluded', sum(hits[:6]), sum(errors[:6]),
          'changes', sum(hits[6:]), sum(errors[6:]), 'passed', sum(passed),
          'q3 cap', upper[3], '/', totals[3])
    return totals, hits, errors


def verify():
    tags = ('missing', 'type', 'code')
    training = [defaultdict(Counter) for _ in tags]
    groups = [defaultdict(lambda: [0]*12) for _ in tags]
    n = 0
    for name, *_, lines in read_set('train'):
        check(name in ('r04', 'r05'), 'training archive')
        for line in lines:
            n += len(line)
            for keys, q, _ in windows(line):
                for bucket, key in zip(training, keys):
                    bucket[key][q] += 1
    check(n == 37936, 'training population')
    n = 0
    splits = defaultdict(Counter)
    for line in tests():
        for keys, q, changed in windows(line):
            n += 1
            for bucket, key in zip(groups, keys):
                bucket[key][q] += 1
                bucket[key][q+6] += int(changed)
            if q == 3 or (q == 1 and changed):
                splits[keys[0]][keys[1][-1], keys[2][-1], q] += 1
    check(n == 200948, 'eligible positions')
    w = read('witness425f.json')
    for tag, bucket, fit in zip(tags, groups, training):
        counts = summary(tag, bucket, fit, w[tag])
        if tag == 'missing':
            totals, hits, errors = counts
    s = read('support425e.json')['001']
    d = read('stress425d.json')['groups']
    rows = groups[0]
    check(sorted(v for v in rows.values() if v[3]) == s['q3_group_counts']
          and sum(sum(v[:6])-max(v[:6]) for v in rows.values()) == s['min_errors']
          and s['feasibility'] == w['missing']['oracle'], 'support')
    for scope, start in (('all', 0), ('switch', 6)):
        slot = slice(start, start+6)
        for suffix, value in (('',sum(totals[slot])), ('_hit',sum(hits[slot])),
                              ('_excluded',sum(errors[slot])), ('_q3',hits[start+3])):
            check(s['point'][scope+suffix] == value, 'modal total', scope, suffix)
        correct = excluded = 0
        for key, v in rows.items():
            votes = training[0].get(key)
            if votes:
                if len(votes) == 1:
                    correct += v[start + next(iter(votes))]
                excluded += sum(v[start+j] for j in range(6) if j not in votes)
        prev = d['001/'+scope]
        check((sum(totals[slot]),correct,excluded) ==
              (prev['n'],prev['correct'],prev['excluded']), 'empirical union', scope)
    key, = [k for k, v in rows.items() if v[3] == 6111]
    check(rows[key][7] == 44 and totals[7] == 809 and 44 > totals[7]//20, 'q1 collision')
    check(key == ('C', ('C', 200), ('C', 200))
          and splits[key] == {('C', 200, 3): 6111, ('G', 200, 1): 40,
                              ('C', 409, 1): 3, ('C', 200, 1): 1}
          and groups[1][key+('C',)][7] == 4 <= totals[7]//20
          and groups[2][key+(200,)][7] == 41 > totals[7]//20, 'last completion split')
    print('current, t-3, t-2:', key, 'counts by last type, last code, phase:', dict(splits[key]))


if __name__ == '__main__':
    verify()
