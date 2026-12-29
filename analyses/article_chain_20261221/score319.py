"""Join target grades only after verification of the committed predictions."""
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture319 as c
from capture217b import check, update
from score217b import labels_from

LABELS = {'BP': 0, 'TP': 1}
OUT = HERE/'score319.json'
STEPS = [('initial', 0)] + [(kind, t) for kind in ('first', 'after_loss') for t in c.LIMITS]


def read(folder):
    seal = json.loads(c.SEAL.read_bytes())
    check(c.code() == seal['code'], 'code changed')
    keys = {}
    digest, matching = sha256(), sha256()
    with gzip.open(folder/'predictions.gz', 'rt', encoding='utf8') as f:
        for i, line in enumerate(f, 1):
            pair = json.loads(line)
            update(digest, pair)
            check(len(pair) == 2, 'pair')
            update(matching, [side[0] for side in pair])
            for k, sequence in pair:
                check(len(sequence) == 18, 'steps')
                keys[tuple(k)] = None
    check(digest.hexdigest() == seal['predictions'] and matching.hexdigest() == seal['matching']
          and i == seal['pairs'] == c.NPAIR and len(keys) == 2*i, 'invalid outputs')
    return keys


def summarize(rows, n):
    counts, calibration = {'TP': Counter(), 'BP': Counter()}, [[0, 0., 0] for _ in range(10)]
    brier = 0.
    for label, h, total in rows:
        y = LABELS[label]
        p = h / total
        outcome = int(20*h >= 19*total) if 20*h <= total or 20*h >= 19*total else None
        a = counts[label]
        a['total'] += 1
        a['uncertain' if outcome is None else 'correct' if y == outcome else 'wrong'] += 1
        a['forced_correct'] += (2*h >= total) == y
        brier += (p - y)**2
        cell = calibration[min(9, (10*h)//total)]
        cell[0] += 1
        cell[1] += p
        cell[2] += y
    check(n == sum(a['total'] for a in counts.values()), 'score count')
    return dict(by_grade=counts, brier=round(brier/n, 9),
                ece=round(sum(abs(p-y) for _, p, y in calibration)/n, 9))


def spacings(folder):
    digest = sha256()
    with gzip.open(folder/'anchors.gz', 'rt', encoding='utf8') as f:
        out = []
        for i, line in enumerate(f):
            digest.update(line.encode())
            if i < c.NREF:
                continue
            start = json.loads(line)[2]
            if (i - c.NREF) % 2:
                out.append(start - prior)
            else:
                prior = start
    check(digest.hexdigest() == json.loads(c.SEAL.read_bytes())['anchors'], 'anchors')
    return out


def compare(group, pos, limit):
    tally = Counter()
    for _, tp, bp, gap in group:
        a, pa, h, n = tp[pos]
        b, pb, u, v = bp[pos]
        tally['pairs'] += 1
        tally['neither'] += not (a or b)
        tally['one_only'] += bool(a) != bool(b)
        tally['both'] += bool(a and b)
        tally['different_batch'] += a != b
        tally['different_profile'] += pa != pb
        tally['both_strict'] += 20*h >= 19*n and 20*u <= v
        tally['reversed_strict'] += 20*u >= 19*v and 20*h <= n
        tally['both_forced'] += 2*h >= n and 2*u < v
        tally['reversed_forced'] += 2*u >= v and 2*h < n
        tally['ranked'] += h*v > u*n
        tally['inverted'] += u*n > h*v
        h0, n0 = tp[pos % 2][2:]
        u0, v0 = bp[pos % 2][2:]
        tally['overlap'] += gap < limit
        tally['different_prior'] += h0*v0 != u0*n0
        tally['both_forced_equal_prior'] += h0*v0 == u0*n0 and 2*h >= n and 2*u < v
        tally['gained_forced'] += (2*h >= n and 2*u < v) and not (2*h0 >= n0 and 2*u0 < v0)
        tally['lost_forced'] += (2*h0 >= n0 and 2*u0 < v0) and not (2*h >= n and 2*u < v)
        tally['tp_correct'] += 20*h >= 19*n
        tally['bp_correct'] += 20*u <= v
        tally['tp_wrong'] += 20*h <= n
        tally['bp_wrong'] += 20*u >= 19*v
        tally['tp_uncertain'] += n < 20*h < 19*n
        tally['bp_uncertain'] += v < 20*u < 19*v
        tally['tp_forced_correct'] += 2*h >= n
        tally['bp_forced_correct'] += 2*u < v
        if pos >= 10:
            old = tp[pos-8][0] != bp[pos-8][0]
            tally['lost_difference'] += old and a == b
            tally['gained_difference'] += not old and a != b
    return tally


def audit(target, folder):
    keys = read(folder)
    intervals = spacings(folder)
    labels = labels_from(target, keys)
    both = []
    observed = []
    digest = sha256()
    with gzip.open(folder/'predictions.gz', 'rt', encoding='utf8') as f:
        for gap, line in zip(intervals, f, strict=True):
            pair = json.loads(line)
            update(digest, pair)
            by_grade = {}
            for k, sequence in pair:
                grade = labels[tuple(k)]
                if grade in LABELS:
                    observed.append((grade, sequence))
                    by_grade[grade] = sequence
            if len(by_grade) == 2:
                both.append((k[0], by_grade['TP'], by_grade['BP'], gap))
    check(digest.hexdigest() == json.loads(c.SEAL.read_bytes())['predictions'], 'changed')
    orgs = Counter(a[0] for a in both)
    leader, size = orgs.most_common(1)[0]
    check((len(both), len(orgs), size) == (1054, 148, 287), 'cohort')
    rest = [item for item in both if item[0] != leader]
    stats = dict(population=Counter(labels.values()), scored=len(observed), pairs=len(both),
                 organizations=len(orgs), largest=size, variants=[])
    for j, (kind, t) in enumerate(STEPS):
        for r, days in enumerate((1, 7)):
            i = 2*j + r
            rows = ((lab, seq[i][2], seq[i][3]) for lab, seq in observed)
            result = summarize(rows, len(observed))
            result.update(observation=kind, microseconds=t, history_days=days,
                          opposite=compare(both, i, t), without_largest=compare(rest, i, t))
            stats['variants'].append(result)
    if OUT.exists():
        check(stats == json.loads(OUT.read_bytes()), 'score differs')
    else:
        with OUT.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(stats, indent=2, sort_keys=True), file=f)
    print(stats['population'], stats['pairs'])


if __name__ == '__main__':
    audit(*map(Path, sys.argv[1:]))
