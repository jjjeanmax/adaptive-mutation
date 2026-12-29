"""Paired, sealed 325T audit. python -I -B score325t.py ROOT SHA [--write]."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live325t as live
from live325t import HERE, cap, check, digest, FULL, MODES
import score322 as base
from score321t import controls, stats, timing, load as previous, tc
from verify297 import MAXIMUM, assess

DEST = HERE / 'scores325t.json'
ARMS = ('python', 'local')
OUTCOMES = ('correct', 'correct_in_250', 'upper', 'strict', 'common')
TIMED = ('clock_only', 'clock_return', 'strict', 'strict_return', 'common', 'common_return')


def sealed(pin):
    check(len(pin) == 64 and digest(live.DEST) == pin)
    header, pair = live.load()
    check(header['pins'] == live.pins() and header['ns'] == 1 and set(pair) == set(ARMS))
    expected = {(i, m) for i in FULL for m in MODES}
    check(len(expected) == len(header['index']) == 196)
    check(all(set(pair[k]) == expected for k in ARMS))
    for i, mode, n, one, two in header['index']:
        expected.remove((i, mode))
        for arm, code in zip(ARMS, (one, two), strict=True):
            rows = pair[arm][i, mode]
            check(base.live.prior.frame(rows)[:2] == (n, code))
    check(not expected and digest(live.DEST) == pin)
    return pair


def validate(r, mask, attempt, drop):
    check(len(r) == 15 and min(r[:11]) > 0 and tuple(sorted(r[4:11])) == r[4:11])
    check(1 <= r[11] == mask <= 63 and r[12] == (mask if r[7] < MAXIMUM else 63))
    check(r[13] == attempt and r[14] == drop)
    return (*r[:13], 0)


def metrics(r, q, limit, common):
    answer = 1 << q
    values = assess(r, q, limit, common)
    eligible = r[5] < r[6] and r[11] == r[12] == answer and r[8] < MAXIMUM
    values.update(used_excluded=int(not r[12] & answer), correct_in_250=int(eligible),
                  upper=int(eligible and r[8] < min(*r[:4], r[9])),
                  same_tick=int(r[5] == r[6]), over250=int(r[8] >= MAXIMUM))
    return values


def compare(dest, left, right, fields):
    dest['n'] += 1
    for name in fields:
        x, y = left[name], right[name]
        dest[name + '_gain'] += y > x
        dest[name + '_loss'] += x > y
        dest[name + '_both'] += x and y


def run(root, pin):
    pair = sealed(pin)
    forecasts, old = base.sealed()
    truth, cuts = controls(root)
    prior = previous()
    check(set(old) == set(cuts) == set(prior) == set(pair['python']))
    groups, totals, spanscores = ({k: defaultdict(Counter) for k in ARMS} for _ in range(3))
    clocks = {k: defaultdict(list) for k in ARMS}
    gain, shift = defaultdict(Counter), defaultdict(Counter)
    delta = defaultdict(list)
    for i, rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        direct = [e for e in rec['events'] if cap.p.direct(e)]
        attempts = [e['method'] == 'POST' and e['path'] == '/session' for e in direct]
        visible = [j for j, e in enumerate(direct) if not (attempts[j] and e['status'] == 200)]
        spans, _ = tc.spans(rec, truth[i])
        tables, shared = {}, {}
        for mode in MODES:
            key = i, mode
            kind, _, offset = mode.partition('/')
            lost = cap.p.f.m.losses(len(direct), kind.removeprefix('both_'), i + int(offset or 0))
            past = dict(zip(visible, prior.pop(key), strict=True))
            masks = cap.unpack(forecasts[f'{i}/{mode}'])[::2]
            rows = {k: {} for k in ARMS}
            limit = {}
            columns = (masks, attempts, lost, cuts.pop(key), old.pop(key),
                       pair['python'].pop(key), pair['local'].pop(key))
            for j, (mask, attempt, drop, cut, archived, x, y) in enumerate(zip(*columns, strict=True)):
                validate(archived, mask, attempt, drop)
                check(x[:4] == y[:4])
                bound = min(cut, *archived[:4], *x[:4])
                if j in past:
                    check(past[j][2] == drop)
                    bound = min(bound, *past[j][0][:4])
                limit[j] = bound
                shared[j] = min(shared.get(j, MAXIMUM), bound)
                for k, r in zip(ARMS, (x, y), strict=True):
                    rows[k][j] = validate(r, mask, attempt, drop)
                    for label, value in (('end', r[8]), ('issue', r[5]), ('decision', r[5]-r[4]),
                                         ('receiver', r[8]-r[5]), ('current', min(r[:4])),
                                         ('individual', bound)):
                        clocks[k][label].append(value)
                for label, pos in (('issue', 5), ('end', 8)):
                    delta[label].append(y[pos] - x[pos])
            check(len(limit) == len(truth[i]))
            tables[mode] = rows, limit
        for mode, (rows, limit) in tables.items():
            for j, (primary, ordered, first) in enumerate(truth[i]):
                for k in ARMS:
                    clocks[k]['common'].append(shared[j])
                for view, q in (('primary', primary), ('ordered', ordered)):
                    keys = [view, f'{view}/{q}']
                    if first:
                        keys.append(view + '/first')
                    if attempts[j]:
                        name = view + '/opening'
                        result = str(direct[j]['status'])
                        keys.extend((name, f'{name}/{result}', f'{name}/{result}/{q}'))
                    values = []
                    for k in ARMS:
                        value = metrics(rows[k][j], q, limit[j], shared[j])
                        values.append(value)
                        groups[k][view, i, mode, q].update(value)
                        for name in keys:
                            totals[k][name].update(value)
                    for name in keys:
                        compare(gain[name], *values, OUTCOMES)
            for interval, q, deadline, points in spans:
                for what, seq in (('first', points[:1]), ('any', points)):
                    keys = (what, f'{what}/{q}', f'{what}/record/{i}/{interval}/{q}')
                    values = []
                    for k in ARMS:
                        value = timing(seq, deadline, q, rows[k], limit, shared)
                        values.append(value)
                        for name in keys:
                            spanscores[k][name].update(value)
                    for name in keys:
                        compare(shift[name], *values, TIMED)
    check(not cuts and not old and not prior and not any(pair.values()))
    results = {}
    for k in ARMS:
        check(len(groups[k]) == 2352 and totals[k]['primary']['n'] == 113239)
        check(totals[k]['primary/first']['n'] == 2352 and spanscores[k]['first']['n'] == 2597)
        results[k] = dict(totals=totals[k], transitions=spanscores[k], passes=base.passes(groups[k]),
                          clocks_ns={label: stats(x) for label, x in clocks[k].items()})
    for changes, data, fields in ((gain, totals, OUTCOMES), (shift, spanscores, TIMED)):
        for name, row in changes.items():
            x, y = (data[k][name] for k in ARMS)
            check(x['n'] == y['n'] == row['n'])
            for field in fields:
                check(x[field] == row[field + '_both'] + row[field + '_loss'])
                check(y[field] == row[field + '_both'] + row[field + '_gain'])
    check(digest(live.DEST) == pin and digest(base.live.DEST) == base.SEAL)
    elapsed = {label: dict(stats(x), faster=sum(v < 0 for v in x), equal=x.count(0),
                           slower=sum(v > 0 for v in x)) for label, x in delta.items()}
    return dict(capture=pin, previous=base.SEAL, code=digest(Path(__file__)), arms=results,
                local_vs_python=dict(totals=gain, transitions=shift,
                                     delta_ns=elapsed))


if __name__ == '__main__':
    check(len(sys.argv) in (3, 4) and sys.argv[3:] in ([], ['--write']))
    print(cap.t.verify_or_write(DEST, run(Path(sys.argv[1]), sys.argv[2]), len(sys.argv) == 4))
