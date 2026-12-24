"""Recount q3 -> q4 losses in r06 without importing the predictors or selectors.

One trial is one reference transition under one delivery condition. Jobs repeat
across conditions. Only requests strictly after the transition and inside the
next 250 ms can count. A valid reply must also precede the end of q4. We record
the first correct but late delivery from those same requests separately.

The per-mode digest covers all 216 * 120 decisions in trace order, with two
bytes per request (offset in 50 ms ticks, answer). Only aggregates are saved.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit91 import DUE, HORIZON, check, read, runs

MODES = ('clean', 'loss', 'delay', 'jitter', 'joint', 'burst')
RULES = ('control', 'follow', 'entry34')
STEP = 50_000_000
PERIOD = 4 * STEP


def choose(log, i, rule):
    """Reconstruct the archived responses directly from the two input columns."""
    x, onset = log[i][3:5]
    entering = log[i-4][3] if i >= 4 else 6
    agree = x != 6 and x == onset
    before = [row[3] for row in log[max(0, i-4):i]]
    baseline = rule == 'control'
    if agree and (baseline or (x not in (3, 4) and
                  (x != 0 or not {4, 5}.intersection(before))) or
                  (rule == 'entry34' and x in (3, 4) and x != entering)):
        return 0, x
    if i+1 == len(log):
        return 0, 6
    y, onset = log[i+1][3:5]
    if baseline or (rule == 'entry34' and y in (3, 4) and x in (6, y) and y != entering):
        return 1, y
    observed = {x, y} - {6}
    if observed.intersection((3, 4)):
        if len(observed) > 1:
            return 1, 6
        if y == onset == 3:
            return 1, 3
    elif y != 6:
        back = y == 0 and {4, 5}.intersection(before[-3:] + [x])
        if not back or (x == y == onset):
            return 1, y
    z, onset = log[i+2][3:5]
    observed = {x, y, z} - {6}
    if len(observed) != 1:
        return 2, 6
    if observed.intersection((3, 4)):
        return 2, z if y == z else 6
    if z == 0:
        recent = set(before[-2:] + [x, y])
        if recent <= {0, 6} and onset == 6:
            return 2, 0
        if y != 0 and recent.intersection((4, 5)):
            return 2, 6
    return 2, z if z == onset else 6


def clocks(log):
    check(len(log) == 477)
    last = 0
    times = []
    for i, row in enumerate(log):
        check(type(row[0]) is int and row[0] > 0 and
              all(type(x) is int and 0 <= x <= 6 for x in row[3:5]))
        last = max(last, PERIOD + STEP*i) + row[0]
        times.append(last)
    return times


def outcome(replies, eligible, times, due, stop):
    timely = set()
    late = None
    for j in eligible:
        offset, answer = replies[j]
        arrival = times[4*j + offset]
        if arrival < stop:
            if arrival <= due:
                timely.add(answer)
            elif answer == 4 and late is None:
                late = j
    if 4 in timely:
        return 'hit', None
    status = 'wrong' if timely - {6} else 'unknown' if timely else 'none'
    return status, late


def recount(mode, truth, reference):
    raw = (HERE / (mode + '98_trace.json')).read_bytes()
    check(sha256(raw).hexdigest() == read(mode + '98_result')['trace'])
    trace = json.loads(raw)
    check(trace['mode'] == mode and len(trace['runs']) == 252)
    seen = set()
    digest = {name:sha256() for name in RULES}
    counts = Counter({name+'_'+status:0 for name in (*RULES, 'late_q4', 'no_late_q4', 'lost')
                      for status in ('none', 'unknown', 'wrong')})
    excess = {}
    lost = set()
    for uid, log in trace['runs'][36:]:
        check(uid not in seen and uid in truth)
        seen.add(uid)
        times = clocks(log)
        replies = {name:[choose(log, i, name) for i in range(0, len(log), 4)] for name in RULES}
        for name, calls in replies.items():
            for call in calls:
                digest[name].update(bytes(call))
        _, starts, labels = truth[uid]
        for k, start in enumerate(starts):
            if k == 0 or labels[k-1:k+1] != [3, 4] or start >= HORIZON:
                continue
            stop = min(HORIZON, starts[k+1]) if k+1 < len(starts) else HORIZON
            due = start + DUE
            eligible = [j for j in range(120) if start < (j+1)*PERIOD <= due
                        and (j+1)*PERIOD < stop]
            counts['n'] += 1
            results = {}
            for name, calls in replies.items():
                results[name] = outcome(calls, eligible, times, due, stop)
                counts[name + '_' + results[name][0]] += 1
            old, new, entry = (results[name][0] == 'hit' for name in RULES)
            counts['kept'] += int(old and new)
            counts['gained'] += int(not old and new)
            counts['entry_kept_control'] += int(entry and old)
            counts['entry_gained_vs_control'] += int(entry and not old)
            if not old or new:
                continue
            lost.add((uid, k))
            counts['lost'] += 1
            counts['entry_recovered'] += int(entry)
            kind, j = results['follow']
            counts['lost_' + kind] += 1
            if j is None:
                counts['no_late_q4_' + kind] += 1
                continue
            counts['late_q4_' + kind] += 1
            counts['entry_recovered_late'] += int(entry)
            i = 4*j
            offset, answer = replies['follow'][j]
            check(answer == 4 and offset == 2 and due < times[i+offset] < stop)
            excess[uid, k] = times[i+offset] - due
            delay, answer = replies['control'][j]
            counts['late_same_control_hit'] += int(answer == 4 and times[i+delay] <= due)
            sample = tuple(log[t][3] for t in (i, i+1, i+2))
            check(sample in ((4, 4, 4), (6, 4, 4)))
            counts['late_raw_444' if sample[0] == 4 else 'late_raw_644'] += 1
            if times[i+1] <= due:
                counts['late_second_in_time'] += 1
            else:
                counts['late_second_too_late'] += 1
                counts['late_second_too_late_initial_agreement'] += int(log[i][3:5] == [4, 4])
    check(seen == set(truth) and counts['n'] == 155 and len(lost) == counts['lost'])
    for name in ('control', 'follow'):
        ref = reference[mode][name]['switch34']
        check((counts['n'], counts[name+'_hit'], counts[name+'_none']) ==
              (ref['n'], ref['hit'], ref['no_opportunity']))
    check(len(excess) == counts['late_second_in_time'] + counts['late_second_too_late'])
    check(len(excess) + sum(counts['no_late_q4_'+k] for k in ('wrong','unknown','none')) == len(lost))
    for status in ('none', 'unknown', 'wrong'):
        check(counts['lost_'+status] == counts['late_q4_'+status] + counts['no_late_q4_'+status])
    return counts, {k:v.hexdigest() for k,v in digest.items()}, lost, excess


def summarize(folder):
    truth = runs(folder)
    reference = read('changes99_result')
    total = Counter()
    lost = set()
    late = set()
    excess = []
    modes = {}
    for mode in MODES:
        counts, digests, dropped, delays = recount(mode, truth, reference)
        modes[mode] = dict(counts=dict(counts), choices_sha256=digests)
        total.update(counts)
        lost.update(dropped)
        late.update(delays)
        excess.extend(delays.values())
    return dict(modes=modes, total=dict(total), distinct_lost=len(lost), distinct_late=len(late),
                late_count=len(excess), median_excess_ns=str(median(excess)))


if __name__ == '__main__':
    folder, *flags = sys.argv[1:]
    check(flags in ([], ['--write']))
    result = summarize(Path(folder))
    target = HERE / 'why100_result.json'
    if flags:
        with target.open('x', encoding='utf8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1, allow_nan=False)
            f.write('\n')
    else:
        check(result == json.loads(target.read_bytes()))
    print(result['total'], result['late_count'], result['median_excess_ns'])
