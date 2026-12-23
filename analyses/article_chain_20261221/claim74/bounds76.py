"""Retrospective bounds on the open-choice primary jobs of the sealed series 74.

Run python -B -I claim74/bounds76.py from the analysis directory. A rule must
give the same phase set for equal signatures. Neither the labels, the control
window nor the elapsed times are features. Optimizing on the archived labels
gives an upper bound for this projection, not a prospective performance score.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from windows74 import LIMIT, archive, check, reference
else:
    from .windows74 import LIMIT, archive, check, reference


PHASES = tuple(f'q{i}' for i in range(6))


def signature(frame, lane, actual, copy):
    """Relabel by equality to the observed destination, own task first.

    Keep the restrictions and both receipts as two channels. In particular
    a missing receipt differs from a receipt for the other attempt. A stale
    revision is visible but is not evidence of a current restriction.
    """
    keys, units = frame['keys'], set(frame['units'])
    dest = frame['destination'][lane]
    check(len(units) == 2 and dest in units and keys[0] != keys[1], 'pair')
    restrictions, receipts = [], []
    for j in (lane, 1-lane):
        row = frame['ledger'][j]
        check(row['attempt'] == keys[j] and row['revision'] in (1, 2)
              and set(row['allowed']) <= units, 'restriction')
        restrictions.append((row['revision'], tuple(sorted(u == dest for u in row['allowed']))))
        msg = frame['receipts'][j]
        if msg is None:
            receipts.append(None)
        else:
            check(msg['attempt'] in keys and msg['revision'] == 2 and msg['unit'] in units, 'receipt')
            receipts.append((msg['attempt'] == keys[j], msg['unit'] == dest))
    return tuple(actual['values']), tuple(copy['bits']), tuple(restrictions), tuple(receipts)


def checkpoints(frame, job, control, update):
    """Preserve the measured package's delivery times, not those of a new rule."""
    at, received = job['actual']['at'], update['received']
    check(frame['stamp'] < update['lookup'] <= job['opened'] <= job['start'] <= at
          < update['receipt'] <= update['issued'] <= received <= job['finish'], 'clock order')
    span = control['committing'] - control['actual']['at']
    check(span >= 0, 'control span')
    def timely(t):
        return (t - job['opened'] <= LIMIT and t < frame['stamp'] + LIMIT
                and t < job['committing'] and t - at < span)
    return tuple(int(timely(t)) for t in (at, update['receipt'], update['issued'], received))


def observations():
    plan, rows = archive()  # Verify all seven hashes, the observation seal and the full grid.
    owners = {tuple(o['attempt']): o['chain'][0] for o in rows['owner']}
    work = {(run['tag'], tuple(job['attempt'])): (job, run['ids'])
            for run in rows['receiver'] for job in run['work']}
    check(len(owners) == len(rows['owner']) == 3840 and len(work) == 7680, 'attempts')
    seen = set()
    for i, (cfg, draw, event) in enumerate(zip(plan['plan'], plan['rolls'], rows['observed'], strict=True)):
        if cfg[3] != 'open':
            continue
        lane = draw[0]
        frame = event['frame']
        key = tuple(frame['keys'][lane])
        check(event['index'] == i and lane in (0, 1) and key not in seen, 'primary key')
        seen.add(key)
        job, ids = work['measured', key]
        control, plain_ids = work['plain', key]
        update = event['measured']['updates'][lane]
        actual, copy = job['actual'], update['copy']
        check(copy == job['prepared'] and copy['attempt'] == actual['attempt'] == list(key)
              and copy['version'] == actual['version'] == 2 and copy['at'] < update['receipt']
              and copy['page'] == actual['page'] and copy['base'] == actual['value'], 'visible copy')
        sig = signature(frame, lane, actual, copy)
        cuts = checkpoints(frame, job, control, update)
        other = work['measured', tuple(frame['keys'][1-lane])][0]
        overlap = max(job['start'], other['start']) < min(actual['at'], other['actual']['at'])
        truth = reference(job, ids, owners[key], cfg[2])
        check(truth == reference(control, plain_ids, owners[key], cfg[2])
              and truth[1] == frame['destination'][lane], 'paired reference')
        # With both allocations allowed (or no current restriction), union
        # with any set supported by the receipts cannot narrow the allocation.
        check(all(rev == 1 or allowed == (False, True) for rev, allowed in sig[2]), 'open ledger')
        check(update['answers']['bounded']['phases'] == ['q0', f'q{truth[0]}'], 'recorded ambiguity')
        yield sig, truth[2], cuts, overlap


def maximum(groups, caps, timed):
    """Exact dynamic program indexed by exclusions per phase.

    A singleton outside the group's observed labels is dominated by keeping
    all candidates. So is an ambiguous set omitting any of the true labels.
    A tied group cannot be split. For every choice, including late answers,
    count exclusions against the full group. Only the reward changes by time.
    """
    zero = (0,) * len(PHASES)
    best = {zero: 0}
    for counts, timely in groups:
        gain = timely if timed else counts
        after = dict(best)  # Keep all candidates, no reward and no exclusions.
        for label in counts:
            cost = tuple(0 if p == label else counts[p] for p in PHASES)
            for spent, score in best.items():
                new = tuple(a+b for a, b in zip(spent, cost))
                if all(n <= cap for n, cap in zip(new, caps)):
                    after[new] = max(after.get(new, 0), score + gain[label])
        best = after
    return max(best.values())


def bounds(groups, caps, timed):
    # Without an exclusion cap the groupwise maximum is attainable. Multiple
    # labels tied for first place give the same total, not a unique predictor.
    scores = [timely if timed else counts for counts, timely in groups]
    unrestricted = sum(max(g.values(), default=0) for g in scores)
    # Independent check specific to this archive. Predicting q0 on a mixed
    # group costs 16 exclusions of qj (budget 3). The reverse costs 16 of q0
    # (budget 16). Thus at most one mixed group can contribute a singleton.
    pure = sum(sum(g.values()) for g in scores if len(g) == 1)
    extra = max(g[p] for g in scores if len(g) == 2 for p in g if p != 'q0')
    constrained = maximum(groups, caps, timed)
    check(constrained == pure + extra, 'capacity certificate')
    return dict(unrestricted=unrestricted, per_phase_cap=constrained,
                pure_reward=pure, best_allowed_mixed_reward=extra,
                mixed_ties=sum(len(g) == 2 and len(set(g.values())) == 1 for g in scores))


def report():
    cells = defaultdict(lambda: (Counter(), Counter()))
    totals, in_time = Counter(), Counter()
    stages = defaultdict(Counter)
    for sig, label, cuts, overlap in observations():
        stages[label].update(dict(zip(('result', 'observer', 'issue', 'receipt'), cuts, strict=True)))
        stages[label]['overlap'] += int(overlap)
        timely = cuts[-1]
        counts, early = cells[sig]
        counts[label] += 1
        early[label] += int(timely)  # Preserve zeroes for all-late labels.
        totals[label] += 1
        in_time[label] += int(timely)
    check(tuple(totals[p] for p in PHASES) == (320, 64, 64, 64, 64, 64), 'open cohort')
    groups = list(cells.values())
    mixed = Counter(tuple(sorted(c.items())) for c, _ in groups if len(c) > 1)
    check(mixed == Counter({(('q0', 16), (p, 16)): 2 for p in PHASES[1:]}), 'mixed cells')
    caps = tuple(totals[p] // 20 for p in PHASES)
    baseline = json.loads(Path(__file__).with_name('full.json').read_bytes())['access']['open']
    check(baseline['ambiguous'] == sum(totals.values()) == baseline['n']
          and sum(in_time.values()) == baseline['n'] - baseline['late'], 'published open counts')
    check(len(cells) == 60 and sum(stages.values(), Counter()) ==
          Counter(result=640, observer=639, issue=622, receipt=459, overlap=545), 'stage totals')
    unlimited, fixed = bounds(groups, caps, False), bounds(groups, caps, True)
    check([(b['unrestricted'], b['per_phase_cap']) for b in (unlimited, fixed)]
          == [(480, 336), (356, 245)], 'archive ceilings')
    return dict(cohort='claim74/full open primary only', n=sum(totals.values()), stages=dict(stages),
                groups=len(groups), mixed_groups=sum(mixed.values()),
                mixed_counts=[dict(groups=n, per_group=dict(g)) for g, n in sorted(mixed.items())],
                per_phase={p: dict(n=totals[p], delivered_in_window=in_time[p],
                                   required=(4*totals[p]+4)//5, max_exclusions=cap)
                           for p, cap in zip(PHASES, caps)},
                observed_bounded=baseline, delivered_in_window=sum(in_time.values()),
                without_deadline=unlimited, fixed_archive_windows=fixed)


if __name__ == '__main__':
    print(json.dumps(report(), sort_keys=True, indent=2))
