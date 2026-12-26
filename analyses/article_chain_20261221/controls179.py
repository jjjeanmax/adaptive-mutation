"""Sensitivity to the two ordinary reads in frozen series 179u. No worker or private archive."""
from collections import Counter, defaultdict
import json
from random import Random
from statistics import median

import score179t as s
import score179u as paired
from window174 import STEP, LIMIT
from window179 import PIN


def audit():
    s.check(s.digest(s.HERE/'score179u.json') == PIN)
    score = s.c.read('score179u')
    s.check(score['time'] == paired.TIME and STEP == 100 and LIMIT == 250_000_000)
    s.check(s.ARMS == (0, 1, 2, 4) and s.METHODS == ('original', 'fast'))
    modes = ('single', 'bursts')
    rows = {m: Counter() for m in modes}
    runs = {m: defaultdict(Counter) for m in modes}
    spacing = defaultdict(list)
    width = defaultdict(list)
    # verified checks every stored permutation against this same random stream.
    # Consume it in full, including the conditions outside this diagnostic.
    rng = Random(paired.run.SEED)
    for i, tag, _, _, tape in s.verified(paired.run, 'times179u', paired.TIME):
        mode, size = tag.split('/')
        for first, second, messages in tape:
            order = list(s.ARMS)
            rng.shuffle(order)
            if mode not in modes or size != '256':
                continue
            counts = rows[mode]
            fast = messages[1][2][0][1]  # identical clocks for all three masks
            n0 = n4 = 0
            for j, (a, b, row) in enumerate(zip(first, second, fast, strict=True)):
                x, y = a[7], b[7]  # LOW, measured from each arm's own opening
                entry = row[1]
                own = min(row[4], row[7], LIMIT)
                ok0 = entry + STEP < min(own, x)
                ok4 = entry + STEP < min(own, y)
                window = s.bounds(row, x, y)
                s.check((ok0, ok4) == (window['primary_possible'], window['alternative_possible']))
                n0 += ok0
                n4 += ok4
                # Ordinary reads have BEGIN but no trace callback. This is a
                # necessary clock condition only, never a delivered estimate.
                spacing[mode].append(abs(x-y))
                width[mode].append(x-a[0])
                counts.update(n=1, self_possible=entry+STEP < own,
                              primary_possible=ok0, alternative_possible=ok4,
                              both_possible=ok0 and ok4, either_possible=ok0 or ok4,
                              only_0=ok0 and not ok4, only_4=ok4 and not ok0,
                              aa_00=a[0]+STEP < x, aa_44=b[0]+STEP < y,
                              aa_04=a[0]+STEP < y, aa_40=b[0]+STEP < x,
                              first_closed=entry >= x, closed_by_begin=row[0] >= x,
                              later=j > 0, later_too_short=j > 0 and entry+STEP >= own)
            # One control per entire group. Count both extremes without
            # selecting a different deadline for the reported estimator.
            counts.update(groups=1, changed_groups=n0 != n4,
                          minimum=min(n0, n4), maximum=max(n0, n4))
            early, late = (n0, n4) if order.index(0) < order.index(4) else (n4, n0)
            runs[mode][i].update(early=early, late=late)
            counts.update(early=early, late=late)

    sizes = [score['scores'][f'single/256/last/fast/q{q}']['n'] for q in range(6)]
    required = [(4*n+4)//5 for n in sizes]
    for mode, counts in rows.items():
        base = score['windows'][mode+'/256/fast']
        for key in ('n', 'primary_possible', 'alternative_possible', 'both_possible',
                    'either_possible', 'self_possible', 'first_closed'):
            s.check(counts[key] == base[key])
        s.check(counts['n'] == 6088 and counts['groups'] == 5120 and len(runs[mode]) == 12)
        s.check(counts['minimum'] >= counts['both_possible'])
        s.check(counts['maximum'] <= counts['either_possible'])
        s.check(counts['minimum']+counts['maximum'] == counts['early']+counts['late']
                == counts['primary_possible']+counts['alternative_possible'])
        counts['early_more_runs'] = sum(r['early'] > r['late'] for r in runs[mode].values())
        counts['median_abs_low_gap_ns'] = median(spacing[mode])
        counts['median_low_minus_begin_0_ns'] = median(width[mode])
        cells = [score['scores'][f'{mode}/256/last/fast/q{q}']['n'] for q in range(6)]
        s.check(cells == sizes and sum(cells) == counts['n'])
        counts['pooled_needed'] = (4*counts['n']+4)//5
        counts['phase_needed'] = sum(required)
        counts['gap_to_phase_total'] = counts['phase_needed'] - counts['maximum']
    return dict(time=paired.TIME, score=PIN, sizes=sizes, required=required,
                controls=rows)


if __name__ == '__main__':
    print(json.dumps(audit(), sort_keys=True, indent=2))
