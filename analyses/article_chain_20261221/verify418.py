"""Recreate sealed non-temporal measurements without replaying the timed trial."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture418 import fixtures, ARMS, digest, require
from phase_outputs418 import compile_outputs


def get(path):
    return json.loads((HERE / path).read_bytes())


def check_counts():
    report = get('results418.json')
    seal = get('seal418.json')
    require(report['seal'] == seal and list(ARMS) == seal['arms'])
    db = sqlite3.connect(':memory:', cached_statements=0)
    outcomes = []
    counts = defaultdict(Counter)
    programs = Counter()
    seen = defaultdict(set)
    try:
        for index, values, field, kind, cmd, cases in fixtures():
            programs[cmd] += 1
            plans = list(db.execute('EXPLAIN ' + cmd, (None,)*4))
            model = compile_outputs(plans)
            require(model is not None)
            def run(x, bit):
                return db.execute(cmd, (*x, bit)).fetchone()
            for k, (offered, changed, later) in enumerate(cases):
                bit = offered ^ changed
                result = run(values, bit)
                recorded = ((result[:1],)*len(ARMS), (result[1:],)*len(ARMS),
                            (result[1:],)*(len(ARMS)*later))
                outcomes.append((values, field, cmd, later, recorded))
                bases = []
                for flag in (0, 1):
                    # Independent values, finite difference by -2, one input at a time.
                    origin = (97, -79, 37)
                    base = run(origin, flag)
                    masks = [0, 0, 0]
                    for i in range(3):
                        x = list(origin)
                        x[i] -= 2
                        for j, v in enumerate(run(x, flag)):
                            if v != base[j]:
                                masks[j] |= 1 << i
                    require(tuple(masks) == model.exact[flag])
                    bases.append((masks[0], masks[1] | masks[2]))
                actual = bases[bit]
                seen[cmd, bit, changed, later].add(bool(field & actual[1]))
                def hit(x):
                    return bool(x[1] & field)
                independent = {(a[0], b[1] | c[2]) for a in model.exact
                               for b in model.exact for c in model.exact}
                supports = dict(joint={actual}, direct={actual}, blind=set(bases),
                                direct_blind=set(bases), independent=independent,
                                syntax={(7, 7)}, proposed={bases[offered]},
                                missing=None, replaced=None)
                for arm, support in supports.items():
                    choices = {False, True} if not support else set(map(hit, support))
                    expected = hit(actual)
                    counts[arm].update(n=1, correct=int(choices == {expected}),
                                       exact=int(support == {actual}), unknown=int(len(choices) > 1),
                                       excluded=int(bool(support) and actual not in support),
                                       wrong=int(expected not in choices),
                                       false_alarm=int(not expected and choices == {True}),
                                       miss=int(expected and choices == {False}))
    finally:
        db.close()
    require(len(programs) == 96 and set(programs.values()) == {2})
    require(len(outcomes) == seal['blocks'] == 1536 and digest(outcomes) == seal['outcomes'])
    require(len(seen) == 768 and all(len(v) == 2 for v in seen.values()))
    scores = report['scores']
    for arm, metrics in counts.items():
        all_rows = scores['all'][arm]
        require(all(all_rows[k] == v for k, v in metrics.items()))
        for g, h in [('warm', 'cold'), ('final', 'later'), ('permitted', 'extra'),
                     ('equal', 'different'), ('stable', 'variable'), ('changed', 'unchanged')]:
            require(all(scores[g][arm][k]+scores[h][arm][k] == v for k, v in all_rows.items()))
        for metric in ('correct', 'exact'):
            for event in ('read', 'use'):
                name = metric+'_'+event
                require(0 <= all_rows[name+'_50us'] <= all_rows[name] <= all_rows[metric])
                require(all_rows[name] <= all_rows['time_'+event] <= all_rows['own_'+event])
                require(report['matched'][arm][name]*2 <= all_rows[name])
    for g, group in report['comparisons'].items():
        for arm, direct in [('joint', 'direct'), ('blind', 'direct_blind')]:
            duel = group[arm]
            for k in ('exact', 'correct', 'exact_read', 'correct_read', 'exact_use', 'correct_use'):
                win, lose, tie = (duel.get(k+'_'+q, 0) for q in ('win', 'loss', 'tie'))
                require(win+lose+tie == report['cases'][g])
                require(win-lose == scores[g][arm][k]-scores[g][direct][k])
    return len(outcomes), len(seen), len(counts)


if __name__ == '__main__':
    print(check_counts())
