"""Retrospective matched action counts. No new trials or efficacy estimate.

Compare the observed rule with the expectation over all permutations of the
same multiset of decisions, globally and then within the 7 dependency groups.
Assumes the fixed-action outcome table is the reference response of a block.
Does not treat its entries as the missing counterfactual timings of other runs.
"""
from fractions import Fraction
import json
from pathlib import Path
import sys

ROOT = Path(__file__).absolute().parent
sys.path.insert(0, str(ROOT))
from kt_set359 import GROUPS, ACTIONS


def expectation(row):
    n, counts = row['n'], row['phase_actions']
    assert n > 0 and set(counts) <= set(ACTIONS) and sum(counts.values()) == n
    assert all(type(count) is int and count >= 0 for count in counts.values())
    assert len({row[a][-1] for a in (*ACTIONS, 'none', 'by_phase', 'by_outlet')}) == 1
    return tuple(sum(Fraction(counts.get(a, 0) * row[a][j], n) for a in ACTIONS)
                 for j in range(4))


def publish(vals):
    return {'exact':[str(x) for x in vals], 'mean':[round(float(x), 3) for x in vals]}


def main():
    source = json.loads((ROOT/'kt_scope.json').read_text('utf8'))
    total = source['all']
    rows = [source[g] for g in GROUPS]
    assert sum(r['n'] for r in rows) == total['n'] == 1152
    for a in ACTIONS:
        assert sum(r['phase_actions'].get(a,0) for r in rows) == total['phase_actions'][a]
    for a in (*ACTIONS,'none','by_phase','by_outlet'):
        assert [sum(r[a][i] for r in rows) for i in range(4)] == total[a]
    combined = expectation(total)
    by_group = {g:expectation(source[g]) for g in GROUPS}
    grouped = tuple(sum(col) for col in zip(*by_group.values(), strict=True))
    assert combined[3] == grouped[3] == total['by_phase'][3]
    assert grouped[0] >= sum(min(r[a][0] for a in ACTIONS) for r in rows)
    # Rows of a single-kind policy are invariant under these permutations.
    for a in ACTIONS:
        for r in rows:
            assert expectation(dict(r, phase_actions={a:r['n']})) == tuple(r[a])
    print(json.dumps(dict(actions=total['phase_actions'],
        observed={a:total[a] for a in ('none','address','by_phase','by_outlet')},
        global_shuffle=publish(combined), within_sets=publish(grouped),
        groups={g:publish(v) for g,v in by_group.items()})))


if __name__ == '__main__':
    main()
