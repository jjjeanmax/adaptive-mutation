"""What can a fixed policy using only an unordered set of dependency kinds explain?

Retrospective arithmetic on seven disjoint subsets of choice106. The subsets
refer to the planned A/B alternatives, never an agent's complete knowledge.
Do not use the outcomes for tuning or prospective policy decisions.
"""
import json
from pathlib import Path
from itertools import combinations

ROOT = Path(__file__).absolute().parent
ACTIONS = ('address','key','path')
GROUPS = tuple('+'.join(c) for size in (1,2,3) for c in combinations(ACTIONS,size))


def main():
    source = json.loads((ROOT/'kt_scope.json').read_text('utf8'))
    totals = json.loads((ROOT/'kt_bundles356.json').read_text('utf8'))['totals']
    for action in ('none', *ACTIONS, 'by_outlet', 'by_phase'):
        sum_by_group = [sum(source[g][action][i] for g in GROUPS) for i in range(4)]
        assert sum_by_group == source['all'][action] == totals[action]
    for g in GROUPS:
        v = source[g]
        assert sum(v['phase_actions'].values()) == v['n']
        assert all(v[a][0] == v['none'][0] for a in ACTIONS if a not in g.split('+'))
    result = {}
    for d in (1,2,3,'all'):
        selected = [source[g] for g in GROUPS if d=='all' or len(g.split('+'))==d]
        def count(action, col=0):
            return sum(r[action][col] for r in selected)
        optimum = [min(ACTIONS, key=lambda a:(r[a][0],r[a][2])) for r in selected]
        change = [sum(r[a][i] for r,a in zip(selected,optimum)) for i in range(4)]
        assert change[0] <= min(count(a) for a in ACTIONS)
        result[str(d)] = dict(
            blocks=sum(r['n'] for r in selected), unchanged=count('none'),
            hindsight_by_set=change, direct=[count('by_outlet',i) for i in range(4)],
            phase=[count('by_phase',i) for i in range(4)],
            set_minus_direct=change[0]-count('by_outlet'),
            set_minus_phase=change[0]-count('by_phase'),
            phase_choices_outside_set=sum(n for g in GROUPS
                    if d=='all' or len(g.split('+'))==d
                    for a,n in source[g]['phase_actions'].items() if a not in g.split('+')))
    assert sum(result[str(i)]['blocks'] for i in (1,2,3))==result['all']['blocks']==1152
    print(json.dumps(result, indent=2))


if __name__=='__main__':
    main()
