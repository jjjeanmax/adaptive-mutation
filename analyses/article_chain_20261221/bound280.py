"""Exact observation laws for a uniformly sampled synthetic two-lane session.

No clock, label side channel, order across sessions or role-dependent timing.
No independent second draw when reading part two of the same operation.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import sys

import capture278 as c
from capture278 import HERE, LAB, check, digest
from phase_request_commit_history import ARMS, ORDER, replay


ROLES = (0, 3, 5)
MODES = ('corrected', 'persisted', 'shared')
OUT = HERE/'bound280.json'
ROOT = LAB/'workflow_phase_review/change_trial'
SEALED = {
    'eve_pairs_grant.py': '87bfc479593a339a7466c1e92f97ce42e4fd4900513b50fa046042e6048c72a3',
    'eve_usage_executor.py': '80d69c6c2092d64632a3efa7184aedded549618d419a4ac2777b885680635fec',
    'eve_usage.py': '5db759e0cc80817837a442aa73a37b5b5b9de677b7b7f638b5f7cf2b163bc76b',
}


def histories(first, second):
    # Draw four independent coins, including unused ones. All 81*16 outcomes
    # have equal mass, even though the number of routine tasks is variable.
    for roles in product(ROLES, repeat=4):
        for coins in product((3,5), repeat=4):
            observed = []
            for v, _, lane in ORDER:
                i = 2*(v-1)+lane
                mode = first if v==1 else second
                d = roles[i] or coins[i]
                final = {'persisted':d, 'shared':0, 'corrected':roles[i]}[mode]
                observed.append((d,final))
            yield roles,tuple(observed)


def table(first, second):
    laws = [defaultdict(Counter) for _ in ORDER]
    for roles,observed in histories(first, second):
        for i,(v,_,lane) in enumerate(ORDER):
            laws[i][observed[:i+1]][roles[2*(v-1)+lane]] += 1
    return laws


def law(cells):
    n = 432
    check(all(sum(c[q] for c in cells.values())==n for q in ROLES))
    distance = {f'q{i}_q{j}': str(Fraction(sum(abs(c[i]-c[j]) for c in cells.values()),2*n))
                for i,j in ((0,3),(0,5),(3,5))}
    mixture = sum(abs(2*c[0]-c[3]-c[5]) for c in cells.values())
    return dict(keys=len(cells), best_correct=sum(max(c.values()) for c in cells.values()),
                mass=3*n, pair_tv=distance, routine_vs_mixture_tv=str(Fraction(mixture,4*n)))


def bound(assumption):
    # Oracle set from all possible worlds sharing each prefix. Do not select
    # a most likely world, or use votes from the model in constructing sets.
    worlds = defaultdict(int)
    tables = {}
    for first,second in product(MODES,repeat=2):
        if assumption == 'session' and first != second:
            continue
        t = table(first,second)
        if first==second:
            tables[first] = [law(cells) for cells in t]
        for cells in t:
            for prefix, labels in cells.items():
                worlds[prefix] |= sum(1<<q for q in labels)
    exact = 0
    narrow = 0
    unsafe = 0
    for prefix, valid in worlds.items():
        seen = replay(prefix + (None,)*(8-len(prefix)))[len(prefix)-1]
        answer = seen[ARMS.index(assumption)]
        check(answer==valid)
        exact += 1
        narrow += valid.bit_count()==1
        unsafe += bool(valid & ~seen[ARMS.index('session')])
    return dict(prefixes=len(worlds), equality=exact, singletons=narrow,
                incompatible_session_prefixes=unsafe),tables


def certificate():
    # In a cell, output a singleton or leave all classes possible.
    # Weights (2,1/2,1/2) charge mistakes by true class. Check the bound
    # directly at every possible history, including both repeated pages.
    weights = {0:4, 3:1, 5:1}  # doubled
    cells_tested = 0
    for mode in ('shared','persisted'):
        for cells in table(mode,mode):
            for mass in cells.values():
                for q in ROLES:
                    check(2*mass[q] <= sum(weights[t]*mass[t] for t in ROLES if t!=q))
                    cells_tested += 1
    alpha = Fraction(1,20)
    # Attainment for randomized rules in expectation only. Assign q0 with
    # probability alpha, draft role with alpha, all roles otherwise.
    for q in ROLES:
        good = bad = Fraction(0)
        for draft in (3,5):
            prob = Fraction(1,2) if q==0 else Fraction(int(q==draft))
            for guess in (0,draft):
                good += prob*alpha*(guess==q)
                bad += prob*alpha*(guess!=q)
        check(good==bad==alpha)
    return dict(doubled_error_weights=weights, inequalities=cells_tested,
                best_mean_unique_before_time_at_error_limit=str(alpha))


def score():
    for name,pin in SEALED.items():
        check(digest(ROOT/name)==pin)
    check(digest(HERE/'score280b.json')=='ffe8a821e190ffb918508c4b2dae39da556228a31774024374d94a51afb94fc5')
    totals = json.loads((HERE/'score280b.json').read_bytes())['conflicts']
    pairs = {}
    for q in (3,5):
        n = sum(r['totals'][f'pairs_q0_q{q}'] for r in totals.values())
        check(all(r['arms']['session/all']['differing']==0 for r in totals.values()
                  if r['totals']['mixed_groups']))
        pairs[f'q0_q{q}'] = dict(n=n, changed_session=0,
                                  necessary_distinct=(4*n+4)//5 - n//20)
    stable, dist = bound('session')
    changed, second = bound('version')
    check(dist == second)
    for mode,cuts in dist.items():
        different = mode=='corrected'
        for point in cuts:
            check(point['routine_vs_mixture_tv']==('1' if different else '0'))
            check(point['pair_tv']['q3_q5']=='1')
            check(all(point['pair_tv'][k]==('1' if different else '1/2')
                      for k in ('q0_q3','q0_q5')))
            check(point['best_correct']==(1296 if different else 864))
    return dict(certificate=certificate(), equal_mass_outcomes=1296, order=ORDER, roles=ROLES,
                per_position=dist, fixed=stable, changes_at_version=changed,
                conditional_pair_requirement=pairs, required_tv=str(Fraction(4,5)-Fraction(1,20)),
                code={**SEALED, **{p.name:digest(p) for p in (Path(__file__),
                      HERE/'PLAN280C.md',LAB/'phase_request_commit_history.py')}},
                empirical_accuracy=None, corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw = json.dumps(score(),sort_keys=True,indent=2)+'\n'
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    check(OUT.read_text('utf8')==raw)
    print(digest(OUT))
