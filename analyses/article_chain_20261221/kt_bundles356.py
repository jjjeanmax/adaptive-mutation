"""Paired, exploratory bundle comparison on the previously checked 106 inventory."""
from itertools import combinations
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from kt_pairs355 import source
from kt_scope import require

KINDS = ('address','path','key')
SETS = ['none'] + ['+'.join(x) for count in (1,2,3) for x in combinations(KINDS,count)]
FULL = SETS[-1]


def evaluate(root):
    plans, rows = source(root)
    expected = json.loads((HERE/'kt_scope.json').read_bytes())['all']
    result = {}
    for rule in SETS + ['by_outlet','by_phase','by_cover']:
        data = [v[rule] for v in rows.values()]
        if rule in SETS:
            require(all(r[4] == rule for r in data), 'unexpected executed action')
        totals = [sum(r[j] for r in data) for j in range(4)]
        require(len(data) == 1152 and totals[-1] == 32144, 'cohort')
        if rule in expected:
            require(totals == expected[rule], 'mismatch with prior check')
        result[rule] = totals
    pairs = {}
    for rule in SETS[:-1] + ['by_outlet','by_phase','by_cover']:
        paired = [(r[rule],r[FULL]) for r in rows.values()]
        pairs[rule] = dict(delayed=sum(a[0] and not b[0] for a,b in paired),
                           reverse=sum(b[0] and not a[0] for a,b in paired),
                           recovered=sum(a[0] and not b[0] and b[1] for a,b in paired),
                           extra_late=sum(b[2]-a[2] for a,b in paired))
        require(pairs[rule]['delayed']-pairs[rule]['reverse'] ==
                result[rule][0]-result[FULL][0], 'discordance')
    return dict(order=['on_time','at_end','regular_late','regular_n'], n=len(plans),
                totals=result, compare_to_full=pairs)


if __name__ == '__main__':
    data = evaluate(Path(sys.argv[1]))
    f = HERE/'kt_bundles356.json'
    if sys.argv[2:] == ['--record']:
        with f.open('x',encoding='utf8',newline='\n') as out:
            out.write(json.dumps(data,indent=2)+'\n')
    else:
        require(not sys.argv[2:] and json.loads(f.read_bytes()) == data, 'wrong aggregate')
    print(data['totals'], data['compare_to_full']['by_phase'])
