"""Audit one-class ceilings and clock-order sensitivity, without changing predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import reference_order146 as chronology
from score158b import b, check, digest, read, save, update, quality, reference, HERE, SEAL


def max_hits(pairs, budget):
    """0/1 choice of entire feature cells. Each cell can be selected once."""
    check(type(budget) is int and budget >= 0)
    dp = [0]*(budget+1)
    for hits, errors in pairs:
        check(type(hits) is int and type(errors) is int and min(hits, errors) >= 0)
        if hits:
            for j in range(budget, errors-1, -1):
                dp[j] = max(dp[j], dp[j-errors]+hits)
    return dp[-1]


def ceilings(grid):
    # For q, ignore every other constraint but one competitor's error budget.
    # An upper bound, not a simultaneous optimum or a proposed way to classify.
    totals = [sum(t[x] for t in grid.values()) for x in range(6)]
    check(min(totals)>0)
    result = {}
    for q,n in enumerate(totals):
        upper,k = min((max_hits(((t[q],t[z]) for t in grid.values()),m//20),z)
                      for z,m in enumerate(totals) if z != q)
        target = (4*n+4)//5
        result[f'q{q}'] = dict(n=n, needed=target, upper=upper, other=k,
                               budget=totals[k]//20, impossible=upper<target)
    return result


def audit(root):
    chronology.provenance(root)
    check(digest(HERE/'sealed158b.json')==SEAL)
    sealed = read('sealed158b')
    check(digest(HERE/'model158b.json')==sealed['model'])
    check(sealed['archive']==b.m.PUBLIC_SHA)
    model = b.load()
    grids, scores = defaultdict(lambda:defaultdict(Counter)),defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    for i,run in enumerate(b.m.source(root)):
        answers = list(b.answers(list(b.source(run)), 'clean', i, model))
        check(b.seal(answers)==sealed['entries'][f'clean/{i}'])
        tags = chronology.ordering(run, stats=counts)
        for (vec,outputs),x,tag in zip(answers,reference(run),tags,strict=True):
            for clock,q in [('stamp',x[3]),('order',x[4] if tag=='before' else x[3])]:
                for j,name in enumerate(b.VIEWS):
                    k = f'{clock}/{name}'
                    grids[k][vec[j]][q] += 1
                    mask = outputs[j][0]
                    update(scores[k][f'q{q}'],mask,q)
                    update(scores[k]['all'],mask,q)
    baseline = read('score158b')
    for name in b.VIEWS:
        pre = baseline['groups'][f'clean/{name}/chosen']
        check(all(row==pre[key] for key,row in scores['stamp/'+name].items()))
    check(all(v['all']['total']==6088 for v in scores.values()))
    return dict(source=SEAL, counts=counts, cells={k:len(g) for k,g in grids.items()},
                ceilings={k:ceilings(g) for k,g in grids.items()}, scores=scores,
                criteria={k:quality(v) for k,v in scores.items()})


if __name__=='__main__':
    save('limits158',audit(Path(sys.argv[1])),sys.argv[2:])
