"""Finite-sample oracle bounds. No use in the online estimator."""
from collections import Counter, defaultdict
from audit import PHASES, SEALS, archives, check, replay


def grouped(rows):
    groups = defaultdict(lambda: [Counter(), Counter()])
    for r in rows:
        for i, label in enumerate(r['labels']):
            groups[r['projection']][i][label] += 1
    return groups


def deterministic(groups, budgets, steps):
    """Choose one label or keep both for each cell. Exact integer budgets."""
    states = {(0,)*(len(budgets)*len(steps)): 0}
    for projection, hist in groups.items():
        labels = ('q0', 'q'+str(projection[0]))
        if len(hist[0]) == 1:
            gain = sum(hist[0].values())
            states = {k:c+gain for k,c in states.items()}
            continue
        new = dict(states)
        for label in labels:
            loss = tuple(hist[s][q] if q != label else 0 for s in steps for q in PHASES)
            for spent, c in states.items():
                total = tuple(a+b for a,b in zip(spent, loss))
                if all(n <= budgets[q] for n,q in zip(total, tuple(PHASES)*len(steps))):
                    new[total] = max(new.get(total, 0), c+hist[steps[0]][label])
        states = new
    return max(states.values())


def certificate(rows):
    groups = grouped(rows)
    totals = [Counter(r['labels'][s] for r in rows) for s in (0,1)]
    check(totals[0] == totals[1] == dict(q0=1200, **{q:240 for q in PHASES[1:]}), 'support')
    budgets = {q:n//20 for q,n in totals[0].items()}
    # In a mixed group each singleton earns at most 2 correct for 1 exclusion.
    # For a shared decision across both times, total gain equals total loss.
    pure = 0
    earned = [[Counter(), Counter()] for _ in range(3)]
    lost = [[Counter(), Counter()] for _ in range(3)]
    for projection, hist in groups.items():
        labels = ('q0', 'q'+str(projection[0]))
        check(all(set(h) <= set(labels) for h in hist), 'support per cell')
        mixed = len(hist[0]) == 2
        if mixed:
            a,b = labels
            check(sorted(hist[0].values()) == [40,80] and
                  hist[0][a] == hist[1][b] and hist[0][b] == hist[1][a], 'opposite majorities')
        else:
            check(hist[0] == hist[1] and sum(hist[0].values()) == 40, 'pure cell')
            pure += 40
        # Exact weights in tenths. First two witnesses use one moment at a time.
        for s,h in enumerate(hist):
            majority = max(h, key=h.get)
            for rule,num in enumerate((3,9,1)):
                for q,count in h.items():
                    earned[rule][s][q] += count*(num if mixed else 10)
                    if mixed and q != majority and rule < 2:
                        earned[rule][s][q] -= count*num
                    if mixed and (q != majority or rule == 2):
                        lost[rule][s][q] += count*num
    budget = sum(budgets.values())
    target = 4*len(rows)//5
    check((target-pure) % 2 == 0, 'integer lower bound')
    frontier = [(pure + 2*budget, budget), (target, (target-pure)//2), (pure + budget, budget)]
    for rule,(correct,excluded) in enumerate(frontier):
        for s in (0,1):
            for q,n in totals[s].items():
                check(earned[rule][s][q]*len(rows) == 10*correct*n and
                      lost[rule][s][q]*len(rows) == 10*excluded*n, 'matching witness')
    return dict(groups=len(groups), pure=pure, support=len(rows),
                unrestricted=[sum(max(h[s].values()) for h in groups.values()) for s in (0,1)],
                integer=[deterministic(groups, budgets, t) for t in ((0,), (1,), (0,1))],
                expected_correct_and_excluded=frontier)


if __name__ == '__main__':
    for node in SEALS:
        print(node, certificate(replay(*archives(node))))
