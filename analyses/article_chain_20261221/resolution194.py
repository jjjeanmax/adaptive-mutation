"""Necessary evidence resolution at the 80/5 phase criteria. No fitted rules."""
from collections import Counter, defaultdict
import sys
import score193b as s
from prepare135 import save, check


def minimum(pairs, n):
    """Two active roles each have n total cases. Each overlaps q0 in pairs cases.

    Each separated pair can earn two successes in the most optimistic case.
    An unresolved pair can earn at most one, costing an exclusion on its twin.
    Count integer possibilities with a joint budget for q0, even allowing an
    oracle to distinguish different pairs within an observed cell.
    """
    check(0 < pairs and n == 2*pairs)
    need = (4*n+4)//5
    cap = n//20
    # t[i] pairs distinguished within arm i. z[i] q0 singles, a[i] active
    # singles among the remaining pairs. For feasibility it suffices to
    # choose the smallest possible a and the largest remaining z.
    options = []
    for t in range(pairs+1):
        a = max(0, need-(n-pairs)-t)
        z = min(cap, pairs-t-a)
        if z >= 0 and a <= cap:
            options.append((t, z, a))
    eligible = [(u[0]+v[0], u, v) for u in options for v in options
                if u[2]+v[2] <= cap and sum(u[:2])+sum(v[:2]) >= need]
    amount, first, second = min(eligible, key=lambda x:(x[0], abs(x[1][0]-x[2][0])))
    check(amount == need-2*cap)
    return dict(n=n, needed=need, cap=cap, min_split=amount, witness=[first,second],
                correct=[amount+first[1]+second[1], n-pairs+first[0]+first[2],
                         n-pairs+second[0]+second[2]],
                excluded=[first[2]+second[2],first[1],second[1]])


def evidence():
    jobs, calls = s.load()
    observed = defaultdict(Counter)
    for rid, job in jobs.items():
        s.verify(job, calls[rid])
        if not job[4]:
            continue
        _, control, full, prepared = calls[rid]
        check(control[8:10] == full[8:10] == prepared[8:10])
        a, b = prepared[8:10]
        observed[job[5], *a, *b][job[6]] += 1
    patterns = Counter(tuple(sorted(counts.items())) for counts in observed.values())
    check(patterns == Counter({((0,108),(3,108)):4, ((0,108),(5,108)):4,
                               ((3,108),):4, ((5,108),):4}))
    bound = minimum(432,864)
    # A surviving whole cell costs 108 exclusions for an attempted singleton.
    check(108 > bound['cap'])
    cells = (bound['needed'] + 107)//108
    return dict(source=s.PIN, classes=sorted([list(k), v] for k,v in observed.items()),
                order=[0,3,5], paired=bound, required_whole_cells=cells,
                whole_cell_pairs=108*cells, max_correct_no_new=[0,432,432])


if __name__ == '__main__':
    save('resolution194',evidence(),sys.argv[1:])
