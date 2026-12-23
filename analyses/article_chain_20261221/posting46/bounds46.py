"""Bounds conditional on the visible relations and empirical EVE distribution."""
from collections import Counter, defaultdict
import sys
import json

from replay46 import HERE, INDEX, ROLES, check, primary, replay
sys.path.insert(0,str(HERE.parent/'write45'/'limits'))
from limits import signature


def tag(data):
    need, reserve = data['need'], data['reserve']
    if need is None:
        return 'no_need'
    if reserve is None:
        return 'no_reserve'
    wanted = [r[0] for r in need['rows'] if r[1]==need['ref']]
    if len(wanted)!=1:
        return 'tie'
    return 'same' if wanted[0]==reserve['cell'] else 'different'


def cells(folder):
    result = defaultdict(lambda: defaultdict(Counter))
    for row, (_,truth,_,_) in zip(primary(folder)[1],replay(folder),strict=True):
        prefix = row['input']
        old = signature(prefix)
        extra = tag(prefix)
        for role, q in zip(ROLES,truth):
            for source, key in [('base',old),('added',old+(extra,))]:
                result[role,source][key][int(q!='q0')] += 1
    return result

def audit(table):
    """Match the upper bound with a feasible rule per question on this archive."""
    pure = Counter()
    predicted = Counter()
    errors = Counter()
    total = Counter()
    mandatory = 0
    mixed = defaultdict(list)
    for k,c in sorted(table.items()):
        j,a,b = k[0],c[0],c[1]
        total[0] += a
        total[j] += b
        mandatory += max(a,b)
        if a*b==0:
            pure[0] += a
            pure[j] += b
        else:
            mixed[j].append((a,b))
    check(total==Counter({0:960,1:192,2:192,3:192,4:192,5:192}))
    # For q0 predictions in mixed cells, every gain of a consumes b errors.
    upper = pure[0]
    predicted.update(pure)
    for j,cells_j in mixed.items():
        check(pure[j]*5==pure[0])
        # Solve the exact packing problem for q0 with a separate budget
        # for errors on each qj. The opposite classes still need a witness.
        cap = total[j]//20
        best = [0]*(cap+1)
        for a,b in cells_j:
            for room in range(cap,b-1,-1):
                best[room] = max(best[room],a+best[room-b])
        upper += best[cap]
        if not best[cap]:
            continue
        if all(a==b for a,b in cells_j):
            gain, cost, times = 3, 3, 3
        else:
            gain, cost, times = 8, 4, 2
        check(best[cap]==times*gain)
        # Construct a rule, using disjoint signatures, not individual rows.
        choices = cells_j.copy()
        for _ in range(times):
            choices.remove((gain,cost))
            choices.remove((cost,gain))
            predicted[0] += gain
            errors[j] += cost
            predicted[j] += gain
            errors[0] += cost
    check(upper==predicted[0] and set(mixed)==set(range(1,6)))
    check(all(20*errors[j]<=n and predicted[j]*960==upper*n for j,n in total.items()))
    return dict(cells=len(table),mixed=sum(map(len,mixed.values())),pure=sum(pure.values()),
                forced_correct=mandatory,correct_at_five=[predicted[i] for i in range(6)],
                excluded_at_five=[errors[i] for i in range(6)],worst=[upper,960])


def compare():
    tables = [cells(HERE/node) for node in INDEX]
    check(tables[0]==tables[1])
    out = {}
    for (role,source),table in tables[0].items():
        if role=='final':
            check(all(c[0]==c[1] for c in table.values()))
        row = audit(table)
        check(row['forced_correct']*5<4*1920)
        out[role+'/'+source] = row
    return out


if __name__=='__main__':
    result = compare()
    check(result==json.loads((HERE/'bounds.json').read_bytes()))
    print(result)
