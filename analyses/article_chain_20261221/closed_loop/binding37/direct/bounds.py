"""Post-hoc exact ceilings on one task's four reports and operation only."""
from collections import Counter, defaultdict
import json

from verify import load, check, SEALS
from live import AGE, PHASES

FIELDS = ('dispatch','descriptor','header','direct')


def project(applied, op):
    """No condition, reference, peer, identifier, timestamps or future version."""
    states = {('q0',):'0', (op,):'1', ('q0',op):'?'}
    return ''.join(states[tuple(applied[n])] for n in FIELDS)


def ceiling(rows):
    counts = Counter()
    cells = defaultdict(Counter)
    expired = 0
    for r in rows:
        op = 'q'+str(r['op'])
        label = r['q']
        check(op in PHASES[1:] and label in ('q0',op), 'operation scope')
        counts[label] += 1
        if r['age'] >= AGE:
            expired += 1
            continue
        cells[op,project(r['applied'],op)][label] += 1
    budgets = {q:counts[q]//20 for q in PHASES}
    required = {q:(4*counts[q]+4)//5 for q in PHASES}
    mixed = []
    pure = Counter()
    for (op,key),hist in sorted(cells.items()):
        if len(hist)==1:
            pure.update(hist)
        else:
            mixed.append((op,key,hist['q0'],hist[op]))
    free = sum(max(h.values()) for h in cells.values())
    # In each mixed cell, choosing q0 would exceed the corresponding nonzero
    # class's entire exclusion budget. Verify this data-specific reduction.
    check(all(nj>budgets[op] for op,_,_,nj in mixed), 'requires a multi-budget solver')
    # Choose qj (cost n0, reward nj) or preserve both possibilities.
    best = {0:0}
    for _,_,n0,nj in mixed:
        for cost,gain in list(best.items()):
            if cost+n0 <= budgets['q0']:
                best[cost+n0] = max(best.get(cost+n0,0),gain+nj)
    return dict(n=sum(counts.values()),expired=expired,groups=len(cells),mixed=mixed,
                pure=dict(pure),free=free,with_caps=sum(pure.values())+max(best.values()),
                max_routine_with_caps=pure['q0'],target=required,min_total=sum(required.values()),
                exclusions_allowed=budgets)


def second_version(rows, history, peer):
    """Second endpoints only. No lateral access across sessions or to reference roles."""
    groups = defaultdict(Counter)
    def key(r):
        if r['age'] >= AGE:
            return None
        op = 'q'+str(r['op'])
        return op,project(r['applied'],op)
    for i,r in enumerate(rows):
        if i%4 < 2 or r['age'] >= AGE:
            continue
        check(r['key'][:3]==rows[i-2]['key'][:3] and r['key'][4]=='2', 'version link')
        check(r['key'][:2]==rows[i^1]['key'][:2], 'peer link')
        features = [key(r)]
        if history:
            features.append(key(rows[i-2]))
        if peer:
            features.append(key(rows[i^1]))
            if history:
                features.append(key(rows[(i-2)^1]))
        groups[tuple(features)][r['q']] += 1
    return groups


def transfer(source, target):
    """Diagnostic lookup. Ties and unseen inputs do not produce a point."""
    count = Counter(correct=0,wrong=0,tie=0,unseen=0)
    for k,outcomes in target.items():
        n = sum(outcomes.values())
        if k not in source:
            count['unseen'] += n
            continue
        common = source[k].most_common()
        if len(common)>1 and common[0][1]==common[1][1]:
            count['tie'] += n
            continue
        c = outcomes[common[0][0]]
        count['correct'] += c
        count['wrong'] += n-c
    return dict(count)


def history_check(rows, other):
    for history,peer in ((False,False),(True,False),(False,True),(True,True)):
        here = second_version(rows,history,peer)
        there = second_version(other,history,peer)
        yield dict(history=history,peer=peer,groups=len(here),
                   singleton_groups=sum(sum(h.values())==1 for h in here.values()),
                   free=sum(max(h.values()) for h in here.values()),
                   expired=len(rows)//2-sum(sum(h.values()) for h in here.values()),
                   from_other_node=transfer(there,here))


if __name__ == '__main__':
    archives = {node:load(node) for node in SEALS}
    for node,rows in archives.items():
        print(node,json.dumps(ceiling(rows),sort_keys=True))
        peer, = (archive for name,archive in archives.items() if name!=node)
        print(node,json.dumps(list(history_check(rows,peer)),sort_keys=True))
