"""Within-archive stress test. Never import or execute the collector or estimator."""
from collections import Counter, defaultdict
from fractions import Fraction as F
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from recount70 import ALL, bound, load, require

# The four cells label evaluation rows only. A and D agree, B and C disagree.
CELLS = {('fresh','clean'): 'A', ('fresh','both'): 'B',
         ('shared','clean'): 'C', ('shared','both'): 'D'}


def alternatives(key):
    attrs, _, _, _, bits = key
    q = dict(zip(('0100','0001','1100','0000','0011'), ALL[1:]))[''.join(str(int(v)) for v in bits)]
    dest, = [a for a in attrs if a[0]]
    _, eligible, budget, route, draft, accepted, current = dest
    require(eligible and accepted == current)
    r, d, p = ['q0' if v else q for v in (current, budget and route, draft)]
    return dict(receipt=[r], docs=[d], draft=[p], vote=[r if r == d else p],
                agreement=[r] if r == d else ['q0', q])


def score(rows, name):
    hits = errors = timely = 0
    for row in rows:
        options = alternatives(row['key'])[name]
        good = options == [row['truth']]
        hits += good
        timely += good and row['due']
        errors += row['truth'] not in options
    return hits, timely, errors


def matched(groups, technical=False, ontime=False):
    """Maximum non-reusing comparisons, computed anew for each restriction."""
    pools = defaultdict(lambda: [[], []])
    for key, sides in groups.items():
        for i, rows in enumerate(sides):
            for r in rows:
                if not ontime or r['due']:
                    pools[key, r['tech'] if technical else None][i].append(r['id'])
    pairs = [(i,j) for a,b in pools.values() for i,j in zip(sorted(a), sorted(b))]
    require(len({x for p in pairs for x in p}) == 2*len(pairs))
    return len(pairs)


def optimum(groups, ns, kind, ontime):
    """Maximise the smaller hit rate. If errors are limited, charge all exclusions."""
    left, right = ns
    # In each cell fewer than 20 rows per non-routine phase. Under phase quotas
    # excluding even one of them is forbidden. Verify the premise in main().
    cap = [n//20 for n in ns] if kind != 'unlimited' else [0,0]
    if kind == 'phase':
        cap = [3,3]  # 60 q0 per cell
    dp = {(0,0,0): 0}  # excluded A, excluded B, correct A -> best correct B
    for sides in groups.values():
        hits = [sum(not ontime or x['due'] for x in side) for side in sides]
        loss = [0 if kind == 'unlimited' else len(side) for side in sides]
        if kind == 'phase':
            for j, side in enumerate(sides):
                if side and side[0]['truth'] != 'q0':
                    loss[j] = cap[j]+1
        updated = dp.copy()  # retaining both possible labels
        for (i,j,h), k in dp.items():
            for a,b,c,d in ((i,j+loss[1],h+hits[0],k), (i+loss[0],j,h,k+hits[1])):
                if a <= cap[0] and b <= cap[1]:
                    updated[a,b,c] = max(updated.get((a,b,c),-1),d)
        dp = updated
    candidates = [(min(F(a,left), F(b,right)), a+b, a,b) for (_,_,a),b in dp.items()]
    rate, _, a,b = max(candidates)
    return str(rate), (a,b)


def main():
    cells = {c:[] for c in CELLS.values()}
    for row in load('full'):
        if row['selected'] and not row['outside'] and row['state'] in ('fresh','shared'):
            cells[CELLS[row['state'],row['fault']]].append(row)
    all_rows = sum(cells.values(), [])
    require([len(v) for v in cells.values()] == [126,119,135,125])
    for cell, rows in cells.items():
        frequencies = Counter(r['truth'] for r in rows)
        require(frequencies['q0']==60 and all(0 < frequencies[q] < 20 for q in ALL[1:]))
        for row in rows:
            est = alternatives(row['key'])
            for alt, baseline in [('receipt','reread'), ('agreement','combined')]:
                require(est[alt] == row['answers'][baseline]['phases'])
            require((est['receipt'] == [row['truth']]) == (cell in 'AB'))
            require((est['docs'] == [row['truth']]) == (cell in 'AC'))
        print(cell, len(rows), {k:score(rows,k) for k in est})
    expected = {'AD': ('38/63','59/126','19/126','5/42','5/63','5/63'),
                'BC': ('83/135','14/27','13/119','11/119','1/17','6/119')}
    seen = set()
    for pair in ('AD','BC'):
        groups = defaultdict(lambda: [[],[]])
        ns = [len(cells[c]) for c in pair]
        for j,c in enumerate(pair):
            for row in cells[c]:
                groups[row['key']][j].append(row)
        require(seen.isdisjoint(groups))
        seen.update(groups)
        for sides in groups.values():
            truths = [{r['truth'] for r in s} for s in sides]
            require(all(len(t) <= 1 for t in truths) and not truths[0] & truths[1])
        counts = [matched(groups,tech,due) for tech in (False,True) for due in (False,True)]
        require(counts == ([99,69,14,9] if pair == 'AD' else [97,69,13,11]))
        print(pair, 'groups', len(groups), 'mixed', sum(all(sides) for sides in groups.values()),
              'matched', counts)
        values = []
        for kind in ('unlimited','cell','phase'):
            results = [optimum(groups,ns,kind,due) for due in (False,True)]
            print(pair, kind, results)
            values.extend(rate for rate, _ in results)
        require(tuple(values) == expected[pair])
    for cut in (None,'due'):
        limit = bound(all_rows, when=cut)
        require((limit['majority'],limit['capped'],limit['max_routine']) ==
                ((309,72,27) if cut is None else (250,57,20)))
        print(cut, {k:limit[k] for k in ('n','groups','mixed','majority','capped','max_routine','minimum_hits')})
    # Standardise the modes by the same empirical distribution of matched pairs.
    # Each pair contributes one fresh and one shared operation with opposite truths.
    for p in (F(0),F(1,100),F(1,20),F(1,17),F(1,10),F(1,5),F(1,2),F(9,10)):
        lo, hi = sorted((p,1-p))
        limit = hi if not lo else hi * min(1,F(1,20)/lo)
        print('shared',str(p),'receipt',str(1-p),'forced',str(hi),'risk-limited',str(limit))


if __name__ == '__main__':
    main()
