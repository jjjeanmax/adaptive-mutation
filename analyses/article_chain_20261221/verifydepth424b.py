"""Independent post-hoc check for depth424b.json. No optimizers or online rule.

Read each of the three known archives via capture403.records, recompute groups
with direct list slices, then certify counts by integer arguments. No observed
operation, label, decision or record identifier is written to disk.
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture403 import a, records, require


def partitions():
    require(a.BASE.drive.upper() == 'F:')
    buckets = {(a1, d): defaultdict(Counter) for a1 in ('full', 'loss') for d in range(4)}
    archives = Counter()
    for (name, k, lanes), (name2, k2, labels) in zip(records(), records(True), strict=True):
        require((name, k) == (name2, k2) and len(lanes) == 2)
        archives[name] += 1
        shift = sha256(('403/' + k).encode()).digest()[0] % 32
        for line, truth in zip(lanes, labels, strict=True):
            for mode in ('full', 'loss'):
                past = []
                for i, ((_, op, code), q) in enumerate(zip(line, truth, strict=True)):
                    for d in range(4):
                        row = buckets[mode, d][op, tuple(past[max(0, i-d):i])]
                        row[q] += 1
                        if i and truth[i-1] != q:
                            row[q+6] += 1
                    hidden = mode == 'loss' and (i+shift) % 32 in range(4)
                    past.append((op, None if hidden else code))
    require(set(archives) == {'r04', 'r05', 'r06'} and sum(archives.values()) == 276)
    return buckets


def recount(table, case):
    positions = {'all': range(6), 'changes': range(6, 12), 'both': range(12)}[case]
    rows = [tuple(x[i] for i in positions) for x in table.values()]
    totals = [sum(v) for v in zip(*rows, strict=True)]
    conflicts = [x for x in rows if len({i % 6 for i, n in enumerate(x) if n}) > 1]
    certain = totals.copy()
    for row in conflicts:
        for i, n in enumerate(row):
            certain[i] -= n
    return conflicts, dict(groups=len(conflicts), profiles=len(set(conflicts)),
                           totals=totals, certain=certain,
                           required=[x - x//5 for x in totals], cap=[x//20 for x in totals])


def witness(rows, r):
    # Reconstruct the *reported* integer totals, not merely some feasible score.
    # A conflicted row is either answered once or left fully ambiguous (skip).
    need = [a-b for a, b in zip(r['exact'], r['certain'], strict=True)] + r['excluded']
    opts = []
    for row in sorted(rows, key=sum, reverse=True):
        choices = []
        for q in sorted({i % 6 for i, count in enumerate(row) if count}, key=lambda q: -row[q]):
            hit = [v if i % 6 == q else 0 for i, v in enumerate(row)]
            vector = hit + [v-h for v, h in zip(row, hit, strict=True)]
            if all(x <= n for x, n in zip(vector, need, strict=True)):
                choices.append(vector)
        if choices:
            opts.append(choices)
    # Independent ceilings per coordinate for the remaining rows prune only
    # impossible branches. Identical count profiles remain distinct rows.
    upper = [[0] * len(need)]
    for choices in reversed(opts):
        upper.append([x + max(v) for x, v in zip(upper[-1], zip(*choices, strict=True), strict=True)])

    @lru_cache(maxsize=50000)
    def search(depth, residual):
        if not any(residual):
            return True
        limit = upper[len(opts)-depth]
        if any(x < 0 or x > y for x, y in zip(residual, limit, strict=True)):
            return False
        for v in opts[depth]:
            if search(depth+1, tuple(x-a for x, a in zip(residual, v, strict=True))):
                return True
        return search(depth+1, residual)

    return search(0, tuple(need))


def individual(rows, info):
    # For each target separately deduct every group where predicting this
    # target alone would already exceed a different target's exclusion budget.
    upper = info['totals'].copy()
    for i in range(len(upper)):
        for row in rows:
            if any(j % 6 != i % 6 and n > info['cap'][j] for j, n in enumerate(row)):
                upper[i] -= row[i]
    require(any(x < y for x, y in zip(upper, info['required'], strict=True)))
    return upper


def contradiction(case, rows, info):
    # Missing a forced singleton in even one of the indicated groups violates
    # the 80% target. Issuing all forced singletons violates a 5% cap.
    misses = [n//5 for n in info['totals']]
    budget = info['cap'][0]
    if case == 'all':
        forced = (6691, 0, 0, 0, 2916, 0)
        blocked = [(1027, 5389, 0, 0, 0, 0), (132, 5413, 0, 0, 0, 0)]
        require(forced in rows and forced[4] > misses[4])
        remain = budget - forced[0]
        require(all(x in rows and x[0] > remain for x in blocked))
        lost = sum(x[1] for x in blocked)
        require(lost > misses[1])
        print(f'loss all 1: q0 room {remain}, unavoidable q1 misses {lost} > {misses[1]}')
    else:
        require(case == 'both')
        left = (6418, 0, 0, 0, 0, 67, 0, 0, 0, 0, 0, 67)
        right = (5905, 0, 168, 0, 0, 0, 0, 0, 168, 0, 0, 0)
        require(left in rows and right in rows)
        require(left[11] > misses[11] and right[8] > misses[8])
        cost = left[0] + right[0]
        require(cost > budget)
        print(f'loss both 2: forced q0 exclusions {cost} > {budget}')


def verify(result):
    tables = partitions()
    checked = Counter()
    require(set(result) == {'full', 'loss'})
    for arm, cases in result.items():
        require(set(cases) == {'all', 'both', 'changes'})
        for case, depths in cases.items():
            first = {'all': 2, 'both': 3, 'changes': 1}[case]
            require(set(depths) == {str(d) for d in range(first+1)})
            for d in range(first+1):
                rows, info = recount(tables[arm, d], case)
                r = depths[str(d)]
                require(all(r[k] == v for k, v in info.items()))
                require(r['feasible'] is (d == first))
                if d == first:
                    require(r['proof'] == 'integer_checked')
                    for hit, ex, n in zip(r['exact'], r['excluded'], info['totals'], strict=True):
                        require(type(hit) is int and type(ex) is int)
                        require(0 <= ex and hit+ex <= n and 5*hit >= 4*n and 20*ex <= n)
                    require(witness(rows, r))
                    checked['witness'] += 1
                elif arm == 'loss' and (case, d) in {('all', 1), ('both', 2)}:
                    require(r['proof'] == 'milp')
                    contradiction(case, rows, info)
                    checked['contradiction'] += 1
                else:
                    require(r['proof'] == 'individual_cap')
                    require(r['upper'] == individual(rows, info))
                    checked['individual'] += 1
    print('Verified', dict(checked))


if __name__ == '__main__':
    source = Path(__file__).with_name('depth424b.json')
    verify(json.loads(source.read_text(encoding='utf-8')))
