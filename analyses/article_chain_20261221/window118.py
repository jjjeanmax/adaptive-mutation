"""Post hoc timing and finite-table limits for FREE118. No event time as a feature."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import verify_free118 as v

HERE = Path(__file__).resolve().parent


def stage(row):
    end = row['blocks'][3]['computed']
    first = next((r for r in row['reads'] if r['early'] == [row['role']]), None)
    if first is None:
        return 'ambiguous'
    if first['i'] == 4:
        return 'last_block'
    for k in ('seen', 'issued', 'received'):
        if first[k] >= end:
            return 'late_' + k
    if first['received'] >= row['begin'] + v.TTL:
        return 'deadline'
    return 'timely'


def single(row):
    """Compare all recorded candidate sets with a rule using only this message.

    An optional result absent on a non-final block might still appear later.
    No time is assigned to a rule which did not actually run in the trial.
    """
    from verify_calls118 import estimate, VALUES
    counts = Counter(calls=1)
    wrong = False
    required = row['width']
    for read in row['reads']:
        i = read['i']
        outputs = row['blocks'][i-1]['products']
        current = estimate(required, outputs)
        if row['role'] not in current:
            wrong = True
            counts['static_excludes'] += 1
            counts['static_wrong_singleton'] += int(len(current) == 1)
        later = i < 4 and outputs == [VALUES[required]]
        possible = list(v.ROLES) if later else current
        counts['same_sets'] += int(possible == read['early'])
        counts['messages'] += 1
    counts['static_calls_excluded'] += int(wrong)
    return counts


def ceiling(groups, budget):
    # At most one distinct singleton can be afforded on any mixed cell
    # here. Check this property rather than assume it. Returning a set
    # that includes every candidate has zero benefit and zero cost.
    record = {(0, 0, 0): 0}
    forced = fixed = 0
    shapes = Counter()
    for c in groups:
        size = sum(c.values())
        forced += max(c.values())
        fixed += size if len(c) == 1 else 0
        shapes['/'.join(str(c[q]) for q in v.ROLES)] += 1
        moves = [((0, 0, 0), 0)]
        for q in c:
            cost = tuple(c[r] if q != r else 0 for r in v.ROLES)
            if max(cost) <= budget:
                moves.append((cost, c[q]))
        if len(c) > 1:
            v.require(max(c.values()) > budget, 'multiple singleton replies could be affordable')
        new = {}
        for used, old in record.items():
            for cost, gain in moves:
                key = tuple(a+b for a,b in zip(used,cost))
                if max(key) <= budget:
                    new[key] = max(new.get(key, 0), old+gain)
        record = new
    return dict(shapes=shapes, fixed=fixed, best_forced=forced, budget_each=budget,
                cap_5pct=max(record.values()))


def calculate():
    path = HERE/'free118.jsonl'
    checked = v.audit(path)
    v.require(checked == json.loads(v.TARGET.read_bytes()), 'changed data')
    counts, cells, roles = defaultdict(Counter), defaultdict(Counter), Counter()
    baseline = Counter()
    for line in path.read_bytes().splitlines():
        row = json.loads(line)
        baseline.update(single(row))
        roles[row['role']] += 1
        cause = stage(row)
        counts[str(row['pause'])][cause] += 1
        counts['all'][cause] += 1
        prefix = tuple((b['i'], tuple(b['products'])) for b in row['blocks'][:3]
                       if b['flushed'] is not None)
        # Generously permit knowing even the planned losses and pacing.
        cells[row['width'], row['pause'], row['lost'], prefix][row['role']] += 1
    v.require(set(roles.values()) == {540}, 'role coverage')
    v.require(counts['all']['timely'] == checked['groups']['all']['early']['timely'], 'scope')
    return dict(sha256=checked['sha256'], counts=counts, cells=len(cells), baseline=baseline,
                ceiling=ceiling(cells.values(), 540//20), required_each=432,
                roles=roles)


if __name__ == '__main__':
    target = HERE/'window118_result.json'
    result = calculate()
    result = json.loads(json.dumps(result))
    if sys.argv[1:] == ['--write']:
        with target.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1)
            f.write('\n')
    else:
        v.require(len(sys.argv)==1 and result==json.loads(target.read_bytes()), 'changed')
    print(result)
