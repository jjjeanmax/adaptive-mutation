"""Independently split the old q0 totals; never feed source identity into inference."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import erased363 as a
import erased363c as c
import erased363d as d


def split(module, suffix):
    out, seal = module.forecast()
    a.require(a.encode(seal) == a.encode(json.loads((HERE/f'seal363{suffix}.json').read_bytes())))
    old = json.loads((HERE/f'results363{suffix}.json').read_bytes())
    a.require(old['seal'] == seal['sha256'])
    rows = defaultdict(lambda: [0]*5)
    operations = Counter()
    j = 0
    for (name, pair, tasks), (src, entry, labels) in zip(
            module.extra(), module.extra(truth=True), strict=True):
        a.require((name, pair) == (src, entry))
        for side, (events, phases) in enumerate(zip(tasks, labels, strict=True)):
            archive, plans = out[j]
            a.require(archive == name)
            j += 1
            for i, ((op, _), q) in enumerate(zip(events, phases, strict=True)):
                if not side:
                    a.require(q == 0)
                if q != 0:
                    continue
                groups = ['total', 'agent' if side else 'routine']
                if i and phases[i-1] != q:
                    groups.extend(['change', 'change_agent' if side else 'change_routine'])
                if side:
                    operations[op] += 1
                    groups.append('agent_initial' if not i else 'agent_later')
                for mode, masks in plans.items():
                    for arm, mask in zip(seal['arms'], masks[i], strict=True):
                        kind = 4 if mask is None else 1 if mask == 1 else 2 if not mask & 1 else 3
                        for g in groups:
                            cell = rows['|'.join((mode, g, arm))]
                            cell[0] += 1
                            cell[kind] += 1
    a.require(j == len(out))
    for mode in ('full','4/32'):
        for index, arm in enumerate(seal['arms']):
            for group, source in [('total','all'),('change','transition')]:
                key = f'{mode}|{source}|overall|q0'
                if suffix == 'c':
                    values = old['rows'][key]
                    target = values[:5] if not index else [values[0], *values[5:8], values[4]]
                else:
                    target = old['rows'][key+'|'+arm][:5]
                a.require(rows[f'{mode}|{group}|{arm}'] == target)
            for part in ('change_agent', 'change_routine'):
                rows[f'{mode}|{part}|{arm}']
    return dict(seal=seal['sha256'], agent_q0_operations=operations, rows=rows)


def main():
    report = dict(columns=a.COLUMNS, keys=['plan','group','arm'],
                  c=split(c,'c'), d=split(d,'d'))
    path = HERE/'audit364.json'
    if path.exists():
        a.require(json.loads(path.read_bytes()) == json.loads(a.encode(report)))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report, f, sort_keys=True, indent=1)
            f.write('\n')
    print(path.name, 'sealed splits reconciled')


if __name__ == '__main__':
    main()
