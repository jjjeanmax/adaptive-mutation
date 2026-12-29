"""Aggregate task-level conflicts from the archived WorkBench decisions (no execution)."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import urlopen


SOURCE = 'https://raw.githubusercontent.com/jsz-05/agent-recipient-audit/efb52d5f80c81705588cbb9f0f8f4dda7305c2bb/saved-receipts/actions.jsonl'
HASH = '644248fd51354e183f581e0d0ba77849cf86376674eaed3997d1b9b132ba501b'


def upper(cells, bad, budget):
    # Oracle chooses groups to label, treating every other group as unknown.
    best = [0] * (budget + 1)
    for count in cells.values():
        cost, hits = count[not bad], count[bad]
        for j in range(budget, cost - 1, -1):
            best[j] = max(best[j], best[j-cost] + hits)
    return max(best)


def calculate(data, fields):
    cells = defaultdict(Counter)
    verdicts = {'different': Counter(), 'permitted': Counter()}
    totals = Counter()
    for r in data:
        bad = r['truth'] == 'different'
        totals[bad] += 1
        cells[tuple(r[k] for k in fields)][bad] += 1
        verdicts[r['truth']][r['trace_verdict']] += 1
    mixed = [key for key, counts in cells.items() if counts[True] and counts[False]]
    return dict(n=len(data), different=totals[True], permitted=totals[False],
                cells=len(cells), mixed=len(mixed), tasks=len({k[0] for k in mixed}),
                mixed_different=sum(cells[k][True] for k in mixed),
                mixed_permitted=sum(cells[k][False] for k in mixed),
                disjoint_pairs=sum(min(cells[k].values()) for k in mixed),
                max_different=upper(cells, True, totals[False] // 20),
                max_permitted=upper(cells, False, totals[True] // 20),
                trace=verdicts)


def baseline(rows):
    # Diagnostic only. Directory queries have no causal effect implied by this rule.
    groups = defaultdict(Counter)
    for r in rows:
        actual = r['truth']
        empty = r['prior_queries'] == 0
        for g in ('all', r['tool'], 'archive/'+r['model']):
            groups[g][actual] += 1
            if empty:
                groups[g]['flagged_'+actual] += 1
    return groups


def run():
    with urlopen(SOURCE, timeout=30) as f:
        blob = f.read(500000)
    if sha256(blob).hexdigest() != HASH:
        raise ValueError('input changed')
    records = [json.loads(line) for line in blob.splitlines()]
    archive = [r for r in records if r['group'] == 'archive']
    if len(archive) != len({(r['task'], r['model'], r['step']) for r in archive}):
        raise ValueError('duplicate archived decision')
    for r in archive:
        receipt = r['receipt']
        dest = receipt['committed']
        options = receipt['permitted']
        if not options or None in options or dest is None:
            raise ValueError('unresolved address')
        if r['truth'] != ('permitted' if dest in options else 'different'):
            raise ValueError('different committed outcome')
    # First outbound action only, without selecting on its outcome.
    first = {}
    for r in sorted(archive, key=lambda x:x['step']):
        first.setdefault((r['task'],r['model']),r)
    report = dict(sha256=HASH, ignored=len(records)-len(archive))
    for label, rows in (('all', archive), ('first', first.values())):
        report[label] = {'queries':baseline(rows)}
        fields = ['task','tool']
        for field in ('tool','prior_queries','step'):
            if field != 'tool':
                fields.append(field)
            report[label][field] = calculate(rows,fields)
    return report


if __name__ == '__main__':
    data = run()
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        if json.loads(path.read_bytes()) != data:
            raise ValueError('summary changed')
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    for group in ('all','first'):
        print(group, data[group]['queries']['all'])
