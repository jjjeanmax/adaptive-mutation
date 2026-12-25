"""Pair application outcomes on the same record and grid instant."""
from stale117 import GRID, STATES, classify, require, stats, visible


def compare(group, results, exposure, names):
    """Return counts[baseline][baseline outcome][tempo outcome], including ties."""
    bases = ('fresh', 'ten')
    rules = (*bases, 'tempo')
    require(all(k in names and k in results and k in exposure for k in rules),
            'missing comparison rule')
    counts = {k: {a: dict.fromkeys(STATES, 0) for a in STATES} for k in bases}
    for record, calls, _ in group:
        ref = stats.reference(record)
        views = {}
        for k in rules:
            answers = [(cut, at, q) for cut, at, _, _, q in calls[k]]
            views[k] = [classify(ref, use, answer)[0]
                        for use, answer in zip(GRID, visible(answers, GRID), strict=True)]
        for k in bases:
            for old, new in zip(views[k], views['tempo'], strict=True):
                counts[k][old][new] += 1

    for k, table in counts.items():
        before = results[k]['grid']['total']
        after = results['tempo']['grid']['total']
        for state in STATES:
            require(sum(table[state].values()) == before.get(state, 0),
                    f'{k} grid row {state}')
            require(sum(row[state] for row in table.values()) == after.get(state, 0),
                    f'tempo grid column {state} vs {k}')
    return counts
