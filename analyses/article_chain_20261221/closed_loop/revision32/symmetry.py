"""Post-hoc empirical bounds for two projections, never used to issue a decision."""
from collections import Counter, defaultdict

from audit import BASE, INDEX, PHASES, archive, check, verify
from workflow_phase_review.task_field_trace import describe


def projection(log, keep_loss):
    """Both tasks and windows at final use. No plan, label, clock or identifier."""
    info = log['info']
    docs = tuple(tuple(row[k]['slot'] for k in ('order', 'recipient', 'mandate'))
                 for row in info['rows'])
    table = describe(info['reply'])

    def values(row):
        draft = row['draft']
        return tuple((slot, q, draft == value,
                      None if p is None and keep_loss else p is not None and p != draft)
                     for (slot, q, value, _), p in zip(table, row['probes'], strict=True))

    return docs, tuple(map(values, info['rows'])), tuple(map(values, log['changes']))


def bounds(groups):
    totals = Counter()
    pure = tied = 0
    for blocks in groups.values():
        reference = blocks[0]
        for position in range(2):
            rows = [pair[position] for pair in blocks]
            check(all(r['final'] == reference[position]['final'] for r in rows),
                  'projection loses a decision input on this archive')
            counts = Counter(r['role'] for r in rows)
            totals.update(counts)
            if len(counts) == 1:
                pure += len(rows)
                continue
            check(len(counts) == 2 and 'q0' in counts and len(set(counts.values())) == 1,
                  'not an even split between ordinary and alternate roles')
            faults = Counter(r['fault'] for r in rows)
            check(set(faults) in ({'intact', 'common'}, {'derived', 'mandate'}) and
                  len(set(faults.values())) == 1, 'unexpected document imbalance')
            tied += len(rows)

    check(set(totals) == set(PHASES) and sum(totals.values()) == pure + tied, 'coverage')
    budget = sum(n // 20 for n in totals.values())
    required = sum((4*n + 4) // 5 for n in totals.values())
    # In a tied group each correct singleton costs at least one exclusion.
    return dict(block_keys=len(groups), pure=pure, tied=tied, forced=pure + tied//2,
                exclusion_budget=budget, cap=pure + min(budget, tied//2), required=required)


def study(folder):
    pairs, *tables = archive(folder)
    seen = set()
    groups = {False: defaultdict(list), True: defaultdict(list)}
    for pair in pairs:
        rows = verify(*pair, *tables, seen)
        for mask, book in groups.items():
            book[projection(pair[1], mask)].append(rows)
    return {mask: bounds(book) for mask, book in groups.items()}


if __name__ == '__main__':
    for node in INDEX:
        for keep_loss, result in study(BASE/node).items():
            print(node, 'loss_position', keep_loss, result)
