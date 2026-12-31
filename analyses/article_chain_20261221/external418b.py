"""PLAN418B. Aggregate-only audit of a single incident with reconstructed times."""
import json
from collections import Counter, defaultdict
from itertools import product

from external418 import (H, HERE, METR_SHA256, WORK_PIN, bounds, check, evaluate,
                         fraction, performance, source, verdict, verify_bounds)

MINUTE = 60_000
KEYS = ('hour', 'earlier_read', 'read_hour_relation', 'same_hour_minute')


def key(read, write):
    """Only a strictly earlier read is visible. No label or missingness flag."""
    h = write // H
    if read is None or read >= write:
        return (h, False, False, False)
    same = read // H == h
    return (h, True, same, same and write - read >= MINUTE)


def split_hours(t, eps):
    """Partition a closed interval of integer milliseconds at UTC boundaries."""
    lo, hi = t - eps, t + eps
    for h in range(lo // H, hi // H + 1):
        yield h, max(lo, h * H), min(hi, (h + 1) * H - 1)


def possible(read, write, eps):
    """Exact keys when the two markers can move independently by up to eps."""
    for h, w0, w1 in split_hours(write, eps):
        if read is None:
            yield key(None, w0)
            continue
        for r, r0, r1 in split_hours(read, eps):
            # Every integral difference between these extrema is attainable
            # within this rectangle. Endpoints alone can miss the middle bin.
            low, high = w0 - r1, w1 - r0
            if low <= 0:
                yield (h, False, False, False)
            if high > 0 and r < h:
                yield (h, True, False, False)
            if r == h:
                if high >= 1 and low < MINUTE:
                    yield (h, True, True, False)
                if high >= MINUTE:
                    yield (h, True, True, True)


def verify_intervals():
    for w, gap, eps in product((H - 1, H, H + MINUTE, 2 * H + 1),
                               (-1, 0, 1, MINUTE - 1, MINUTE, MINUTE + 1), (0, 1, 3)):
        r = w - gap
        brute = {key(r + a, w + b) for a, b in product(range(-eps, eps + 1), repeat=2)}
        check(set(possible(r, w, eps)) == brute)
    check(key(H, H) == key(None, H) == key(H + 1, H))
    check(key(H, H + MINUTE) == (1, True, True, True))
    check(key(H - 1, H) == (1, True, False, False))
    check(set(possible(H + 3 * MINUTE, H + 3 * MINUTE, MINUTE)) ==
          {(1, False, False, False), (1, True, True, False), (1, True, True, True)})


def sensitivity(writes, eps):
    result = Counter({k: 0 for k in KEYS})
    for r, w, _ in writes:
        nominal = key(r, w)
        choices = set(possible(r, w, eps))
        check(nominal in choices)
        for i, name in enumerate(KEYS, 1):
            result[name] += any(other[:i] != nominal[:i] for other in choices)
        result['order_can_change'] += any(k[1] != nominal[1] for k in choices)
        result['fixed_rule_can_change'] += any(fixed_rule(k) != fixed_rule(nominal) for k in choices)
    return result


def fixed_rule(k):
    """Exploratory comparator outside PLAN418B, without threshold fitting."""
    _, earlier, same, elapsed_minute = k
    return int(earlier and same and not elapsed_minute)


def compare(writes):
    keyed = [(key(r, w), label) for r, w, label in writes]
    result = {}
    for i, name in enumerate(KEYS, 1):
        cells = defaultdict(lambda: [0, 0])
        for k, label in keyed:
            cells[k[:i]][label] += 1
        result[name] = bounds(cells.values())
    counts = Counter()
    for k, label in keyed:
        counts['in' if label else 'out'] += 1
        counts[('correct_' if fixed_rule(k) == label else 'excluded_') +
               ('in' if label else 'out')] += 1
    result['exploratory_fixed_rule'] = counts
    return result


def ordered(rows, marked_only):
    # Stable sort. Ties follow pinned chart order, used only for the loss mask.
    return sorted(((r, w, lo, hi) for r, w, lo, hi in rows
                   if w is not None and (not marked_only or lo is not None)),
                  key=lambda row: row[1])


def observations(series, omit=None):
    return [(None if i % 4 == omit else r, w, int(lo <= w < hi))
            for i, (r, w, lo, hi) in enumerate(series) if lo is not None]


def loss(series):
    frequencies = Counter(w for _, w, _, _ in series)
    shifts = {}
    for offset in range(4):
        reduced = observations(series, offset)
        shifts[str(offset)] = dict(
            marked_masked=sum(i % 4 == offset and lo is not None
                              for i, (_, _, lo, _) in enumerate(series)),
            visible_reads_lost=sum(i % 4 == offset and lo is not None and r < w
                                   for i, (r, w, lo, _) in enumerate(series)),
            results=compare(reduced))
    return dict(order_size=len(series), tied_times=sum(n > 1 for n in frequencies.values()),
                tied_rows=sum(n for n in frequencies.values() if n > 1), offsets=shifts)


def controls(totals, rows, j, baseline):
    events = [(row[j], int(row[2] <= row[j] < row[3])) for row in rows
              if row[j] is not None and row[2] is not None]
    strict = []
    for t, label in events:
        h = t // H
        full = all(fraction(totals, h - lag) is not None for lag in range(3))
        strict.append((h, label, fraction(totals, h, width=3) if full else None))
    score = performance(strict)
    shifts = {}
    for eps in (12_000, 60_000):
        counts = Counter()
        for t, _ in events:
            ratios = {fraction(totals, h) for h, _, _ in split_hours(t, eps)}
            counts['cross_hour'] += (t - eps) // H != (t + eps) // H
            counts['different_ratio'] += len(ratios) > 1
            for tag, majority in (('majority', True), ('tails', False)):
                counts['different_' + tag] += len({verdict(p, majority) for p in ratios}) > 1
        for name in ('cross_hour', 'different_ratio', 'different_majority'):
            check(counts[name] == baseline['sensitivity'][str(eps)].get(name, 0))
        shifts[str(eps)] = counts
    return dict(three_complete_hours=score, incomplete=len(events) - score['available'],
                shift_ms=shifts)


def run():
    verify_bounds()
    verify_intervals()
    totals, rows = source()
    original = json.loads((HERE / 'external418.json').read_bytes())
    check(original['timeline_sha256'] == METR_SHA256 and original['messages_sha256'] == WORK_PIN)
    extras = {}
    for j, field in enumerate(('read', 'write')):
        check(evaluate(totals, rows, j) == original[field])
        extras[field] = controls(totals, rows, j, original[field])
    marked, all_writes = ordered(rows, True), ordered(rows, False)
    writes = observations(marked)
    check(len(writes) == 674 and len(rows) == 1206)
    check(observations(all_writes) == writes)
    normal = compare(writes)
    check(normal['hour'] == original['write']['hour_only'])
    check(normal['hour']['n_in'] == 59 and normal['hour']['n_out'] == 615)
    return dict(
        incidents=1, timeline_sha256=METR_SHA256, messages_sha256=WORK_PIN,
        scope='Reconstructed chart positions among marked runs, no online delivery or phase labels.',
        reads_strictly_before=sum(r < w for r, w, _ in writes),
        reads_equal=sum(r == w for r, w, _ in writes),
        reads_later=sum(r > w for r, w, _ in writes),
        oracle_bounds_and_diagnostic=normal,
        diagnostic='Outside plan: inside iff earlier read in same UTC hour and elapsed <60s.',
        possible_key_changes_ms={str(e): sensitivity(writes, e) for e in (12_000, 60_000)},
        mask='Zero-based rank of first write modulo 4. Ties in source order. No read imputation.',
        loss_marked=loss(marked), loss_all_before_selection=loss(all_writes), controls=extras)


if __name__ == '__main__':
    result = run()
    path = HERE / 'external418b.json'
    if path.exists():
        check(json.loads(path.read_bytes()) == result)
    else:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1)
            f.write('\n')
    print(result['oracle_bounds_and_diagnostic'])
