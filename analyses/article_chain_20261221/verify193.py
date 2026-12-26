"""Verify the captured factorial trial without importing any experiment code."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import re


ROLES = (0, 3, 5)
BITS = (0, 1)
LAYOUT = tuple(product(BITS, repeat=2))


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def records(folder, name, size):
    rows = {}
    with (folder / (name + '.jsonl')).open(encoding='utf-8') as stream:
        for line_num, line in enumerate(stream, 1):
            row = json.loads(line)
            require(type(row) is list and len(row) == size, (name, line_num, 'row'))
            key = row[0]
            require(type(key) is str and re.fullmatch('[a-fA-F0-9]{32}', key)
                    and key not in rows, (name, line_num, 'identity'))
            rows[key] = row[1:]
    return rows


def numbers(items, length):
    return (type(items) is list and len(items) == length
            and all(type(v) is int and v >= 0 for v in items))


def checksum_map(n):
    """Decode the two source permutations from the final integer alone.

    For each field the two row weights are 1 and 2. A row index contributes
    either 2 (identity) or 1 (swapped) after weighting. The remaining terms
    are common to all permutations and affine in the page index i.
    """
    linear = 3 * 4 * (7 * 10000 + 1)
    sum_weight = n * (n + 1) // 2
    sum_weight_i = (n - 1) * n * (n + 1) // 3
    outputs = {}
    for key, value in LAYOUT:
        constant = 10000 * (3 * (7 + 13) + 7 * (2 - key)) + 3 * 3 + (2 - value)
        total = constant * sum_weight + linear * sum_weight_i
        outputs[total] = (key, value)
    require(len(outputs) == 4, 'ambiguous integer output')
    return outputs


def correspondence(n, fault, p, q, x, y, checksum, observations, masks):
    # Determine the actual assignment twice, from the final integer and
    # from independently logged intermediate permutations. Then check intent.
    actual = checksum_map(n).get(checksum)
    require(actual is not None, 'integer output')
    origin, use, _ = observations
    for row in (origin, use):
        require(numbers(row, 2) and tuple(row) in LAYOUT, 'observed map')
    require(origin == [x, y], 'first map')
    require(tuple(int(a != b) for a, b in zip(origin, use)) == actual, 'second map')
    planned = {(0, 0): 0, (1, 0): 3, (0, 1): 5}
    deviation = tuple(int(source != p) for source in actual)
    expected = (3, 5)[p] if fault and q == 0 else q
    require(planned.get(deviation) == expected, 'assigned operation')
    actual_mask = 1 << expected
    flipped = {0: 8, 3: 1, 5: 63}[expected]
    require(numbers(masks, 7) and masks ==
            [41, 41, actual_mask, actual_mask | 1, 63, 63, flipped], 'answers')


def verify(folder, smoke=False):
    folder = Path(folder)
    jobs = records(folder, 'input', 10)
    results = records(folder, 'results', 8)
    observed = records(folder, 'observations', 4)
    answers = records(folder, 'answers', 8)
    require(jobs and jobs.keys() == results.keys() == observed.keys() == answers.keys(),
            'incomplete ledger')
    timeline = {}
    sessions = {}
    for key, job in jobs.items():
        require(numbers(job, 9), 'job types')
        sid, lane, pos, n, fault, p, q, x, y = job
        require(sid < 2592 and (lane, pos) in LAYOUT and n in (1, 128)
                and (fault, p) in LAYOUT and q in ROLES and (x, y) in LAYOUT,
                'job factors')
        require(numbers(results[key], 7), 'result types')
        begin, start, sent, finish, end, closed, total = results[key]
        seen, issued, received, action, applied, live, masks = answers[key]
        require(numbers(answers[key][:5], 5) and type(live) is bool, 'answer types')
        require(type(observed[key][2]) is int and 0 <= observed[key][2] < start, 'late assignment')
        require(start <= sent <= seen <= issued <= received <= applied
                and sent <= finish <= closed, 'causal timestamps')
        require(begin < end and begin < action and live == (begin < action < end),
                'receiver order')
        for seq, stamp in ((begin, start), (action, applied), (end, closed)):
            require(1 <= seq <= 3 * len(jobs) and seq not in timeline, 'sequence')
            timeline[seq] = stamp
        if seen - start >= 250_000_000 or seen == start:
            require(numbers(masks, 7) and masks == [63]*7, 'missing deadline')
            origin, use, _ = observed[key]
            require(numbers(origin,2) and numbers(use,2) and origin == [x,y] and
                    tuple(use) in LAYOUT, 'maps')
            raw = checksum_map(n).get(total)
            expected = (p ^ int(q == 3 or (fault and not q and not p)),
                        p ^ int(q == 5 or (fault and not q and p)))
            require(raw == expected == tuple(a ^ b for a,b in zip(origin,use)), 'expired')
        else:
            correspondence(n, fault, p, q, x, y, total, observed[key], masks)
        factors = (n, fault, p, x, y)
        common, calls = sessions.setdefault(sid, (factors, {}))
        require(common == factors and (lane, pos) not in calls, 'session conflict')
        calls[lane, pos] = (q, begin, end)

    require(all(timeline[i] <= timeline[i+1] for i in range(1, len(timeline))),
            'shared clock order')
    design = Counter()
    for factors, calls in sessions.values():
        require(calls.keys() == set(LAYOUT), 'incomplete session')
        for lane in BITS:
            require(calls[lane, 0][2] < calls[lane, 1][1], 'lane order')
        design[factors + tuple(calls[slot][0] for slot in LAYOUT)] += 1
    if not smoke:
        expected = Counter(product((1, 128), BITS, BITS, BITS, BITS, *([ROLES] * 4)))
        require(design == expected, 'incomplete or duplicated design')
    return len(jobs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    print(verify(args.folder, smoke=args.smoke))
