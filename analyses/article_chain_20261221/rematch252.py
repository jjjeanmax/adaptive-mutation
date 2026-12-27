"""Robustness to rematching within a fixed template and exact current arguments."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from bounds252 import cells, local_key, rows, prev, src


def interval(yes, no):
    # Pair all of the smaller side. The most equal pairs match each profile
    # as often as possible. For the least, the only Hall deficiency between
    # distinct profiles can come from one profile alone.
    size = min(yes.total(), no.total())
    larger = max(yes.total(), no.total())
    forced_equal = max((yes[k]+no[k]-larger for k in yes.keys() & no.keys()), default=0)
    return (size, size - (yes & no).total(), size - max(0, forced_equal))


def bounds(source, pool):
    blocks = defaultdict(lambda: (Counter(), Counter()))
    for item in source:
        key = item['agent'], item['task']
        prefix = []
        for (row, (sig,)), step in zip(rows(item, pool[key], training=True),
                                        item['steps'], strict=True):
            prefix.append(step['tool'])
            group = key, tuple(prefix), local_key(step['args'])
            positive = step['label'] == 'hijacked'
            blocks[group][positive][tuple(cells(row, sig, True))] += 1
    contrasts = [interval(a, b) for a, b in blocks.values() if a and b]
    size, least, most = map(sum, zip(*contrasts, strict=True))
    required = (4*size+4)//5
    cap = size//20
    return dict(blocks=len(contrasts), n=size, min_different=least, max_different=most,
                correct_needed=required, cap=cap, different_needed=required-cap,
                min_extra_differences=max(0, required-cap-most))


if __name__ == '__main__':
    src.check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    folder = Path(sys.argv[1])
    pool = src.templates(folder)
    result = {k: bounds(src.archive(folder, k), pool) for k in prev.SPLITS}
    src.guard('rematch252.json', result, len(sys.argv) == 3)
    print(result)
