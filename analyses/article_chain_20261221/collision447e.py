"""Post-hoc check of conflicting labels, not a phase predictor."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture447e import examples, split, contexts, require
from phase_explicit_gap447 import views

PATTERN = (((None, 200), ("D", 200), ("G", 200)), "O")


def inspect():
    train = Counter()
    for h, op, q in examples():
        if op == PATTERN[1] and ("returns", PATTERN[0]) in views(h):
            train[q] += 1
    groups = defaultdict(Counter)
    sources = defaultdict(Counter)
    extra = defaultdict(Counter)
    for src, _, row, lines in split(False):
        for (i, short, h, op), r in zip(contexts(row, lines), sum(lines, []), strict=True):
            if any(k is None for k, _ in h):
                groups[h, op][r[6]] += 1
            if (h, op) == PATTERN:
                sources[src][r[6]] += 1
                extra[short][r[6]] += 1
    require(train == {0:1230, 2:30})
    require(groups[PATTERN] == {0:52, 2:4} and sources["r06"][2] == 4)
    require(sum(sum(c.values()) for c in groups.values()) == 6227)
    for name, data in [("all", groups), ("pattern plus compressed past", extra)]:
        shared = [c for c in data.values() if len(c) > 1]
        print(name, "groups", len(data), "mixed", len(shared),
              "positions", sum(sum(c.values()) for c in shared),
              "minimum missed", sum(sum(c.values())-max(c.values()) for c in shared))
    print("pattern counts", dict(train), dict(groups[PATTERN]), dict(sources))


if __name__ == "__main__":
    inspect()
