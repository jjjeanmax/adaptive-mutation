"""Locate recoverable 4/32 failures of the sealed joint rule, post hoc.

No saved or printed rows, identifiers or target values. Only the scorer sees
labels. A visible ambiguity and a missing request count separately.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture485c import capture, seal_digest, load, inputs, METHODS, require, old


def main():
    docs, pins, prior, fit = capture(False)
    seal = load("seal485c.json")
    require(seal["observations"] == seal_digest(pins) and
            seal["forecasts"] == seal_digest(prior) and seal["training"] == fit)
    result = load("results485c.json")
    i_joint = METHODS.index("joint")
    stats = defaultdict(Counter)
    for src in ("r04", "r05", "r06"):
        stats[src]["records"] = 0
    for d, ref in zip(docs, inputs(True), strict=True):
        src, _, _, shift, lines = ref
        require(d[:4] == ref[:4])
        rows = defaultdict(Counter)
        for side, line in enumerate(lines):
            out = {k: bytes.fromhex(d[4][k][side])[i_joint::len(METHODS)]
                   for k in ("full", "4/32", "no_status")}
            for i, q in enumerate(line):
                r = rows[q]
                v, target = out["4/32"][i], 1 << q
                require(bool(v) == old.visible("4/32", i, shift))
                r.update(n=1, correct=int(v == target), missing=int(not v),
                         excluded=int(v != 0 and not v & target))
                if v and v != target:
                    r.update(visible_miss=1,
                             ambiguous=int(bool(v & target)),
                             after_gap=int(i > 0 and not out["4/32"][i-1]),
                             at_transition=int(i > 0 and q != line[i-1]),
                             full_hit=int(out["full"][i] == target),
                             status_hidden_hit=int(out["no_status"][i] == target))
        possible = all(5 * r["missing"] <= r["n"] for r in rows.values())
        if not possible or old.valid(rows):
            continue
        stats[src]["records"] += 1
        for q, r in rows.items():
            if not old.valid({q: r}):
                r.update(records=1, deficit=max(0, (4*r["n"]+4)//5-r["correct"]),
                         excess=max(0, r["excluded"]-r["n"]//20))
                stats[src + "/q" + str(q)].update(r)
    for src in ("r04", "r05", "r06"):
        b = result["blocks"][src + "/4/32/joint"]
        require(stats[src]["records"] == b["possible"] - b["passed"])
    print(json.dumps(stats, sort_keys=True))


if __name__ == "__main__":
    main()
