"""Post-capture attribution of available-period missed positives to measured boundaries."""
from collections import Counter
import gzip
import json
from pathlib import Path


def audit(folder):
    counts = Counter()
    for path in sorted(folder.glob("g*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as source:
            group = json.load(source)
        lifetimes = {}
        previous = [set(), set()]
        for actor, revision, stamp, items in group["source_history"]:
            current = {token for _, token, _ in items}
            for code, token, depth in items:
                if token not in previous[actor]:
                    lifetimes[actor, token] = [code, depth, stamp, None]
            for token in previous[actor] - current:
                lifetimes[actor, token][3] = stamp
            previous[actor] = current
        for arrived, actor, mode, tick, issued, a, b, basis in group["events"]:
            if mode != "q4" or 1_530_000_000 < tick <= 1_755_000_000:
                continue
            for code, point in (("A", a), ("B", b)):
                if point:
                    continue
                calls = [r for r in group["calls"] if r[0] == actor and r[1] == code and
                         r[2] == 3 and r[5] <= tick < r[6]]
                if not calls:
                    continue
                if len(calls) != 1:
                    raise ValueError("ambiguous caller interval")
                start, end = calls[0][5:7]
                matched = [(born, gone) for (a0, _), (c, n, born, gone) in lifetimes.items()
                           if a0 == actor and c == code and n == 3 and gone is not None
                           and start <= born <= gone <= end]
                if len(matched) != 1:
                    raise ValueError("caller interval does not uniquely enclose a physical operation")
                born, gone = matched[0]
                position = ("before_physical_admission" if tick < born else
                            "after_physical_completion" if tick >= gone else "during_physical_work")
                counts[code, position] += 1
    result = {code: {k: n for (c, k), n in counts.items() if c == code} for code in ("A", "B")}
    measured = json.loads((folder / "result.json").read_bytes())
    for code, breakdown in result.items():
        if sum(breakdown.values()) != measured["tick_confusion"][f"q4/{code}/available"].get("FN", 0):
            raise ValueError("unaccounted known false negative")
    return result


if __name__ == "__main__":
    print(json.dumps(audit(Path(__file__).parent / "measured"), sort_keys=True))
