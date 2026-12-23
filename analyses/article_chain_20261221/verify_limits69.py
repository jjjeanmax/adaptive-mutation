"""Second, optional integer solver for series 69 on the same extracted observations."""
import json
from collections import Counter, defaultdict
from recount69 import HERE, load, require
from verify_limits68 import solve


def main():
    report = json.loads((HERE.parent / 'recount69.json').read_bytes())['full']
    rows = [x for x in load("full")[0] if x["selected"]]
    for name, key, timed in (("base", "key", False), ("due", "key", True), ("more", "tech", False)):
        counts = defaultdict(Counter)
        credits = defaultdict(Counter)
        for x in rows:
            group, label = x[key], int(x["truth"][1:])
            counts[group][label] += 1
            credits[group][label] += int(x["due"] or not timed)
        d = list(counts.values())
        g = [credits[k] for k in counts]
        maximum = solve(d, g, False)
        routine = solve(d, g, False, routine=True)
        require(len(d) == report[name]["groups"] and maximum == report[name]["capped"]
                and routine == report[name]["max_routine"])
        require(sum(max(row.values()) for row in g) == report[name]["majority"])
        feasible = solve(d, g, True)
        if name != "more":
            require(feasible is None)
        print(name, len(d), maximum, routine, feasible)


if __name__ == "__main__":
    main()
