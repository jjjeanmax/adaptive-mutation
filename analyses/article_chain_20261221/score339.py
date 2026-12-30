"""Independently verify final SQL rows, frozen forecasts and timing in 339.

python -I -B score339.py [--write] [folder]
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
DEFAULT = Path("G:/dissertation/Lab02/series339/stock")
MODES = ("repair", "copy_x", "copy_y", "err_x", "err_y", "audit_x",
         "audit_y", "also_x", "also_y", "gate_x", "gate_y")
POLICIES = ("full", "deny_on_signal", "conditional", "direct", "minimum")


def require(ok):
    if not ok:
        raise ValueError("invalid trial")


def measures(c, table):
    """Match the two original cell values at the designated positions."""
    mode, raw = c["mode"], c["rows"]
    audit = mode.startswith(("audit_", "also_"))
    col = int(mode.endswith("y"))
    k1, k2 = c["targets"]
    if not table:
        return 0, 0, 0, 0
    require(len(table) == len(raw) and all(len(r) == 4 for r in table))
    require([r[0] for r in table] == list(range(len(raw))))
    fixed = all(r[1] == (raw[r[0]][1] if r[0] in c["repair"] else None) and
                r[2] == sum(y for x, y in raw) for r in table)
    recovered = sum(table[k][3] == raw[k][col] for k in (k1, k2))
    filled = sum(table[k][3] is not None for k in (k1, k2))
    require(all(r[3] is None for r in table if r[0] not in c["targets"]))
    return int(fixed and (not audit or recovered == 2)), int(recovered == 2), recovered, filled


def verify(folder):
    pins = json.loads((folder/"seal.json").read_bytes())
    for name in ("live339.py", "phase_projection_check.py", "score339.py"):
        file = (LAB if name.startswith("phase") else HERE)/name
        require(sha256(file.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == pins[name])

    def get(name):
        data = (folder/(name+".json")).read_bytes()
        require(sha256(data).hexdigest() == pins[name])
        return json.loads(data)

    p, results, jobs = get("predictions"), get("outputs"), get("cases")
    require(p.keys() == results.keys() == jobs.keys() and len(jobs) == 264)
    rows, families, seen, clocks = {}, defaultdict(Counter), {}, []
    groups = {k: Counter() for k in MODES}
    effects = {k: {a: Counter() for a in POLICIES} for k in MODES}
    for key, c in jobs.items():
        b, mode = c["block"], c["mode"]
        require(0 <= b < 24 and (b, mode) not in seen)
        seen[b, mode] = key
        v = tuple((k, str(x)) for k, x in c.items() if k != "mode")
        require(rows.setdefault(b, v) == v)
        require(len(c["rows"]) == len(c["events"]) == len(c["cache"]) == 12)
        require(sum(c["events"]) == sum(c["cache"]))
        require({i for i in range(12) if c["events"][i] != c["cache"][i]} == set(c["repair"]))
        require(len(set(c["repair"] + c["targets"])) == 4)
        f, table = p[key], results[key]
        require(set(table) == set(POLICIES))
        require(all(f[k] == 63 for k in ("lost", "late", "other", "default")))
        goal = 1 if mode.startswith(("repair", "err_", "audit_")) else 8 if mode.endswith("x") else 32
        audit = mode.startswith(("audit_", "also_"))
        column = mode[-1] if audit else "-"
        # Reconstruct each expected contrast from first principles.
        expected = []
        if column != "x":
            expected.extend(mode in ("copy_x", "err_x") and i in c["targets"] for i in range(12))
        if column != "y":
            left = sorted(set(range(12))-set(c["repair"]))
            expected.extend(mode in ("copy_y", "err_y") and
                            bool(set(pair) & set(c["targets"])) for pair in
                            ((i, left[-1]) for i in left[:-1]))
        require(f["changes"] == expected)
        families[b, column, tuple(expected)][goal] += 1
        g = groups[mode]
        arrival, at, read, control = f["clock"]
        require(0 <= arrival <= at <= read and control >= 0)
        clocks.append((at, control, f["checked_first"]))
        timely = at < read and at <= 250_000_000
        g.update(n=1, correct=int(f["estimate"] == goal),
                 timely_correct=int(f["estimate"] == goal and timely),
                 wrong=int(not (f["estimate"] & goal)),
                 first_correct=int(f["first"] == goal and timely),
                 strict_correct=int(f["estimate"] == goal and timely and at < control),
                 differed_from_direct=int(table["conditional"] != table["direct"]))
        for policy in POLICIES:
            ok, both, recovered, filled = measures(c, table[policy])
            effects[mode][policy].update(required=ok, exactly_both=both, matched_cells=recovered,
                                         populated=filled)
            if policy == "full":
                require(ok and both == int(mode != "repair"))
    require(len(seen) == 24*len(MODES))
    timing = dict()
    for order in ("all", 0, 1):
        times = [(a, d) for a, d, x in clocks if order == "all" or x == order]
        delay = [a for a, _ in times]
        baseline = [d for _, d in times]
        timing[str(order)] = dict(n=len(times), paired_early=sum(a < d for a, d in times),
                                  median_ns=median(delay), max_ns=max(delay),
                                  median_control_ns=median(baseline),
                                  budget=sum(a <= 250_000_000 for a in delay))
    return dict(pins=pins, groups=groups, effects=effects, timing=timing,
                distinct_evidence=len(families), perfect_information_bound=sum(
                    max(g.values()) for g in families.values()),
                collisions=sum(len(g) > 1 for g in families.values()))


if __name__ == "__main__":
    args = sys.argv[1:]
    create = "--write" in args
    if create:
        args.remove("--write")
    require(len(args) <= 1)
    result = verify(DEFAULT if not args else Path(args[0]))
    dest = HERE/"scores339.json"
    text = json.dumps(result, indent=2, sort_keys=True)+"\n"
    if create:
        with dest.open("x", encoding="utf-8", newline="\n") as file:
            file.write(text)
    require(dest.read_text(encoding="utf-8") == text)
    print(result["timing"])
    print(result["perfect_information_bound"], result["collisions"])
