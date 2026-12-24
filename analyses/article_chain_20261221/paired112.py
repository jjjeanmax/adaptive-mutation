"""Paired first-request scoring of completed predictions. No observation IDs exported."""
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binding108 as b
from pairs112 import pairs, source
from visible111 import _timeline, DUE, HORIZON
from binding108 import clock, require

METHODS = ("agree", "confirm", "watch5", "dispute", "prompt", "pulse")
SCHEDULES = ("drop106", "chain106", "single107", "bursts107", "barrier110",
             "single111", "bursts111", "single112", "bursts112")
SIZES = {"any": 47, "first": 4}
OUTCOMES = ("missing", "late", "expired", "superseded", "unknown", "wrong", "fresh")
FLAGS = ("timely", "before_expiry", "before_return", "fresh_before_return")


def side(row, item, cut_index, calls, status, stamps, labels, returned):
    """Classify the *first* eligible query. Never search ahead for a better answer."""
    result = b.compare(row, item, cut_index, calls, stamps, labels, returned)
    if result is None:
        return "missing", set()
    cut, end, _, _, q = calls[cut_index]
    flags = set()
    if result["timely"]:
        flags.add("timely")
    if result["before_return"]:
        flags.add("before_return")
    if end < min(cut+DUE, HORIZON):
        flags.add("before_expiry")
    if not result["kept"]:
        return "late", flags
    if end == cut+DUE:
        return "expired", flags
    if status[cut_index] in ("older", "same_packet"):
        return "superseded", flags
    require(status[cut_index] == "held", "invalid holding classification")
    if q == 6:
        return "unknown", flags
    if q != item.phase:
        return "wrong", flags
    if "before_return" in flags:
        flags.add("fresh_before_return")
    return "fresh", flags


def summary(left, right):
    """Both denominators stay fixed even if the corresponding HTTP event is missing."""
    require(len(left) == len(right), "incomplete comparison")
    out = Counter(n=len(left))
    winners = set()
    for i, (a, z) in enumerate(zip(left, right, strict=True)):
        for name, (value, flags) in (("q0", a), ("q5", z)):
            out[name+"_"+value] += 1
            for flag in FLAGS:
                out[name+"_"+flag] += int(flag in flags)
        for flag in FLAGS:
            out["both_"+flag] += int(flag in a[1] and flag in z[1])
        out["missing_any"] += int("missing" in (a[0], z[0]))
        if a[0] == z[0] == "fresh":
            winners.add(i)
    out["both_fresh"] = len(winners)
    for name in ("q0", "q5"):
        for field in OUTCOMES:
            out.setdefault(name+"_"+field, 0)
        require(sum(out[name+"_"+field] for field in OUTCOMES) == len(left), "side coverage")
    require(out["both_fresh_before_return"] <= out["both_fresh"] <= out["both_timely"]
            <= len(left)-out["missing_any"], "paired count")
    return out, winners


def inspect(streams, groups, methods=METHODS):
    """Only now join complete results to the original r06 annotations and client returns."""
    selected = defaultdict(set)
    for group in groups.values():
        for left, right in group:
            require((left.phase, right.phase) == (0, 5) and left.signature == right.signature,
                    "invalid pair")
            selected[left.run_id].add(left)
            selected[right.run_id].add(right)
    cache = {m:{} for m in methods}
    for uid, items in selected.items():
        row, events, calls = streams[uid]
        stamps = [clock(x["time_s"]) for x in row["truth"]]
        labels = [x["state"] for x in row["truth"]]
        require(all(a < b and q != r for a,b,q,r in zip(stamps,stamps[1:],labels,labels[1:])),
                "invalid interval")
        indices = b.cuts(row, events, items)
        returns = b.returns_for(row, items)
        for m, results in calls.items():
            _, status = _timeline(results)
            for item in items:
                cache[m][item] = side(row, item, indices[item.event], results, status,
                                      stamps, labels, returns[item.event])
    tables, hits = {}, {}
    for name, group in groups.items():
        tables[name], hits[name] = {}, {}
        for m, outcomes in cache.items():
            left = [outcomes[a] for a,_ in group]
            right = [outcomes[z] for _,z in group]
            tables[name][m], hits[name][m] = summary(left, right)
        require(len({t["missing_any"] for t in tables[name].values()}) == 1, "unequal access")
        for m, successes in hits[name].items():
            control = hits[name]["confirm"]
            for label, rejected, indices in (("gained", "confirm", successes-control),
                                              ("lost", m, control-successes)):
                tables[name][m][label+"_vs_confirm"] = len(indices)
                for idx in indices:
                    u,v = [cache[rejected][item][0] for item in group[idx]]
                    tables[name][m][f"{label}_q0_{u}_q5_{v}"] += 1
    return tables, hits


def earliest_cut(records, group):
    """Optimistic ceiling before any added delivery loss, queue or inference."""
    untouched = {r["run_id"]:r for r in records}
    out = Counter(q0_before_return=0, q5_before_return=0, both_before_return=0)
    for pair in group:
        possible = []
        for item in pair:
            row = untouched[item.run_id]
            i = b.cuts(row, row["events"], [item])[item.event]
            require(item.cut_ns == b.s.START+i*b.s.STEP, "original cut")
            returned = b.returns_for(row, [item])[item.event]
            possible.append(item.cut_ns*b.SCALE < returned)
            out[f"q{item.phase}_before_return"] += possible[-1]
        out["both_before_return"] += all(possible)
    return out


def compute(root):
    import score112 as study
    require(len(study.RULES) == len(METHODS) and set(study.RULES) == set(METHODS)
            and len(study.ALL) == len(SCHEDULES) and set(study.ALL) == set(SCHEDULES),
            "schedule scope")
    series, groups, roster = {}, None, None
    traces = {}
    distribution = {name:{m:Counter() for m in METHODS} for name in SIZES}
    for mode in SCHEDULES:
        streams = {}
        for row, events, _, calls in study.replays(root, mode):
            uid = row["run_id"]
            require(uid not in streams and set(calls) == set(METHODS)
                    and all(len(seq) == 477 for seq in calls.values()), "incomplete predictions")
            streams[uid] = row, events, calls
        require(len(streams) == 216, "missing stream")
        if groups is None:
            rows = source.runs(root, "r06")
            roster = {row["run_id"] for row in rows}
            groups = {name:pairs(rows, first=(name=="first")) for name in SIZES}
            require({name:len(group) for name,group in groups.items()} == SIZES, "different pairs")
            require(set(groups["first"]) <= set(groups["any"]), "first-read subset changed")
        require(set(streams) == roster, "roster mismatch")
        traces[mode] = study.sha(study.HERE/(mode+"_trace.json"))
        series[mode], hits = inspect(streams, groups)
        for name, methods in hits.items():
            for m, indices in methods.items():
                distribution[name][m].update(indices)
        del streams
    histograms = {}
    for name, n in SIZES.items():
        histograms[name] = {m:dict(Counter(str(bucket[i]) for i in range(n)))
                            for m,bucket in distribution[name].items()}
    original = {name:earliest_cut(rows, group) for name,group in groups.items()}
    for tables in series.values():
        for name, methods in tables.items():
            require(all(c[k] <= n for c in methods.values() for k,n in original[name].items()),
                    "response predates earliest possible query")
    return dict(archive_sha256=source.ARCHIVES["r06"][1], sizes=SIZES, traces=traces,
                original_cut=original, schedules=series,
                count_by_schedules=histograms)


if __name__ == "__main__":
    folder, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        output = compute(Path(folder))
    for mode, tables in output["schedules"].items():
        print(mode, [[table[m]["both_fresh"] for m in METHODS] for table in tables.values()])
    b.s.stats.write("paired112_result", output, flags)
