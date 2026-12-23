"""First delivered singleton after start, evaluated on the frozen two-update traces."""
from collections import Counter
import gzip
import json
import sys
from limits68 import ROOT, ALL, records, require


def recount(folder, arm):
    path = ROOT / folder / "full"
    rows = []
    with gzip.open(path / "observed.jsonl.gz") as observed, gzip.open(
            path / "receiver.jsonl.gz") as receiver:
        plan = json.loads(gzip.decompress((path / "plan.json.gz").read_bytes()))
        for event, raw in zip(records(folder), observed, strict=True):
            i = event["id"]
            e = json.loads(raw)
            lane = plan["lanes"][i]
            r = [json.loads(next(receiver)), json.loads(next(receiver))][lane]
            require(e["index"] == i and e["input"][lane]["attempt"] == r["attempt"])
            ticks = e["updates"][lane]
            require(len(ticks) == 2 and r["start"] < ticks[0]["received"] <= ticks[1]["received"])
            a, b = [v["answers"][arm]["phases"] for v in ticks]
            require(b and set(b) <= set(a) and event["answers"][arm]["phases"] == b)
            # If no singleton arrives, retain the last ambiguous set.
            first = ticks[0] if len(a) == 1 else ticks[1]
            chosen = first["answers"][arm]["phases"]
            require(chosen == b)
            t = first["received"]
            due = t < min(r["finish"], r["opened"]+250_000_000)
            require(due or not event["due"])
            wrong = event["truth"] not in b
            exact = [event["truth"]] == b
            rows.append(dict(n=1, phase=event["truth"], state=event["state"],
                first_signal=ticks[0]["message"]["source"], early_single=len(a)==1,
                changed_single=len(a)==1 and a!=b, excluded=wrong,
                last_hit=exact and event["due"], first_hit=exact and due,
                first_before_commit=exact and due and t<r["committing"],
                last_wrong=len(b)==1 and wrong and event["due"],
                first_wrong=len(b)==1 and wrong and due,
                corrected_exclusion=event["truth"] not in a and not wrong,
                new_exclusion=event["truth"] in a and wrong))
    def agg(data):
        result = Counter()
        for row in data:
            result.update({k:v for k,v in row.items() if not isinstance(v,str)})
        return dict(result)
    counts = agg(rows)
    baseline = json.loads((ROOT / folder / "result.json").read_bytes())["full"]["total"][arm]
    require(counts["n"] == baseline["n"] and counts["last_hit"] == baseline["timely"]
            and counts["last_wrong"] == baseline["wrong"] and counts["excluded"] == baseline["excluded"])
    result = {"total":counts}
    for key in ("phase", "state", "first_signal"):
        result[key] = {val:agg(r for r in rows if r[key] == val) for val in sorted({r[key] for r in rows})}
    require(sorted(result["phase"]) == list(ALL))
    print(folder, arm, counts)
    return result


if __name__ == "__main__":
    require(sys.argv[1:] in ([],["--record"]))
    results = {folder: {arm:recount(folder, arm) for arm in arms}
               for folder, arms in [("commitment68", ["checked"]),
                                    ("allowed68", ["combined", "checked", "outside"])]}
    output = ROOT / "early68.json"
    if sys.argv[1:]:
        with output.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(results, f, sort_keys=True, indent=2)
            f.write("\n")
    require(json.loads(output.read_bytes()) == results)
