"""Post hoc limits. Use no implementation modules, only the frozen ledgers."""
from collections import Counter, defaultdict
from pathlib import Path
import gzip
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parent
ALL = tuple("q" + str(i) for i in range(6))


def require(value):
    if not value:
        raise ValueError("archive invariant failed")


def records(directory):
    base = ROOT / directory
    pins = json.loads((base / "hashes.json").read_bytes())["full"]

    def read(name):
        raw = gzip.decompress((base / "full" / (name + ".gz")).read_bytes())
        require(hashlib.sha256(raw).hexdigest() == pins[name])
        if name.endswith(".json"):
            return json.loads(raw)
        return [json.loads(v) for v in raw.splitlines()]

    plan = read("plan.json")
    observed = read("observed.jsonl")
    owners = read("owner.jsonl")
    receivers = read("receiver.jsonl")
    require(len(owners) == len(receivers) == 4320 and len(observed) == 2160)
    for i, e in enumerate(observed):
        lane = plan["lanes"][i]
        j = i * 2 + lane
        p = e["input"][lane]
        final = e["updates"][lane][-1]
        received = final["received"]
        snap = e["latest" if "latest" in e else "snapshots"][lane]
        # Up to the freeze of this key only observer-side information is used.
        allowed = p.get("allowed")
        first = e["prior"][lane] if "prior" in e else snap
        flags = tuple(sorted((u == p["destination"], u in p["route"],
                              u in p["budget"], u == p["need"], u == snap["unit"],
                              allowed is not None and u in allowed) for u in p["accounts"]))
        signals = tuple(sorted((z["message"]["source"], tuple(z["message"]["values"]))
                               for z in e["updates"][lane]))
        key = (flags, signals, snap["reason"])
        enriched = tuple(sorted((u == p["destination"], u in p["route"],
                                 u in p["budget"], u == p["need"], u == snap["unit"],
                                 allowed is not None and u in allowed, u == first["unit"])
                                for u in p["accounts"]))
        history = (enriched, signals, snap["reason"], first["reason"])
        order = tuple(z["message"]["source"] for z in e["updates"][lane])
        # Join the private assignment and persisted effect for scoring only.
        r, owner = receivers[j], owners[j]
        require(p["attempt"] == r["attempt"] == owner["attempt"] and i == e["index"])
        chosen, = owner["chain"]
        actual, = [u for u, count in zip(p["accounts"], r["units"]) if count]
        table, = [k for k, entries in enumerate(r["rows"], 1) if entries]
        require(actual == p["destination"] and chosen in owner["eligible"])
        truth = ALL[0 if actual == chosen else table]
        due = r["start"] < received < r["finish"] and received - r["opened"] < 250_000_000
        state = plan["plan"][i][-1] if directory == "allowed68" else "no_list"
        yield dict(key=key, history=history, ordered=(history, order), id=i, truth=truth, due=due, state=state,
                   commit=due and received < r["committing"], answers=final["answers"],
                   lag=received - r["opened"], outside=actual not in owner["eligible"])


def verify(rows, summary):
    require(len(rows) == summary["meta"]["n"])
    for arm in rows[0]["answers"]:
        counts = dict.fromkeys(("n", "timely", "excluded", "late", "wrong", "before_commit"), 0)
        for x in rows:
            a = x["answers"][arm]
            require(a["automatic_defender_action_authorized"] is False)
            phases = a["phases"]
            hit = phases == [x["truth"]]
            miss = x["truth"] not in phases
            counts["n"] += 1
            counts["timely"] += hit and x["due"]
            counts["late"] += hit and not x["due"]
            counts["excluded"] += miss
            counts["wrong"] += miss and x["due"] and len(phases) == 1
            counts["before_commit"] += hit and x["commit"]
        require(all(summary[arm][k] == v for k, v in counts.items()))


def bound(rows, projection="key", when=None):
    by_key = defaultdict(Counter)
    rewards = defaultdict(Counter)
    truth = Counter()
    timely = Counter()
    example = {}
    lag = []
    for x in rows:
        k, q = x[projection], x["truth"]
        by_key[k][q] += 1
        rewards[k][q] += int(when is None or x[when])
        truth[q] += 1
        timely[q] += x["due"]
        example.setdefault(k, {}).setdefault(q, x["id"])
        lag.append(x["lag"])
    mixed = [k for k in by_key if len(by_key[k]) > 1]
    require(set(truth) == set(ALL) and all(len(v) <= 2 for v in by_key.values()))
    required = sum((4*n + 4)//5 for n in truth.values())
    budget = sum(n//20 for n in truth.values())
    # Each mixed group admits a routine or a single non-routine category.
    # Choose q0, qk or retain both. The cost is charged to the excluded phase.
    # DP for fixed k and both budgets, then convolve over the shared q0 budget.
    pure = sum(sum(rewards[k].values()) for k,v in by_key.items() if len(v) == 1)
    majority = sum(max(v.values()) for v in rewards.values())
    limits = {q:n//20 for q,n in truth.items()}
    dp = {0:pure}
    routine = sum(rewards[k]["q0"] for k,v in by_key.items() if len(v) == 1)
    extra = {}
    for q in ALL[1:]:
        local = {(0,0):0}
        for key in mixed:
            if q not in by_key[key]:
                continue
            counts = by_key[key]
            require(set(counts) == {"q0", q})
            a,b = counts["q0"], counts[q]
            step = local.copy()
            for (i,j), hits in local.items():
                for u,v,h in ((i+a,j,hits+rewards[key][q]), (i,j+b,hits+rewards[key]["q0"])):
                    if u <= limits["q0"] and v <= limits[q]:
                        step[u,v] = max(step.get((u,v),0), h)
            local = step
        # If routine hits alone matter, keeping every qk uncertain has no cost.
        # Hence group contributions add without spending any q0 exclusions.
        extra[q] = max(score for (cost, _), score in local.items() if not cost)
        merged = {}
        for (i,_), value in local.items():
            for j, prior in dp.items():
                if i+j <= limits["q0"]:
                    merged[i+j] = max(merged.get(i+j,0), value+prior)
        dp = merged
    cap = max(dp.values())
    require(pure <= int(cap) <= majority <= len(rows))
    return dict(n=len(rows), minimum_hits=required, exclusion_budget=budget, groups=len(by_key),
                routine_pure=routine, routine_extra=extra, max_routine=routine+sum(extra.values()),
                minimum_routine=(4*truth["q0"]+4)//5,
                mixed=len(mixed), pure_rows=pure, majority=majority, capped=int(cap),
                on_time=sum(timely.values()), before_commit=sum(x["commit"] for x in rows),
                under_250ms=sum(t < 250_000_000 for t in lag), on_time_by_phase=dict(timely),
                outside=sum(x["outside"] for x in rows),
                first_mismatch=example[mixed[0]] if mixed else None)


def summary(folder):
    full = json.loads((ROOT / folder / "result.json").read_bytes())["full"]
    rows = list(records(folder))
    verify(rows, full["total"])
    for q in ALL:
        verify([r for r in rows if r["truth"] == q], full["truth"][q])
    result = {"total": bound(rows)}
    for projection in ("history", "ordered"):
        result[projection] = bound(rows, projection)
    for when in ("due", "commit"):
        result[when] = bound(rows, when=when)
    for state, ref in full.get("state", {}).items():
        subset = [r for r in rows if r["state"] == state]
        verify(subset, ref)
        for q in ALL:
            verify([r for r in subset if r["truth"] == q], full["by_state"][state]["phases"][q])
        result[state] = bound(subset)
    return result


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["--record"]))
    results = {folder:summary(folder) for folder in ("commitment68","allowed68")}
    output = ROOT / "limits68.json"
    if sys.argv[1:]:
        with output.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(results, f, sort_keys=True, indent=2)
            f.write("\n")
    require(json.loads(output.read_bytes()) == results)
    for name, slices in results.items():
        for group, values in slices.items():
            print(name, group, values)
