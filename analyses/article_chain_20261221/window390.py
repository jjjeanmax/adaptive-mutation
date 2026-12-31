"""Optimistic feasibility only. Transition labels are NEVER input to an estimator."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PINS = {
    "records316c": "3bc45e1c9fc36d20b3a14c63485c00faf453ed35c1fae4547218ffcd1f569904",
    "records316": "1fddb342c477addef3124ac4e55f732289f54e80f43a962ed9a0f4dc5a161d23",
    "check385e": "4984514f3949b459080a42cd76bbdc9e2d8b357f95565f6438206194a06b850a",
    "overlap386": "de01e03a4b7541fc5ecad56224f2ee9c54a2752b1ae4ca3daa22e830bf439cc5",
}


def check(test):
    if not test:
        raise ValueError("archive constraint violated")


def read(key):
    b = (HERE / (key + ".json")).read_bytes().replace(b"\r\n", b"\n")
    check(hashlib.sha256(b).hexdigest() == PINS[key])
    return json.loads(b)


def limits(series):
    counts = Counter()
    gaps = {q: [] for q in range(6)}
    for row in read(series)["rows"]:
        refs = [(t, q) for t, q in row["ref"] if t < row["stop"]]
        if len(refs) < 2:
            continue
        for (start, phase), end in zip(refs[1:], [r[0] for r in refs[2:]]+[row["stop"]], strict=True):
            counts[phase] += 1
            choices = [(c["send"], j, i) for j in row["episodes"]
                       for i, c in enumerate(j["calls"])
                       if start < c["send"] < min(start+250000000, end)]
            if not choices:
                continue
            send, task, index = min(choices, key=lambda x:x[0])
            check(index > 0)
            last, call = task["calls"][index-1:index+1]
            enter = call["admit" if series == "records316c" else "enter"]
            receipt = last["receipt"]
            check(receipt < start < enter < send)
            if phase == 1:
                check(index == 1 and last["verb"] == call["verb"] == 0 and last["status"] == 200)
            # P: time to prepare a lookup only. A: time to deliver new evidence.
            # S: includes the existing estimator's own runtime (optimistic).
            gaps[phase].append((enter-receipt, enter-start, send-start))
    out = {}
    for q, n in sorted(counts.items()):
        g = gaps[q]
        k = (4*n+4)//5
        row = dict(n=n, need=k, available=len(g), deficit=max(0, k-len(g)))
        if len(g) >= k:
            # Strict inequalities: equality to this order statistic fails.
            row["strict_upper_ns"] = [sorted(v, reverse=True)[k-1] for v in zip(*g)]
            cap = row["strict_upper_ns"]
            for i, cut in enumerate(cap):
                check(sum(t[i] > cut-1 for t in g) >= k > sum(t[i] > cut for t in g))
        if q == 1:
            row["by_us"] = {str(us):[sum(t[i] > us*1000 for t in g) for i in range(3)]
                            for us in (10, 20, 25, 30, 50, 100, 250, 500, 1000)}
            row["joint"] = {f"{p}_{a}":sum(t[0] > p*1000 and t[1] > a*1000 for t in g)
                            for p in (0, 100, 250, 500, 1000) for a in (0, 10, 20, 25, 30)}
        out[str(q)] = row
    return out


def bounds():
    result = {k: limits(k) for k in ("records316", "records316c")}
    reference = read("check385e")
    for q, row in result["records316c"].items():
        for key, prefix in (("n", "n"), ("available", "available")):
            check(row[key] == sum(t.get(prefix+q, 0) for t in reference["by_interval"].values()))
    _, common1, common0 = reference["overlap"]["1"]
    states = read("overlap386")
    check(common1 == result["records316c"]["1"]["available"] == states["confirmed_observed_q1"])
    check(common0 == sum(states["routine"].values()))
    # Ideal extra evidence: available cases classified perfectly. The
    # remainder has one identical key and one deterministic fallback.
    n1 = result["records316c"]["1"]["n"]
    valid = {}
    for fallback in ("routine", "q1", "uncertain"):
        options = []
        for a in range(common0+1):
            for b in range(common1+1):
                hit0 = common0 if fallback == "routine" else a
                hit1 = common1 if fallback == "q1" else b
                exclude0 = common0-a if fallback == "q1" else 0
                exclude1 = common1-b if fallback == "routine" else 0
                if (hit0*5 >= 4*common0 and hit1*5 >= 4*n1 and
                        exclude0*20 <= common0 and exclude1*20 <= n1):
                    options.append((a, b))
        low = min(options, key=lambda pair:sum(pair))
        check(all(a>=low[0] and b>=low[1] for a, b in options))
        valid[fallback] = list(low)
    result["perfect_extra_evidence_minimum_q0_q1"] = valid
    return result


if __name__ == "__main__":
    path = HERE / "windows390.json"
    data = bounds()
    if sys.argv[1:] == ["--save"]:
        with path.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(data, out, sort_keys=True, indent=1)
            out.write("\n")
    check(json.loads(path.read_text(encoding="utf-8")) == data)
    print("minimum", data["perfect_extra_evidence_minimum_q0_q1"])
    for series in ("records316", "records316c"):
        print(series, data[series]["1"])
