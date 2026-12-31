"""Reproduce the contents by a direct, separate closed form. Check timing sums."""
from pathlib import Path
import json
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture389 import METHODS, SHAPES, scenarios, check


def load(name):
    return json.loads((Path(__file__).parent / (name + ".json")).read_bytes())


def verify():
    doc = load("results389")
    seal = load("seal389")
    check(doc["seal"] == seal and seal["rows"] == 7680)
    rows, pairs = doc["rows"], doc["pairs"]
    for k, v in rows.items():
        check(v["n"] == v["correct"] + v["excluded"] + v["unknown"], k)
        if "strict" in v:
            check(0 <= v["strict"] <= v["own"] <= v["correct"], k)
            check(v["strict"] <= v["in_time"] <= v["n"], k)
    for k, v in pairs.items():
        g, method = k.rsplit("/", 1)
        a, b = [rows[f"{g}/{i}/{method}"] for i in (1, 2)]
        check(a["n"] == b["n"] == v["n"], k)
        for key, name in (("correct","both"), ("excluded","reversed"), ("strict","strict")):
            x, y = a.get(key, 0), b.get(key, 0)
            check(max(0, x+y-v["n"]) <= v[name] <= min(x,y), k)
    for method in METHODS:
        for i in (1, 2):
            for by in (["family/"+k for k in SHAPES], ["choice/"+str(k) for k in range(4)],
                       ["work/0","work/4096"], ["revision/stable","revision/revised","revision/late"]):
                for k, num in rows[f"total/{i}/{method}"].items():
                    check(sum(rows[f"{g}/{i}/{method}"][k] for g in by) == num, method, k)
    # Regenerate which arm benefits from the actual response. Do not import the predictor.
    expected = {}
    for key, _, state, values, answer, _, _, _ in scenarios(seal["blocks"]):
        block, _, variant, revision, work, _ = key
        facts = []
        for j in (0, 1):
            order = sorted((s[1][j], s[2]) for s in state if s[3])
            facts.append([1 if values[j] in links else 2 for _, links in order[-2:]])
        actual = facts[answer][-1 if revision=="stable" else -2]
        check((facts[0][-1] == facts[1][-1]) == (variant in (0, 3)))
        for method in ("simple", "subsets", "refresh", "drop"):
            rank = -2 if method == "refresh" and revision == "revised" else -1
            guess = facts[0][rank] | facts[1][rank]
            if method == "drop" and block % 4 == 0:
                guess = 3
            group = revision+"/"+str(work)+("/fixed" if variant in (0, 3) else "/either")
            result = expected.setdefault(f"{group}/{actual}/{method}", [0, 0, 0])
            result[2 if guess == 3 else int(guess != actual)] += 1
    for name, nums in expected.items():
        check([rows[name][k] for k in ("correct","excluded","unknown")] == nums, name)
    for k, val in doc["time_ns"].items():
        check(val["n"] == 3840 and val["p05"] <= val["median"] <= val["p95"], k)
    print("counts", len(rows), "paired groups", len(pairs), "regenerated", len(expected))


if __name__ == "__main__":
    verify()
