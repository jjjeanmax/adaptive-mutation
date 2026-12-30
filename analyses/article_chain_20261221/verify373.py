"""Rebuild the unclocked design and receiver references, check aggregate partitions."""
import hashlib
from collections import Counter
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
MODES = ("full", "no_final", "no_ledger")
CASES = ("normal", "extra", "swap", "late")
SCENARIOS = list(product(CASES, (False, True))) + [("substitute", False), ("repeat", False)]


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def reconstructed(seed):
    rng = Random(int(seed))
    blocks = []
    for i in range(24):
        ids = tuple(str(rng.getrandbits(96)) for _ in range(5))
        check(len(set(ids)) == 5)
        blocks.append(ids + (2*rng.randint(10, 10**7) + i%2, rng.randint(10**8, 2*10**8),
                             rng.randint(3*10**8, 4*10**8)))
    plan = list(product(range(24), MODES, ("search", "copy"), SCENARIOS))
    rng.shuffle(plan)
    for i, mode, kind, (case, secondary) in plan:
        d, other, a, b, alt, k, v, w = blocks[i]
        primary = k if kind == "search" else v
        if case in ("swap", "late"):
            a, b = b, a
        if case == "substitute":
            a = alt
        mail = [(d, 1, a, primary), (other, 1, b, w)]
        if case == "extra":
            mail.append((d, 1, alt, primary))
        # ORDER BY 1,2 preserves insert order on the two tied primary records.
        mail.sort(key=lambda t: t[:2])
        outcome = [mail, [(k, other)] if secondary and primary == k else [],
                   [(v,)] if secondary and primary == v else []]
        yield i, mode, kind, case, secondary, rng.getrandbits(1), blocks[i], outcome, outcome


def limits(normal, secondary):
    # All secondary cases have a disjoint paired normal instance, in each stratum.
    budget = normal // 20
    required = (4*secondary+4)//5
    normal_alone = normal-2*secondary
    need_normal = (4*normal+4)//5
    return dict(budget=budget, combined_required=2*required,
        normal_max=normal_alone+2*(secondary//20), normal_required=need_normal,
        necessary_separations=max(2*required-budget,
                                  need_normal-normal_alone-2*(secondary//20)))


def main():
    report = json.loads((HERE/"results373.json").read_text("utf8"))
    seal = json.loads((HERE/"seal373.json").read_text("utf8"))
    check(seal == report["seal"] and report["paired_equal"] == 576)
    data = list(reconstructed(seal["seed"]))
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    check(len(data) == seal["blocks"] == 1440)
    check(hashlib.sha256(raw).hexdigest() == seal["reference"])
    b = report["counts"]
    hidden = Counter()
    for _, mode, kind, case, side, first, block, *_ in data:
        if mode != "no_final" or case not in ("extra", "swap", "late"):
            continue
        q = ("q3" if kind == "search" else "q5") if side else "q0"
        ms = "ms"+str(2*(block[5]%2))
        hidden.update(("all", mode, case, ms, q, "first"+str(first), mode+"/"+case,
                       mode+"/"+q, mode+"/"+q+"/"+ms, mode+"/"+ms))
    def partition(parent, keys):
        for arm, metrics in b[parent].items():
            for field, value in metrics.items():
                check(value == sum(b[k][arm][field] for k in keys), parent, arm, field)
    partition("all", MODES)
    partition("all", ("first0", "first1"))
    partition("all", ("q0", "q3", "q5"))
    partition("all", ("ms0", "ms2"))
    groups = (*CASES, "repeat", "substitute")
    partition("all", groups)
    for mode in MODES:
        for group in (groups, ("q0", "q3", "q5"), ("ms0", "ms2")):
            partition(mode, [mode+"/"+item for item in group])
        for q, n in zip(("q0", "q3", "q5"), (288, 96, 96)):
            cell = mode+"/"+q
            partition(cell, [cell+"/ms0", cell+"/ms2"])
            check(b[cell]["guard"]["n"] == n)
        route = b[mode]["pairs"]
        check(route["outside"] == 288 and route["false"] == 0)
        check(route["detected"] == (0 if mode == "no_final" else 192))
        check(route["unknown"] == (480 if mode == "no_final" else 0))
    for k, group in b.items():
        n = group["evidence"]["n"]
        for a in ("guard", "literal", "cautious", "legacy"):
            g = group[a]
            check(g["n"] == n == g["exact"]+g["ambiguous"]+g["excluded"], k, a)
            check(0 <= g["strict"] <= g["in_time"] <= g["exact"], k, a)
        for a in ("count", "marginal", "pairs"):
            d = group[a]
            check(0 <= d["early"] <= d["detected"] <= d["outside"] <= d["n"] == n)
            check(d["outside"] == d["missed"] + d["detected"] + hidden[k], k, a)
    for k, values in report["timing"].items():
        check(values["n"] == b[k.split("/")[0]]["evidence"]["n"])
        check(0 < values["median"] <= values["p95"] <= values["max"])
    check(b["ms0"]["evidence"]["strict"] == 0 and b["ms2"]["evidence"]["strict"] == 714)
    check(b["full"]["pairs"]["early"] == 93)
    print("receiver hash, 1440 paired results and all partitions agree")
    print(limits(288, 96), limits(144, 48))


if __name__ == "__main__":
    main()
