"""Cross-run clock audit. Read the two committed 184T files only, no private input."""
from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median_low, median_high
import sys
import zlib

ROOT = Path(__file__).resolve().parent
CLOCK = "485dc872ad67301cc5b9cf244123edbd2cf471cd1a6d28325c0803affe4d4855"
SCORE = "23d3e91775492bd90acadc3b72afc81794f75c434bac65c5707159ae31774f7f"
NAMES = ["control", "raw", "conflict", "prepared", "repeat"]
STEP = 100
LIMIT = 250_000_000


def check(value):
    if not value:
        raise ValueError("archive or consistency check failed")


def read(name, digest):
    data = (ROOT / name).read_bytes()
    check(sha256(data).hexdigest() == digest)
    return json.loads(data)


def summary(tally, distances):
    n = tally["n"]
    check(n == len(distances))
    result = dict(tally)
    result["abs_use_gap_middle_ns"] = [median_low(distances), median_high(distances)]
    for key in ("zero_begin_ge_four_use", "four_begin_ge_zero_use",
                "raw_arrival_ge_use", "raw_decode_ge_use", "raw_entry_ge_use",
                "raw_arrival_ge_repeat_use", "raw_entry_ge_repeat_use"):
        result["remaining_" + key] = n - tally[key]
    return result


def inspect(group, counts, distances):
    order, arms = group
    check(sorted(order) == list(range(5)) and len(arms) == 5)
    (h0, rows0), (h1, rows1), (h4, rows4) = (arms[k][0] for k in (0, 1, 4))
    check(0 < len(rows0) == len(rows1) == len(rows4))
    for k in (0, 1, 4):
        check(len(arms[k][4]) == len(rows0))
    counts.update(groups=1)
    for j, (r0, r1, r4) in enumerate(zip(rows0, rows1, rows4, strict=True)):
        check(arms[0][4][j][2:] == arms[1][4][j][2:] == arms[4][4][j][2:])
        check(r0[1:5] == r4[1:5] == [None]*4 and r0[10:] == r4[10:] == [0, 0])
        for h, row in ((h0, r0), (h1, r1), (h4, r4)):
            seq = [h[3], h[4], h[1], *[v for v in row[:10] if v is not None], h[5], h[6]]
            check(seq == sorted(seq) and all(type(t) is int and t >= 0 and t % STEP == 0 for t in seq))
        zero, repeat = r0[7], r4[7]
        arrival, decoded = h1[4], h1[1]
        entry, sample, first, use = r1[1], r1[2], r1[4], r1[7]
        own = min(first, use, LIMIT)
        live = bool(r1[11]) and entry < sample < own
        distances.append(abs(zero - repeat))
        counts.update(n=1, zero_begin_ge_four_use=int(r0[0] >= repeat),
                      four_begin_ge_zero_use=int(r4[0] >= zero),
                      zero_arrival_ge_four_use=int(h0[4] >= repeat),
                      four_arrival_ge_zero_use=int(h4[4] >= zero),
                      raw_arrival_ge_use=int(arrival >= zero),
                      raw_decode_ge_use=int(decoded >= zero),
                      raw_entry_ge_use=int(entry >= zero),
                      raw_arrival_ge_repeat_use=int(arrival >= repeat),
                      raw_entry_ge_repeat_use=int(entry >= repeat),
                      raw_possible=int(entry + STEP < min(own, zero)),
                      raw_possible_repeat=int(entry + STEP < min(own, repeat)),
                      raw_possible_both=int(entry + STEP < min(own, zero, repeat)),
                      raw_possible_self=int(entry + STEP < own),
                      raw_live=int(live), raw_live_if_closed=int(live and entry >= zero),
                      raw_delivered=int(live and sample < zero))
        for k, token, blocked in ((0, "zero", r0[0] >= repeat), (4, "four", r4[0] >= zero)):
            key = token + ("_earlier" if order.index(k) < order.index(4-k) else "_later")
            counts[key] += 1
            counts[key + "_blocked"] += int(blocked)


def report():
    doc = read("times184t.json", CLOCK)
    score = read("score184t.json", SCORE)
    check(doc["names"] == NAMES and doc["seed"] == 184403 and score["time"] == CLOCK)
    result = {}
    for mode in ("clean", "single", "bursts"):
        for size in (1, 256):
            tag = f"{mode}/{size}"
            path = tag + "/raw"
            cells = [score["scores"][path + f"/q{q}"] for q in range(6)]
            totals = [cell["n"] for cell in cells]
            minimum = [(4*n+4)//5 for n in totals]
            check(sum(totals) == 6088 and sum(minimum) == 4872)
            totals_all, gaps, rows = Counter(), [], []
            for run in range(12):
                blob = doc["batches"].pop(f"{tag}/{run}")
                tape = json.loads(zlib.decompress(b64decode(blob, validate=True)))
                counts, distances = Counter(), []
                for group in tape:
                    inspect(group, counts, distances)
                check(counts["n"] == score["per_run"][path + f"/{run}"]["n"])
                rows.append(dict(run=run, **summary(counts, distances)))
                totals_all.update(counts)
                gaps.extend(distances)
            audit = summary(totals_all, gaps)
            check(audit["n"] == sum(totals) and audit["groups"] == 5120)
            for ours, original in (("raw_entry_ge_use", "first_closed"),
                                   ("raw_possible", "primary_possible"),
                                   ("raw_possible_repeat", "alternative_possible"),
                                   ("raw_possible_both", "both_possible"),
                                   ("raw_possible_self", "self_possible"),
                                   ("raw_live", "live_delivered"), ("raw_delivered", "delivered")):
                check(audit[ours] == score["windows"][path][original])
            for key in ("remaining_zero_begin_ge_four_use", "remaining_four_begin_ge_zero_use",
                        "remaining_raw_arrival_ge_use", "remaining_raw_arrival_ge_repeat_use",
                        "raw_possible", "raw_possible_repeat"):
                audit["runs_short_of_80pct_" + key] = sum(5*r[key] < 4*r["n"] for r in rows)
            result[tag] = dict(phase_counts=totals, minimum_right=minimum, minimum=sum(minimum),
                               all=audit, runs=rows)
    check(not doc["batches"])
    return dict(clock=CLOCK, score=SCORE, runs=result)


if __name__ == "__main__":
    path = ROOT / "aa185.json"
    data = (json.dumps(report(), indent=2, sort_keys=True) + "\n").encode()
    if sys.argv[1:] == ["--write"]:
        with path.open("xb") as out:
            out.write(data)
    else:
        check(not sys.argv[1:] and path.read_bytes() == data)
    print(path.name, sha256(data).hexdigest())
