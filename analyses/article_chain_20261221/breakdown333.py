"""Recount the unit-tempo loss comparison from sealed masks, without score333.

python -I -B breakdown333.py ROOT FORECASTS [--write]
ROOT is the pinned R08B root. No replays or model code are invoked.
Results are aggregate counts. Record indices follow the zero-based inventory.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
from zlib import decompress

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from score138 import reference
from reference_order146 import ordering

RAW = "971be7876bb98b8252884c64168d6a19237db3031e4e5677fd824d716f18323b"
FORECASTS = "a271330109577a02fa797bc07dad85e8f3d7a4d2495a48a6af66e27e4154bfc8"
SOURCE330 = "1a1d7a6bd605bf90e277d1633094c736a5855b6dff68873b896d17bf9c94020a"
METHODS = ("legacy", "fixed", "adaptive")
FULL = (4, 5, 10, 11)


def require(ok):
    if not ok:
        raise ValueError("seal, coverage or alignment mismatch")


def unpack(blob):
    n, expected, encoded = blob
    data = decompress(b64decode(encoded, validate=True))
    require(len(data) == n and sha256(data).hexdigest() == expected)
    return data


def classify(labels, masks):
    bins = [[] for _ in range(6)]
    for phase, mask in zip(labels, masks, strict=True):
        require(0 < mask <= 63)
        bins[phase].append(mask)
    counts = {}
    for q, values in enumerate(bins):
        truth = 1 << q
        n = len(values)
        good = values.count(truth)
        excluded = sum((x & truth) == 0 for x in values)
        passed = n > 0 and good >= (4 * n + 4) // 5 and excluded <= n // 20
        counts[q] = (n, good, excluded, passed)
    return counts


def audit(root, file):
    paths = sorted((root / "private_runs").glob("*.json"), key=lambda f: f.stem)
    docs = [path.read_bytes() for path in paths]
    require(len(docs) == 12 and sha256(b"".join(sha256(b).digest() for b in docs)).hexdigest() == RAW)
    raw = file.read_bytes()
    require(sha256(raw).hexdigest() == FORECASTS)
    runs = json.loads(raw)
    original = (HERE / "forecasts330.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(original).hexdigest() == SOURCE330)
    archive = json.loads(original)["runs"]
    stats = defaultdict(Counter)
    mode_scores = defaultdict(Counter)
    detail = defaultdict(Counter)
    boundaries = defaultdict(Counter)
    restored = Counter()
    common = Counter()
    for i in FULL:
        rec = json.loads(docs[i])
        refs = reference(rec)
        tags = ordering(rec)
        views = {"primary": [x[3] for x in refs],
                 "ordered": [x[4] if tag == "before" else x[3]
                             for x, tag in zip(refs, tags, strict=True)]}
        changed = [j for j, (u, w) in enumerate(zip(*views.values(), strict=True)) if u != w]
        boundaries[str(i)].update(f"q{refs[j][3]}_to_q{refs[j][4]}" for j in changed)
        trial = runs[str(i)]
        gaps = defaultdict(set)
        for key, columns in trial["loss"].items():
            mode, gap, scale = map(int, key.split("/"))
            if scale != 100:
                continue
            gaps[mode].add(gap)
            original_packet, start, branch = archive[f"{i}/{mode}/{gap}"][2]
            old = unpack(original_packet)[::4]
            for col, (name, entry) in enumerate(zip(METHODS, columns, strict=True)):
                blob, rejoined, forked = entry
                masks = unpack(blob)
                require((rejoined, forked) == (start, branch))
                if name == "legacy":
                    require(masks == old)
                    restored.update(cells=1, positions=len(masks))
                for view, labels in views.items():
                    label = f"{name}/{view}"
                    phases = classify(labels, masks)
                    passed = all(row[3] for row in phases.values())
                    stats[label][str(i)] += int(passed)
                    mode_scores[label][mode] += int(passed)
                    for q, (n, good, excluded, ok) in phases.items():
                        if not ok:
                            stats[label][f"failed_q{q}"] += 1
                        if i == 5 and q == 2:
                            detail[label][(n, good, excluded)] += 1
                if i == 5:
                    intact = unpack(trial["intact"]["100"][col + 3])
                    if name == "adaptive":
                        failed = [j for j, q in enumerate(views["primary"])
                                  if q == 2 and not masks[j] & 4]
                        require(len(failed) == 2 and len({refs[j][0] for j in failed}) == 1)
                        require(all(tags[j] == "before" and views["ordered"][j] == 1
                                    and masks[j] == intact[j] == 2 and old[j] == 7 for j in failed))
                        common.update([tuple(failed)])
                    for j in changed:
                        u, w = views["primary"][j], views["ordered"][j]
                        if 2 not in (u, w):
                            continue
                        require(refs[j][5] and tags[j] == "before")
                        tag = f"{name}/q{u}_to_q{w}"
                        boundaries[tag][str(masks[j])] += 1
                        boundaries[tag]["same_as_intact"] += int(masks[j] == intact[j])
        require(set(gaps) == set(range(49)) and all(len(gs) == 2 for gs in gaps.values()))
    require(restored == {"cells": 392, "positions": 226478} and len(common) == 1)
    for key, by_mode in mode_scores.items():
        stats[key]["passed_cells"] = sum(by_mode.values())
        stats[key]["passed_modes"] = sum(v == 8 for v in by_mode.values())
        stats[key]["min_passed_of_eight"] = min(by_mode.values())
        stats[key]["max_passed_of_eight"] = max(by_mode.values())
    return {"legacy_matches_330": restored, "passed_by_record_and_failed_by_phase": stats,
            "same_two_tied_errors_without_impact_of_loss": sum(common.values()),
            "changed_reference_and_record5_masks": boundaries,
            "record5_q2": {k: [dict(n=n, correct=g, excluded=e, cells=c)
                               for (n, g, e), c in sorted(rows.items())]
                           for k, rows in detail.items()}}


if __name__ == "__main__":
    require(sys.argv[3:] in ([], ["--write"]))
    data = audit(Path(sys.argv[1]), Path(sys.argv[2]))
    text = json.dumps(data, sort_keys=True, indent=2) + "\n"
    if sys.argv[3:]:
        with (HERE / "breakdown333.json").open("x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(text, end="")
