"""Stand-alone aggregate-only GUIDE Test v2 recomputation for PLAN156.

Usage: python -B crosscheck156.py PATH_TO_GUIDE_Test.csv
Only the Python standard library is needed. The reference summary is opened
after prediction. Raw records and case keys stay in memory.
"""
from collections import Counter, defaultdict
from datetime import datetime
import csv
import hashlib
import json
from pathlib import Path
import sys


def require(cond):
    if not cond:
        raise ValueError("unexpected source or aggregate mismatch")


def collect(path):
    with path.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() ==
                "fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3")
    examples, other, ids = {}, {}, {}
    with path.open(encoding="utf-8-sig", newline="") as src:
        items = csv.reader(src)
        header = next(items)
        require(len(header) == len(set(header)))
        cols = {k: header.index(v) for k, v in [
            ("Machine", "DeviceId"), ("User", "AccountObjectId"),
            ("MailMessage", "NetworkMessageId"), ("File", "Sha256")]}
        orgcol, casecol, timecol, labelcol = map(header.index,
            ["OrgId", "IncidentId", "Timestamp", "IncidentGrade"])
        cat, detector, title, tech, kind, role = map(header.index,
            ["Category", "DetectorId", "AlertTitle", "MitreTechniques", "EntityType", "EvidenceRole"])
        for n, r in enumerate(items, start=1):
            require(len(r) == len(header))
            org = int(r[orgcol])
            entity = r[kind]
            if org % 5 < 3:
                for typ, col in cols.items():
                    if typ != entity and r[col]:
                        token = typ, r[col]
                        if other.setdefault(token, org) != org:
                            other[token] = -1
            if r[labelcol] == "FalsePositive":
                continue
            require(r[labelcol] in ("TruePositive", "BenignPositive"))
            key = org, int(r[casecol])
            when = datetime.fromisoformat(r[timecol])
            tp = int(r[labelcol] == "TruePositive")
            if key not in examples or when < examples[key][0]:
                examples[key] = (when, tp, set())
            start, y, bucket = examples[key]
            require(tp == y)
            if when == start:
                descriptor = (r[cat], r[detector], r[title], r[tech], entity, r[role])
                ix = ids.setdefault(descriptor, len(ids))
                obj = r[cols[entity]] if entity in cols else ""
                bucket.add((ix, entity, obj))
        require(n == 4_147_992)
    return examples, {k for k, v in other.items() if v == -1}


def groups(examples, ignore):
    # Match the full published first instant, then work on histograms only.
    totals = Counter()
    training = [defaultdict(Counter), defaultdict(Counter)]
    held = {"control": defaultdict(Counter), "test": defaultdict(Counter)}
    for (org, _), (_, y, bucket) in examples.items():
        counts = Counter()
        for code, typ, obj in bucket:
            counts[code] += int(bool(obj.strip()) and (typ, obj) not in ignore)
        plain = frozenset(counts)
        typed = frozenset((i, min(3, x)) for i, x in counts.items())
        if org % 5 < 3:
            totals[y] += 1
            training[0][plain][y] += 1
            training[1][typed][y] += 1
        else:
            group = "test" if org % 5 == 4 else "control"
            held[group][org, plain, typed][y] += 1
    return totals, training, held


def summarize(group, totals, training):
    out = {}
    for j, field in enumerate(("plain", "typed")):
        pool = defaultdict(Counter)
        right = 0
        decisions = {"bp": [0]*3, "tp": [0]*3}
        for (org, base, fine), counts in group.items():
            pool[org, fine if j else base].update(counts)
            stats = training[0].get(base, totals)
            if j and fine in training[1] and training[1][fine].total() >= 20:
                stats = training[1][fine]
            right += counts[int(stats[1] >= stats[0])]
            chosen = 1 if stats[1] >= 19 * stats[0] else 0 if stats[0] >= 19 * stats[1] else None
            for y, name in enumerate(("bp", "tp")):
                pos = 2 if chosen is None else int(chosen != y)
                decisions[name][pos] += counts[y]
        out[field] = dict(pairs=sum(min(v[0], v[1]) for v in pool.values()),
                          correct_half=right, decisions=decisions)
    return out


if __name__ == "__main__":
    all_counts, fit, hold = groups(*collect(Path(sys.argv[1])))
    summary = {k: summarize(v, all_counts, fit) for k, v in hold.items()}
    print(json.dumps(summary, sort_keys=True))
    target = json.loads(Path(__file__).with_name("score156.json").read_text(
        encoding="utf-8"))["results"]
    for k in ("control", "test"):
        for field in ("plain", "typed"):
            check = target[k]
            this = summary[k][field]
            require(this["pairs"] == check["collisions"][field]["local"]["pairs"])
            for statistic in ("correct_half", "decisions"):
                require(this[statistic] == check["metrics"][field][statistic])
    print("Verified both groups and both representations.")
