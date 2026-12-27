"""Independent GUIDE 217B denominator audit. Only aggregate counts go to stdout.

Run after prediction freeze with GUIDE_Test.csv and GUIDE_Train.csv in that order.
The supplied case labels have no role in selecting, ordering, or pairing cases.
"""
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from operator import itemgetter
from pathlib import Path


FIELDS = {"User": "AccountObjectId", "Machine": "DeviceId",
          "MailMessage": "NetworkMessageId", "File": "Sha256"}
SIGNAL = ("Category", "DetectorId", "AlertTitle", "MitreTechniques",
          "EntityType", "EvidenceRole")
GRADE = {"TruePositive": "TP", "BenignPositive": "BP", "FalsePositive": "FP"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify(path, expected):
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected,
                "CSV hash differs from sealed208.json")


def observations(path, target):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream, strict=True)
        names = next(rows)
        require(len(names) == len(set(names)), "duplicate column")
        core = itemgetter(*(names.index(k) for k in ("OrgId", "IncidentId", "IncidentGrade")))
        entity = names.index("EntityType")
        indexes = {k: names.index(v) for k, v in FIELDS.items()}
        if target:
            stamp = names.index("Timestamp")
            signal = itemgetter(*(names.index(k) for k in SIGNAL))
        for row in rows:
            require(len(row) == len(names), "nonrectangular input")
            org, case, grade = core(row)
            key = int(org), int(case)
            kind = row[entity]
            if target:
                token = row[indexes[kind]] if kind in indexes else ""
                obj = (kind, token) if token.strip() else None
                yield key, grade, row[stamp], signal(row), obj
            else:
                yield key, grade, kind, indexes, row


def record(labels, key, value):
    label = GRADE.get(value, "unknown")
    if labels.setdefault(key, label) != label:
        labels[key] = "unknown"


def reference(path):
    grades, found, fillers = {}, {}, set()
    n = 0
    for key, grade, kind, indexes, row in observations(path, False):
        n += 1
        record(grades, key, grade)
        for other, index in indexes.items():
            if other != kind and row[index]:
                obj = other, row[index]
                if obj not in fillers and found.setdefault(obj, key[0]) != key[0]:
                    fillers.add(obj)
    stats = dict(rows=n, cases=len(grades), grades=Counter(grades.values()),
                 fillers_by_type=Counter(kind for kind, _ in fillers))
    return grades.keys(), fillers, stats


def target(rows, known, ref_cases, fillers):
    # Compact numeric signal codes preserve exact equality, including absent fields.
    first, codes, labels, times = {}, {}, {}, {}
    outside, overlap = set(), set()
    stats = Counter()
    for key, grade, raw, signal, obj in rows:
        stats["rows"] += 1
        if key[0] not in known:
            outside.add(key)
            continue
        if key in ref_cases:
            overlap.add(key)
            continue
        stats["selected_rows"] += 1
        record(labels, key, grade)
        when = times.get(raw)
        if when is None:
            require(raw.endswith("Z") and len(raw) <= 27, "invalid timestamp")
            if len(times) > 160000:
                times.clear()
            when = times[raw] = datetime.fromisoformat(raw)
        item = first.get(key)
        if item is None or when < item[0]:
            item = first[key] = when, set(), set()
        if when == item[0]:
            item[1].add(codes.setdefault(signal, len(codes)))
            if obj is not None and obj not in fillers:
                item[2].add(obj)
    stats.update(selected_cases=len(first), organizations=len({k[0] for k in first}),
                 outside_cases=len(outside), overlapping_cases=len(overlap))
    return first, labels, dict(stats)


def match(first):
    """Consume first observations, discarding every member of each timestamp tie."""
    groups = defaultdict(list)
    while first:
        key, (when, signal, objects) = first.popitem()
        if objects:
            group = key[0], tuple(sorted(signal)), tuple(sorted(objects))
            groups[group].append((when, key))
    pairs = []
    tied = unpaired = eligible = 0
    for entries in groups.values():
        eligible += len(entries)
        counts = Counter(t for t, _ in entries)
        unique = [key for t, key in sorted(entries) if counts[t] == 1]
        tied += len(entries) - len(unique)
        unpaired += len(unique) % 2
        pairs.extend(zip(unique[::2], unique[1::2]))
    require(eligible == tied + unpaired + 2 * len(pairs), "pair accounting")
    return pairs, dict(nonempty=eligible, groups=len(groups), tied=tied,
                       unpaired=unpaired, pairs=len(pairs))


def composition(pairs, labels):
    by_org = defaultdict(Counter)
    for a, b in pairs:
        require(a[0] == b[0] and a != b, "invalid pair")
        by_org[a[0]][labels[a] + "_" + labels[b]] += 1
    mixed = {org: rows["TP_BP"] + rows["BP_TP"] for org, rows in by_org.items()}
    peak = max(mixed.values(), default=0)
    removed = {org for org, n in mixed.items() if peak and n == peak}

    def totals(omit):
        tally = Counter()
        active = mixed_orgs = 0
        for org, counts in by_org.items():
            if org not in omit:
                active += 1
                mixed_orgs += int(mixed[org] > 0)
                tally.update(counts)
        return dict(pairs=tally.total(), ordered_grades=tally, organizations=active,
                    opposite=tally["TP_BP"] + tally["BP_TP"], opposite_orgs=mixed_orgs)

    return dict(all=totals(set()), largest_opposite_count=peak, removed_orgs=len(removed),
                without_leaders=totals(removed))


def audit(test, train):
    pins = json.loads(Path(__file__).with_name("sealed208.json").read_bytes())
    verify(test, pins["test_sha256"])
    verify(train, pins["train_sha256"])
    reference_keys, fillers, ref = reference(test)
    known = {org for org, _ in reference_keys}
    ref["organizations"] = len(known)
    first, labels, selected = target(observations(train, True), known, reference_keys, fillers)
    pairs, matching = match(first)
    result = composition(pairs, labels)
    require(result["all"]["pairs"] == matching["pairs"], "lost paired cases")
    require(selected["selected_cases"] == pins["holdout"]["excluded_cases_in_known_orgs"]
            and selected["organizations"] == pins["holdout"]["overlap_organizations"]
            and selected["overlapping_cases"] == 0, "selection differs from sealed208.json")
    verify(test, pins["test_sha256"])
    verify(train, pins["train_sha256"])
    return dict(reference=ref, target=selected, target_grades=Counter(labels.values()),
                matching=matching, composition=result)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: check217b.py GUIDE_Test.csv GUIDE_Train.csv")
    try:
        aggregate = audit(Path(sys.argv[1]), Path(sys.argv[2]))
    except Exception as error:
        # Never pass CSV values through exception messages.
        sys.exit("Audit stopped: " + type(error).__name__)
    print(json.dumps(aggregate, indent=2, sort_keys=True))
