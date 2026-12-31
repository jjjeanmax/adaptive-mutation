"""Independent GUIDE v2 split audit. Parse just the first eight columns.

The original ZIP is kept in memory. Both CSV byte streams are checked against
208 before any prefix is parsed. Row suffixes are discarded as opaque bytes.
Only aggregate counts leave the process.
"""
from collections import Counter
import csv
from hashlib import file_digest
from io import BytesIO
import json
from pathlib import Path
import re
from urllib.request import urlopen
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
URL = ("https://www.kaggle.com/api/v1/datasets/download/microsoft/"
       "microsoft-security-incident-prediction?datasetVersionNumber=2")
SIZE = 538287656
MASK = (1 << 32) - 1
PREFIX = re.compile(rb'^(?:(?:"(?:[^"]|"")*"|[^",\r\n]*),){8}')
HEADER = b"Id,OrgId,IncidentId,AlertId,Timestamp,DetectorId,AlertTitle,Category"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def archive():
    memory = BytesIO()
    with urlopen(URL, timeout=120) as remote:
        for chunk in iter(lambda: remote.read(4 << 20), b""):
            memory.write(chunk)
            check(memory.tell() <= SIZE, "Size limit")
    check(memory.tell() == SIZE, "Unexpected ZIP length")
    return ZipFile(memory)


def quoted(line):
    m = PREFIX.match(line)
    check(m, "Malformed prefix or multiline data")
    fields = next(csv.reader([m.group()[:-1].decode("utf-8")], strict=True))
    check(len(fields) == 8, "Unexpected column count")
    return [s.encode("utf-8") for s in fields]


def rows_file(handle):
    header = next(handle).removeprefix(b"\xef\xbb\xbf")
    check(b",".join(quoted(header)) == HEADER, "Unexpected columns")
    missing, total, quoted_rows = 0, 0, 0
    data = {}
    categories = {}
    for line in handle:
        total += 1
        fields = line[:240].split(b",", 8)
        if len(fields) != 9 or b'"' in line[:min(len(line), 240) - len(fields[-1])]:
            fields = quoted(line)
            quoted_rows += 1
        else:
            check(len(fields) == 9, "Malformed prefix")
        _, org, case, alert, timestamp, detector, _, category = fields[:8]
        if not (org and case and alert):
            missing += 1
            continue
        o, i, j = int(org), int(case), int(alert)
        check(0 <= o <= MASK and 0 <= i <= MASK and 0 <= j <= MASK, "Identifier out of range")
        check(timestamp[10:11] == b"T" and timestamp[19:20] == b"." and timestamp.endswith(b"Z"), "Timestamp precision")
        second = timestamp[:19]
        key = (o << 64) | (i << 32) | j
        d = int(detector) if detector else None
        cat = categories.setdefault(category, len(categories)) if category else None
        state = data.get(key)
        if state is None:
            data[key] = [second, 1, 1, d, cat, False, False, False]
            continue
        state[1] += 1
        if second != state[0]:
            state[5] = True
        if second < state[0]:
            state[0], state[2], state[3], state[4] = second, 1, d, cat
            state[6], state[7] = False, False
        elif second == state[0]:
            state[2] += 1
            state[6] |= state[3] != d
            state[7] |= state[4] != cat
    check(total == sum(s[1] for s in data.values()) + missing, "Row partition")
    return data, dict(rows=total, missing_keys=missing, quoted_prefixes=quoted_rows)


def pair(key):
    return ((key >> 64) << 32) | (key & MASK)


class Index:
    def __init__(self, data):
        self.data = data
        self.first = {}
        self.alerts = {}
        self.single = set()
        self.orgs = set()
        self.many = set()
        self.times = set()
        seconds = {}
        for key, state in data.items():
            case, alert = key >> 32, pair(key)
            self.orgs.add(case >> 32)
            if case not in self.first:
                self.single.add(case)
                self.first[case] = state[0]
            else:
                self.single.discard(case)
                self.first[case] = min(self.first[case], state[0])
            if self.alerts.setdefault(alert, case) != case:
                self.many.add(alert)
            if seconds.setdefault(alert, state[0]) != state[0] or state[5]:
                self.times.add(alert)
        self.initial = {pair(k) for k, s in data.items() if s[0] == self.first[k >> 32]}
        self.affected = {k >> 32 for k in data if pair(k) in self.many}


def overlap(a, b, mod=None):
    def chosen(x):
        return mod is None or (x % 5 == 0) == mod
    def shared(left, right):
        return sum(chosen(k >> 32) and k in right for k in left)
    return dict(organizations=sum(chosen(o) and o in b.orgs for o in a.orgs),
                cases=shared(a.first, b.first), alerts=shared(a.alerts, b.alerts),
                first_both=shared(a.initial, b.initial),
                first_train_any_test=shared(a.initial, b.alerts),
                any_train_first_test=shared(a.alerts, b.initial))


def summarize(index, cases):
    first_counts = Counter()
    ambiguous = set()
    alerts, initial, initial_many = set(), set(), set()
    stats = Counter()
    for key, state in index.data.items():
        case = key >> 32
        if case not in cases:
            continue
        alert = pair(key)
        alerts.add(alert)
        second, rows, at_min, d, cat, many_times, dc, cc = state
        stats["rows"] += rows
        stats["case_alerts"] += 1
        stats["case_alerts_multiple_times"] += many_times
        if second != index.first[case]:
            continue
        first_counts[case] += 1
        initial.add(alert)
        if alert in index.many:
            initial_many.add(case)
        stats["first_case_alerts"] += 1
        stats["first_rows"] += at_min
        stats["first_conflicts_detector"] += dc
        stats["first_conflicts_category"] += cc
        stats["first_conflicts_either"] += dc or cc
        stats["first_unknown_detector"] += dc or d is None
        stats["first_unknown_category"] += cc or cat is None
        if dc or cc:
            ambiguous.add(case)
    check(len(first_counts) == len(cases), "Missing first second")
    return dict(stats, organizations=len({c >> 32 for c in cases}), cases=len(cases),
                single_alert_cases=sum(c in index.single for c in cases),
                tied_first_cases=sum(n > 1 for n in first_counts.values()),
                first_conflicting_cases=len(ambiguous), distinct_alert_keys=len(alerts),
                distinct_first_keys=len(initial), multi_incident_alert_keys=len(alerts & index.many),
                multi_incident_first_keys=len(initial & index.many),
                multi_incident_cases=sum(c in index.affected for c in cases),
                multi_incident_first_cases=len(initial_many),
                alert_keys_multiple_times=len(alerts & index.times))


def main():
    seal = json.loads((HERE / "sealed208.json").read_text(encoding="utf-8"))
    files = ("GUIDE_Train.csv", "GUIDE_Test.csv")
    digests, raw = {}, {}
    with archive() as z:
        for name, kind in zip(files, ("train", "test"), strict=True):
            with z.open(name) as f:
                digests[name] = file_digest(f, "sha256").hexdigest()
            check(digests[name] == seal[kind + "_sha256"], "Unexpected CSV digest")
        print("Both files verified", flush=True)
        indexes = []
        for name in files:
            with z.open(name) as f:
                data, raw[name] = rows_file(f)
            print(name, raw[name], flush=True)
            indexes.append(Index(data))
    train, test = indexes
    fit = {c for c in train.first if (c >> 32) % 5}
    held = {c for c in test.first if (c >> 32) % 5 == 0}
    familiar = {c for c in test.first if c not in held and (c >> 32) in train.orgs}
    novel = set(test.first) - held - familiar
    shared_cases = fit & familiar
    shared_alerts = {k >> 32 for k in test.data if k >> 32 in familiar and pair(k) in train.alerts}
    clean = familiar - shared_cases - shared_alerts
    common = {c >> 32 for c in fit}.intersection(c >> 32 for c in held)
    primary_overlap = dict(organizations=len(common), cases=len(fit & held),
                           alerts=sum((a >> 32) % 5 == 0 and a in train.alerts and
                                      (train.alerts[a] >> 32) % 5 != 0 for a in test.alerts))
    check(not any(primary_overlap.values()), "Overlapping primary keys")
    result = dict(sha256=digests, physical=raw, all_overlap=overlap(train, test),
                  nonzero_overlap=overlap(train, test, False),
                  zero_overlap=overlap(train, test, True),
                  primary_overlap=primary_overlap,
                  familiar_loss=dict(incident=len(shared_cases), alert=len(shared_alerts),
                                     either=len(familiar - clean)),
                  train=summarize(train, train.first), fit=summarize(train, fit),
                  test=summarize(test, test.first), primary=summarize(test, held),
                  familiar=summarize(test, familiar), familiar_clean=summarize(test, clean),
                  new_other=summarize(test, novel))
    dest = HERE / "split393d.json"
    if dest.exists():
        check(json.loads(dest.read_text(encoding="utf-8")) == result, "Counts differ")
    else:
        with dest.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
    print("verified", result["all_overlap"], result["primary"])


if __name__ == "__main__":
    main()
