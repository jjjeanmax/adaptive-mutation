"""Reconcile Microsoft GUIDE v2 priority queues with TEST. No raw records are saved."""
import argparse
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
RANK_URL = ("https://www.kaggle.com/api/v1/datasets/download/Microsoft/"
            "microsoft-security-incident-prediction/"
            "GUIDE_Test_Queue_Rankings.csv?datasetVersionNumber=2")
RANK_HASH = "e4ea9308f45821128a3cd446ab19e6559edfc50709e72034ce957b6f0e2e65d6"
TEST_HASH = "fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3"
GRADES = ("TruePositive", "BenignPositive", "FalsePositive")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_ranks(path):
    if path:
        raw = path.read_bytes()
    else:
        with urlopen(RANK_URL, timeout=30) as reply:
            raw = reply.read(200_000)
    require(hashlib.sha256(raw).hexdigest() == RANK_HASH, "Wrong rank file")
    rows = csv.reader(io.StringIO(raw.decode("utf-8-sig")))
    require(next(rows) == ["OrgId", "IncidentId", "QueueRank"], "Wrong rank fields")
    ranks = {}
    queues = defaultdict(list)
    for org, incident, rank in rows:
        key = (org, incident)
        require(key not in ranks, "Repeated queue key")
        ranks[key] = int(rank)
        queues[org].append(int(rank))
    expected = list(range(1, 21))
    require(len(queues) == 499 and all(sorted(items) == expected for items in queues.values()),
            "Broken queues")
    return ranks


def read_test(path):
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == TEST_HASH,
                "Wrong TEST file")
    records, actions = {}, set()
    detectors = defaultdict(set)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.reader(stream)
        header = next(rows)
        require(header[:3] == ["Id", "OrgId", "IncidentId"]
                and header[5] == "DetectorId" and header[9:12]
                == ["IncidentGrade", "ActionGrouped", "ActionGranular"]
                and header[-1] == "Usage", "Wrong TEST fields")
        for count, item in enumerate(rows, 1):
            require(len(item) == len(header), "Wrong column count")
            org = item[1]
            key = org, item[2]
            label = (item[0], item[9], item[-1])
            require(records.setdefault(key, label) == label, "Conflicting TEST labels")
            if item[5].strip():
                detectors[org].add(item[5])
            if item[10].strip() or item[11].strip():
                actions.add(key)
    require({v[-1] for v in records.values()} == {"Private", "Public"}, "Wrong usage labels")
    require(len(set(row[0] for row in records.values())) == len(records), "Id conflict")
    require(set(row[1] for row in records.values()) == set(GRADES), "Unknown grade")
    return count, records, detectors, actions


def reconcile(ranks, test):
    count, records, detectors, actions = test
    require(ranks.keys() <= records.keys(), "Unmatched queue key")
    grades = defaultdict(Counter)
    org_counts = Counter()
    for (org, incident), (_, grade, _) in records.items():
        grades[incident][grade] += 1
        org_counts[org] += 1
    selected_orgs = {org for org, _ in ranks}
    eligible = {org for org, n in org_counts.items() if n >= 50 and len(detectors[org]) >= 10}
    repeats = Counter(incident for _, incident in ranks)
    queue_only = [(org, inc) for org, inc in ranks if repeats[inc] > 1]
    anonymous = [Counter() for _ in range(20)]
    opposite = {"TruePositive": "BenignPositive", "BenignPositive": "TruePositive"}
    linked_orgs, conflict_orgs, crossing = set(), set(), set()
    uses = defaultdict(set)
    per_org = defaultdict(dict)
    for (org, inc), rank in ranks.items():
        row = anonymous[rank - 1]
        _, grade, usage = records[org, inc]
        uses[org].add(usage)
        per_org[org][rank] = grade
        row[grade] += 1
        row["action_field"] += (org, inc) in actions
        alternatives = grades[inc]
        row["foreign_links"] += sum(alternatives.values()) - 1
        row["ambiguous"] += sum(alternatives.values()) > 1
        row["conflicting"] += len(alternatives) > 1
        row["tp_bp"] += opposite.get(grade) in alternatives
        if sum(alternatives.values()) > 1:
            linked_orgs.add(org)
        if len(alternatives) > 1:
            conflict_orgs.add(org)
        if opposite.get(grade) in alternatives:
            crossing.add(org)
    priority_conflicts = sum(rows[1] != "TruePositive" and "TruePositive" in rows.values()
                             for rows in per_org.values())
    frequency_histogram = {str(n): k for n, k in sorted(Counter(repeats.values()).items())}
    return {
        "test": dict(rows=count, incidents=len(records), organizations=len(org_counts),
                     distinct_incident_numbers=len(grades), has_action_field=len(actions),
                     grades=dict(Counter(v[1] for v in records.values()))),
        "queues": dict(keys=len(ranks), organizations=len(selected_orgs),
                       organizations_meeting_size_and_detector_cutoffs=len(eligible),
                       organizations_outside_cutoffs=len(selected_orgs - eligible),
                       organizations_with_both_usage_values=sum(len(v) == 2 for v in uses.values()),
                       queues_with_tp_below_a_non_tp_leader=priority_conflicts,
                       queues_with_all_three_grades=sum(len(set(g.values())) == 3
                                                       for g in per_org.values()),
                       distinct_incident_numbers=len(repeats),
                       frequency_histogram=frequency_histogram,
                       repeated_keys=len(queue_only),
                       organizations_with_repeats=len({o for o, _ in queue_only})),
        "join_by_incident_number": dict(organizations_with_ambiguity=len(linked_orgs),
                                       organizations_with_grade_conflict=len(conflict_orgs),
                                       organizations_with_tp_bp_conflict=len(crossing)),
        "rank_1_to_20": [dict(row) for row in anonymous]
    }


def totals(report, start=1, stop=20):
    fields = (*GRADES, "action_field", "ambiguous", "conflicting", "tp_bp", "foreign_links")
    rows = report["rank_1_to_20"][start - 1:stop]
    return {field: sum(row[field] for row in rows) for field in fields}


def check_report(report):
    queues = report["queues"]
    hist = {int(k): n for k, n in queues["frequency_histogram"].items()}
    require(sum(hist.values()) == queues["distinct_incident_numbers"], "Histogram")
    require(sum(k * n for k, n in hist.items()) == queues["keys"] == 9980, "Queue count")
    require(queues["repeated_keys"] == queues["keys"] - hist[1], "Duplicates")
    require(report["test"]["incidents"] == sum(report["test"]["grades"].values()), "Grades")
    require(len(report["rank_1_to_20"]) == 20, "Rank count")
    for row in report["rank_1_to_20"]:
        require(sum(row[key] for key in GRADES) == queues["organizations"] == 499,
                "Incorrect grade totals")
        require(0 <= row["tp_bp"] <= row["conflicting"] <= row["ambiguous"] <= 499
                and row["ambiguous"] <= row["foreign_links"], "Inconsistent conflicts")
    require(0 <= queues["queues_with_tp_below_a_non_tp_leader"]
            <= 499 - report["rank_1_to_20"][0]["TruePositive"], "TP rank mismatch")
    require(totals(report)["ambiguous"] >= queues["repeated_keys"], "Lost matching rows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, help="GUIDE_Test.csv (v2)")
    parser.add_argument("--ranks", type=Path, help="Optional local v2 queue CSV")
    parser.add_argument("--fetch-ranks", action="store_true", help="Download public queue metadata")
    args = parser.parse_args()
    saved = json.loads((HERE / "counts.json").read_text(encoding="utf-8"))
    check_report(saved)
    if args.ranks and args.fetch_ranks:
        parser.error("Choose either --ranks or --fetch-ranks")
    if args.ranks or args.fetch_ranks:
        ranks = read_ranks(args.ranks)
        require(len(ranks) == saved["queues"]["keys"], "Queue count differs")
        occurrences = Counter(i for _, i in ranks)
        n_orgs = len({o for o, inc in ranks if occurrences[inc] > 1})
        require(n_orgs == saved["queues"]["organizations_with_repeats"], "Repeated keys differ")
        hist = Counter(occurrences.values())
        require({str(k): n for k, n in hist.items()} == saved["queues"]["frequency_histogram"],
                "Queue histogram differs")
        print("GUIDE queue file verified")
        if args.test:
            report = reconcile(ranks, read_test(args.test))
            require(report == saved, "TEST reconciliation differs")
            print("GUIDE TEST and all queue joins verified")
    elif args.test:
        parser.error("Supply --ranks or explicitly allow --fetch-ranks")
    else:
        print("Local aggregate checks only")
    for start, stop in ((1, 1), (1, 5), (6, 10), (11, 20), (1, 20)):
        print(f"Ranks {start}..{stop}", totals(saved, start, stop))


if __name__ == "__main__":
    main()
