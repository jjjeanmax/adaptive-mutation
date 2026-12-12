"""Audit cross-label overlap in the file access events of SPEDIA v2."""

import argparse
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from pathlib import Path


SOURCE_SHA256 = "04d26536dd8fc85cb8f97ce3ef491725a19544400e86a6ebf56a4857c2e15c6c"
RESOURCE_KEYS = (
    ("Filename",),
    ("Path",),
    ("Filename", "Path"),
    ("Filename", "User", "Agent_name"),
    ("Filename", "Path", "User", "Agent_name"),
)
REQUIRED = {"id", "Activity", "Action", "Anomaly", "Filename", "Path", "User", "Agent_name"}
MISSING = {"", "-", "na", "n/a", "nan", "none", "null", "unknown"}


def present(value):
    return value.strip().casefold() not in MISSING


def contrast(groups):
    mixed = [counts for counts in groups.values() if counts["0"] and counts["1"]]
    return {
        "usable_rows": sum(sum(counts.values()) for counts in groups.values()),
        "distinct_keys": len(groups),
        "keys_in_both_classes": len(mixed),
        "mixed_rows_0": sum(counts["0"] for counts in mixed),
        "mixed_rows_1": sum(counts["1"] for counts in mixed),
        "max_disjoint_pairs": sum(min(counts["0"], counts["1"]) for counts in mixed),
    }


def summarize(stream):
    reader = csv.DictReader(stream)
    if not REQUIRED.issubset(reader.fieldnames or ()):
        raise ValueError("Missing required SPEDIA columns")
    population = Counter()
    file_access = Counter()
    ids = defaultdict(Counter)
    file_ids = defaultdict(Counter)
    groups = {key: defaultdict(Counter) for key in RESOURCE_KEYS}
    for row in reader:
        label = row["Anomaly"]
        if label not in {"0", "1"}:
            raise ValueError(f"Unknown reference class at CSV line {reader.line_num}")
        population[label] += 1
        if present(row["id"]):
            ids[row["id"]][label] += 1
        if (row["Activity"], row["Action"]) != ("file", "File accessed"):
            continue
        file_access[label] += 1
        if present(row["id"]):
            file_ids[row["id"]][label] += 1
        for key in RESOURCE_KEYS:
            values = tuple(row[field] for field in key)
            if all(present(value) for value in values):
                groups[key][values][label] += 1

    def id_summary(counts, n):
        return {
            "missing_rows": n - sum(sum(c.values()) for c in counts.values()),
            "distinct": len(counts),
            "repeated_ids": sum(sum(c.values()) > 1 for c in counts.values()),
            "ids_in_both_classes": sum(bool(c["0"] and c["1"]) for c in counts.values()),
        }

    return {
        "population_rows": dict(population),
        "file_access_rows": dict(file_access),
        "all_event_ids": id_summary(ids, sum(population.values())),
        "file_access_event_ids": id_summary(file_ids, sum(file_access.values())),
        "file_access_matches": {"+".join(k): contrast(g) for k, g in groups.items()},
    }


def audit(path):
    with path.open("rb") as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != SOURCE_SHA256:
            raise ValueError("CSV differs from the pinned SPEDIA v2 release")
        source.seek(0)
        result = summarize(io.TextIOWrapper(source, encoding="utf-8-sig", newline=""))
    return {"source_doi": "10.5281/zenodo.15525713", "sha256": SOURCE_SHA256, **result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    arguments = parser.parse_args()
    print(json.dumps(audit(arguments.csv_file), sort_keys=True, indent=2))
