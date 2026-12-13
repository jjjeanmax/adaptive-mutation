"""Compute aggregate observability bounds from the authors' graded HTTP alerts."""

import argparse
import hashlib
import json
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path


REVISION = "42a84889fda912ca432c994924a1ccd4b9df6274"
BLOB = "84caff4f558f74dbe7e3b8b383543c041d9426e5"
SHA256 = "33f95305d1c42f8e615e4f94066119570859dee7eb086dff7c2273536c932ea3"
SIZE = 21_719_558
URL = (
    f"https://raw.githubusercontent.com/Dxsssu/SecAlertBench/{REVISION}/"
    "0x02.%20Processed%20SecAlertBench%20Dataset/secalertbench.json"
)
METHODS = frozenset("GET HEAD POST PUT DELETE CONNECT OPTIONS TRACE PATCH".split())
LABELS = ("Attack", "Non-Attack")


def source_rows(local_path):
    if local_path is None:
        handle = urllib.request.urlopen(URL, timeout=90)
    else:
        handle = local_path.open("rb")
    with handle:
        raw = handle.read(SIZE + 1)
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Source length or SHA-256 differs from the fixed revision")
    rows = json.loads(raw)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected a JSON array of records")
    return rows


def http_method(raw):
    if raw is None:
        return None, "missing_or_null"
    if not isinstance(raw, str):
        return None, "unsupported"
    normalized = raw.strip().upper()
    if not normalized:
        return None, "empty"
    if normalized not in METHODS:
        return None, "unsupported"
    return normalized, None


def status_class(raw):
    if type(raw) is int and 100 <= raw <= 599:
        return f"{raw // 100}xx"
    if isinstance(raw, str):
        value = raw.strip()
        if len(value) == 3 and value.isascii() and value.isdecimal():
            return status_class(int(value))
    return None


def summarize(groups):
    strata = []
    min_errors = 0
    total = 0
    mixed = 0
    for key, counts in sorted(groups.items()):
        positives, negatives = (counts[label] for label in LABELS)
        strata.append({"input": list(key), "attack": positives, "non_attack": negatives})
        min_errors += min(positives, negatives)
        total += positives + negatives
        mixed += int(positives > 0 and negatives > 0)
    return {
        "rows": total,
        "distinct_inputs": len(strata),
        "inputs_with_both_labels": mixed,
        "minimum_forced_errors": min_errors,
        "maximum_forced_correct": total - min_errors,
        "strata": strata,
    }


def analyze(rows):
    by_method = defaultdict(Counter)
    paired_method = defaultdict(Counter)
    paired_response = defaultdict(Counter)
    labels = Counter()
    excluded_method = Counter()
    missing_or_invalid_response = 0
    for row in rows:
        label = row.get("Label")
        if label not in LABELS:
            raise ValueError("Unknown binary source label")
        labels[label] += 1
        method, reason = http_method(row.get("method"))
        if reason is not None:
            excluded_method[reason] += 1
            continue
        by_method[(method,)][label] += 1
        response = status_class(row.get("rsp_status"))
        if response is None:
            missing_or_invalid_response += 1
            continue
        paired_method[(method,)][label] += 1
        paired_response[(method, response)][label] += 1
    return {
        "source_revision": REVISION,
        "source_git_blob": BLOB,
        "source_sha256": SHA256,
        "source_bytes": SIZE,
        "source_url": URL,
        "unit": "normalized_alert_row",
        "total_rows": sum(labels.values()),
        "labels": {label: labels[label] for label in LABELS},
        "excluded_method": {key: excluded_method[key] for key in ("missing_or_null", "empty", "unsupported")},
        "recognized_method_without_valid_response_status": missing_or_invalid_response,
        "method_all_eligible": summarize(by_method),
        "method_status_complete_subset": summarize(paired_method),
        "method_and_status_class_complete_subset": summarize(paired_response),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Local copy of the exact upstream JSON")
    parser.add_argument("--check", action="store_true", help="Compare calculated aggregates with result.json")
    args = parser.parse_args()
    measured = analyze(source_rows(args.source))
    if args.check:
        expected = json.loads(Path(__file__).with_name("result.json").read_text(encoding="utf-8"))
        if measured != expected:
            raise SystemExit("Aggregate mismatch")
        print(f"Verified the complete file ({measured['total_rows']} alert rows)")
    else:
        print(json.dumps(measured, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
