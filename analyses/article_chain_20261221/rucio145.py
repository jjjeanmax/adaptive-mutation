"""Passive audit of the small, anonymized Zenodo 4320937 CSV only.

Dispatch times define the probes. Actual start and end are retrospective
labels. No individual row, time, account or request key is exported.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import hashlib
import io
from itertools import combinations
import json
from pathlib import Path


SOURCE = "https://zenodo.org/records/4320937"
PIN = dict(bytes=626694, md5="75aab02195c1870cb461aa70eea0e742",
           sha256="f2b5367e804903783045c34225f00fef51d9cbb0f22f82372920e168c93d84a1")
OUTPUT = Path(__file__).with_suffix(".json")
FIELDS = ("created", "submitted", "started", "ended")
PERIODS = ("RTIME", "QTIME", "NTIME")


@dataclass(frozen=True)
class Attempt:
    key: str
    rule: str
    state: str
    created: int
    submitted: int
    started: int
    ended: int
    retries: int = 0
    previous: str = ""


def parse(row):
    # Treat times as labels of 1 s bins. No assumption about local time zone.
    times = [datetime.strptime(row[k], "%Y-%m-%d %H:%M:%S") for k in FIELDS]
    ticks = [int((t - datetime(1970, 1, 1)).total_seconds()) for t in times]
    if not row["id"] or not row["rule_id"] or row["state"] not in {"D", "F"}:
        raise ValueError("Invalid attempt identity or outcome")
    if any(b < a or b - a != Decimal(row[name])
           for a, b, name in zip(ticks, ticks[1:], PERIODS)):
        raise ValueError("Inconsistent clocks or recorded durations")
    return Attempt(row["id"], row["rule_id"], row["state"], *ticks,
                   int(row["retry_count"]), row["previous_attempt_id"])


def read(path):
    with path.open("rb") as stream:
        data = stream.read(PIN["bytes"] + 1)
    if (len(data) != PIN["bytes"] or hashlib.sha256(data).hexdigest() != PIN["sha256"]
            or hashlib.md5(data, usedforsecurity=False).hexdigest() != PIN["md5"]):
        raise ValueError("Expected the pinned small CSV from Zenodo 4320937")
    return [parse(row) for row in csv.DictReader(io.StringIO(data.decode("utf-8")))]


def label(attempt, tick):
    """Conservative comparison in recorded seconds, never order inside a bin."""
    if tick in (attempt.started, attempt.ended):
        return "boundary"
    if tick < attempt.started:
        return "queued"
    if tick > attempt.ended:
        return "finished"
    return "active"


def schedule(group, field):
    """Query a dispatch once at the first later same-rule batch of this kind.

    Only earlier dispatches and the current observed batch are required.
    No selected attempt is removed using its final outcome or start time.
    """
    ticks = sorted({getattr(row, field) for row in group})
    for row in group:
        j = bisect_right(ticks, row.submitted)
        if j < len(ticks):
            yield row, ticks[j]


def evaluate(groups, field):
    observed = Counter()
    by_state = {"D": Counter(), "F": Counter()}
    by_batch = defaultdict(Counter)
    queried_rules = set()
    any_other_active = Counter()
    for group in groups:
        for row, tick in schedule(group, field):
            actual = label(row, tick)
            observed[actual] += 1
            queried_rules.add(row.rule)
            by_state[row.state][actual] += 1
            by_batch[row.rule, row.submitted, tick][actual] += 1
            if any(other.key != row.key and label(other, tick) == "active"
                   for other in group):
                any_other_active[actual] += 1
    mixed = [counts for counts in by_batch.values()
             if counts["active"] and counts["queued"] + counts["finished"]]
    # Restricted to a binary rule using only (rule_id, submission bin, probe bin).
    unavoidable = sum(min(c["active"], c["queued"] + c["finished"]) for c in mixed)
    mixed_open = [c for c in mixed if c["queued"]]
    open_unavoidable = sum(min(c["active"], c["queued"]) for c in mixed_open)
    return dict(probes=sum(observed.values()), rules=len(queried_rules),
                labels=observed, labels_by_final_state=by_state,
                another_attempt_strictly_active=any_other_active,
                strict_false_active=observed["queued"] + observed["finished"],
                dispatch_batches=len(by_batch), mixed_batches=len(mixed),
                mixed_batches_even_without_finished=len(mixed_open),
                min_binary_errors_by_batch_only_without_finished=open_unavoidable,
                min_binary_errors_by_batch_only=unavoidable)


def audit(rows):
    keys = {row.key for row in rows}
    if not rows or len(keys) != len(rows):
        raise ValueError("Expected nonempty data with unique attempt IDs")
    groups = defaultdict(list)
    for row in rows:
        groups[row.rule].append(row)
    overlapping_rules = overlapping_pairs = 0
    for group in groups.values():
        pairs = sum(max(a.started, b.started) < min(a.ended, b.ended)
                    for a, b in combinations(group, 2))
        overlapping_pairs += pairs
        overlapping_rules += int(pairs > 0)
    return dict(
        attempts=len(rows), final_states=Counter(row.state for row in rows),
        rules=len(groups), multi_attempt_rules=sum(len(g) > 1 for g in groups.values()),
        rules_with_strict_overlap=overlapping_rules, pairs_with_strict_overlap=overlapping_pairs,
        retries=sum(row.retries > 0 for row in rows),
        with_previous_id=sum(bool(row.previous) for row in rows),
        retries_without_previous_id=sum(row.retries > 0 and not row.previous for row in rows),
        previous_id_in_sample=sum(row.previous in keys for row in rows),
        queue_seconds=widths(rows, "submitted", "started"),
        transfer_seconds=widths(rows, "started", "ended"),
        zero_bin_transfers_by_state=Counter(row.state for row in rows
                                            if row.started == row.ended),
        next_submission=evaluate(groups.values(), "submitted"),
        next_creation_after_submission=evaluate(groups.values(), "created"),
    )


def widths(rows, start, stop):
    counts = Counter(getattr(row, stop) - getattr(row, start) for row in rows)
    return dict(same_bin=counts[0], adjacent_bins=counts[1],
                two_or_more=sum(n for width, n in counts.items() if width >= 2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--write", action="store_true", help="create aggregate file once")
    args = parser.parse_args()
    source_code = Path(__file__).read_bytes().replace(b"\r\n", b"\n")
    result = dict(source=SOURCE, input=PIN, program=hashlib.sha256(source_code).hexdigest(),
                  counts=audit(read(args.csv)))
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        with OUTPUT.open("x", encoding="utf-8", newline="\n") as f:
            f.write(output)
    if OUTPUT.read_text(encoding="utf-8") != output:
        raise ValueError("Aggregate output does not match the recorded result")
    print(OUTPUT.name, hashlib.sha256(output.encode()).hexdigest())


if __name__ == "__main__":
    main()
