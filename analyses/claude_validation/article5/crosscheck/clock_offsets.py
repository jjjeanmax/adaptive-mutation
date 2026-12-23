"""Can the guest clocks of the closed_loop archives be tied to the coordinator's clock?

EVIDENCE KIND: RECOUNT OF OLD LOGS. Read-only; no code of the measured systems
is imported; nothing is measured anew.

Every entry of ``calls.jsonl`` holds three stamps of one exchange:

    sent     coordinator's clock, just before the request is written;
    stamp    guest's clock, when the guest writes its reply;
    arrived  coordinator's clock, just after the reply is read.

(Reading of code, A/closed_loop/collect.py ``request`` and guest.py ``service``:
all three are ``time.perf_counter_ns`` of the node that sets them, and the guest
sets ``stamp`` between receiving the request and sending the reply.) Therefore
for every exchange

    stamp - arrived  <=  offset(guest clock - coordinator clock)  <=  stamp - sent.

Two bounds follow.

1. One exchange alone bounds the offset AT THAT MOMENT within an interval whose
   width is the duration of the exchange. No assumption about drift.
2. If the offset is taken as constant during an archive, it lies in the
   intersection of the intervals of all exchanges of that archive. A non-empty
   intersection is consistent with a constant offset; an empty one refutes it.

What the records do NOT carry: a wall-clock time, a name of the guest clock, and
any statement that two archives share one coordinator clock (``public.domain``
is a random label made anew for every run). The tie computed here is derived
from the order of events, it is not declared by the records.

Adapted from the cross-check scripts of the second pass (clocks.py, clocks2.py),
rewritten to locate the archives through common/paths.py.

Usage:
    python -B clock_offsets.py [--write] [--closed-loop DIR]
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
sys.path.insert(0, str(HERE.parent / "recount"))
from common import paths  # noqa: E402
from recount_existing import summary  # noqa: E402

ARCHIVES = ("measured", "contrast/observed", "contrast26/observed", "reservation/observed")
PEERS = ("source", "service", "recorder")
STORED = HERE / "clock_offsets.json"
ISO_DATE = re.compile(r"(?:19|20)\d\d-\d\d-\d\d[T ]\d\d:")
# Integers that would be a wall-clock time of the years 2020-2034 in s, ms, us or ns.
EPOCH_RANGES = tuple((1_577_836_800 * 10 ** k, 2_051_222_400 * 10 ** k) for k in (0, 3, 6, 9))
TIME_WORDS = ("time", "date", "utc", "stamp", "clock", "when", "_ns", "created", "updated")


def read_calls(path: Path) -> dict:
    per_peer: dict = defaultdict(list)
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            per_peer[row["peer"]].append((row["sent"], row["arrived"], row["reply"].get("stamp")))
    return per_peer


def interval(rows) -> tuple[int, int]:
    """Intersection of [stamp - arrived, stamp - sent] over the given exchanges."""
    return (max(stamp - arrived for sent, arrived, stamp in rows),
            min(stamp - sent for sent, arrived, stamp in rows))


def tie(rows) -> dict:
    low, high = interval(rows)
    width = high - low
    out = {
        "exchanges": len(rows),
        "exchanges_without_an_integer_guest_stamp": sum(type(stamp) is not int for _, _, stamp in rows),
        "exchanges_with_sent_before_arrived": sum(sent < arrived for sent, arrived, _ in rows),
        "width_of_one_exchange_ns": summary(arrived - sent for sent, arrived, _ in rows),
        "constant_offset_low_ns": low,
        "constant_offset_high_ns": high,
        "constant_offset_width_ns": width,
        "constant_offset_fits_every_exchange": width >= 0,
        "coordinator_first_sent_ns": rows[0][0],
        "coordinator_last_arrived_ns": rows[-1][1],
        "coordinator_span_ns": rows[-1][1] - rows[0][0],
    }
    if width < 0:
        tenth = max(len(rows) // 10, 1)
        first, last = interval(rows[:tenth]), interval(rows[-tenth:])
        out["first_tenth_of_exchanges_low_high_ns"] = list(first)
        out["last_tenth_of_exchanges_low_high_ns"] = list(last)
        # twice the shift of the interval midpoints, kept as an exact integer
        out["twice_the_midpoint_shift_first_to_last_tenth_ns"] = (last[0] + last[1]) - (first[0] + first[1])
    return out


def walk(value, key, visit):
    if isinstance(value, dict):
        for name, inner in value.items():
            walk(inner, name, visit)
    elif isinstance(value, list):
        for inner in value:
            walk(inner, key, visit)
    else:
        visit(key, value)


def wall_clock_search(folder: Path) -> dict:
    """Is there anything that looks like a wall-clock time in the archive?"""
    found = Counter()
    epoch_keys = Counter()
    clock_labels = []

    def visit(key, value):
        if isinstance(value, str) and ISO_DATE.search(value):
            found["strings_like_an_iso_date"] += 1
        if type(value) is int and any(low <= value < high for low, high in EPOCH_RANGES):
            found["integers_in_a_wall_clock_range"] += 1
            epoch_keys[str(key)] += 1

    files = sorted(p for p in folder.iterdir() if p.suffix in (".json", ".jsonl"))
    for path in files:
        with open(path, encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    row = json.loads(line)
                    walk(row, None, visit)
                    if path.name == "public.json" and isinstance(row, dict) and "domain" in row:
                        clock_labels.append(row["domain"].split("/")[0] + "/<random label>")
    out = {"json_files_read": len(files),
           "strings_like_an_iso_date": found["strings_like_an_iso_date"],
           "integers_in_a_wall_clock_range": found["integers_in_a_wall_clock_range"],
           "keys_of_those_integers": dict(sorted(epoch_keys.items())),
           "coordinator_clock_label_in_public_json": clock_labels,
           "sqlite_columns": {}}
    for path in sorted(folder.glob("*.sqlite")):
        connection = sqlite3.connect("file:" + path.as_posix() + "?mode=ro&immutable=1", uri=True)
        try:
            tables = [row[0] for row in connection.execute(
                "select name from sqlite_master where type='table' order by name")]
            columns = {table: [row[1] for row in connection.execute("pragma table_info(%s)" % table)]
                       for table in tables}
        finally:
            connection.close()
        out["sqlite_columns"][path.name] = columns
        out["sqlite_columns_with_a_time_like_name"] = sum(
            any(word in name.lower() for word in TIME_WORDS)
            for names in columns.values() for name in names)
    return out


def compute(closed_loop: Path | None = None) -> dict:
    closed_loop = closed_loop or paths.CLOSED_LOOP
    result: dict = {"schema": "claude_validation.article5.clock_offsets/1",
                    "evidence_kind": "recount_of_old_logs",
                    "offset_definition": "guest clock minus coordinator clock, nanoseconds",
                    "archives": {}}
    for name in ARCHIVES:
        folder = closed_loop / name
        if not (folder / "calls.jsonl").is_file():
            result["archives"][name] = {"unavailable": "calls.jsonl not found"}
            continue
        per_peer = read_calls(folder / "calls.jsonl")
        result["archives"][name] = {"peers": {peer: tie(per_peer[peer]) for peer in PEERS if per_peer[peer]},
                                    "wall_clock_search": wall_clock_search(folder)}
    available = {name: entry for name, entry in result["archives"].items() if "peers" in entry}
    pairs = [(name, peer, row) for name, entry in available.items() for peer, row in entry["peers"].items()]
    fitting = [(name, peer, row) for name, peer, row in pairs if row["constant_offset_fits_every_exchange"]]
    result["pairs_archive_and_guest"] = len(pairs)
    result["pairs_where_a_constant_offset_fits_every_exchange"] = len(fitting)
    result["pairs_where_it_does_not"] = [f"{name}:{peer}" for name, peer, row in pairs
                                         if not row["constant_offset_fits_every_exchange"]]
    result["largest_constant_offset_width_ns"] = max(row["constant_offset_width_ns"] for _, _, row in fitting)
    result["largest_constant_offset_width_at"] = next(
        f"{name}:{peer}" for name, peer, row in fitting
        if row["constant_offset_width_ns"] == result["largest_constant_offset_width_ns"])
    result["exchanges_total"] = sum(row["exchanges"] for _, _, row in pairs)
    result["exchanges_with_sent_before_arrived"] = sum(row["exchanges_with_sent_before_arrived"] for _, _, row in pairs)
    result["exchanges_without_an_integer_guest_stamp"] = sum(
        row["exchanges_without_an_integer_guest_stamp"] for _, _, row in pairs)

    # The same guest in several archives: do the constant-offset intervals overlap?
    across = {}
    first_sent = min(row["coordinator_first_sent_ns"] for _, _, row in pairs)
    last_arrived = max(row["coordinator_last_arrived_ns"] for _, _, row in pairs)
    for peer in PEERS:
        rows = [(name, row) for name, p, row in fitting if p == peer]
        low = max(row["constant_offset_low_ns"] for _, row in rows)
        high = min(row["constant_offset_high_ns"] for _, row in rows)
        entry = {"archives_with_a_constant_offset": [name for name, _ in rows],
                 "common_low_ns": low, "common_high_ns": high, "common_width_ns": high - low,
                 "one_offset_fits_all_these_archives": high >= low,
                 # the offset cannot have moved between these archives by more than this
                 "largest_possible_change_between_these_archives_ns": (
                     max(row["constant_offset_high_ns"] for _, row in rows)
                     - min(row["constant_offset_low_ns"] for _, row in rows)),
                 "coordinator_span_of_these_archives_ns": (
                     max(row["coordinator_last_arrived_ns"] for _, row in rows)
                     - min(row["coordinator_first_sent_ns"] for _, row in rows))}
        excluded = [(name, row) for name, p, row in pairs
                    if p == peer and not row["constant_offset_fits_every_exchange"]]
        for name, row in excluded:
            entry["excluded_archive"] = name
            entry["excluded_archive_first_tenth_low_minus_common_low_ns"] = (
                row["first_tenth_of_exchanges_low_high_ns"][0] - low)
        across[peer] = entry
    result["across_archives"] = across
    result["coordinator_clock_span_of_the_archives_ns"] = last_arrived - first_sent
    result["coordinator_first_sent_by_archive_ns"] = {
        name: min(row["coordinator_first_sent_ns"] for row in entry["peers"].values())
        for name, entry in available.items()}
    starts = sorted(result["coordinator_first_sent_by_archive_ns"].values())
    result["coordinator_clock_from_first_start_to_last_start_ns"] = starts[-1] - starts[0]
    result["archives_with_any_wall_clock_like_value"] = sum(
        bool(entry["wall_clock_search"]["strings_like_an_iso_date"]
             or entry["wall_clock_search"]["integers_in_a_wall_clock_range"]
             or entry["wall_clock_search"].get("sqlite_columns_with_a_time_like_name"))
        for entry in available.values())
    result["archives_read"] = len(available)
    result["limits"] = [
        "the tie rests on reading collect.py and guest.py (which clock sets which stamp, and that the guest "
        "stamps its reply between receiving the request and answering); the records do not declare it",
        "a constant offset per archive is an assumption that the non-empty intersection supports and does not prove",
        "a guest stamp other than the reply stamp is tied only through the same offset of that guest",
        "equal offsets in several archives are an observation; one physical host under all nodes is an "
        "inference from it and is not written in any record",
        "delivery30 archives have another record form and are not computed here",
    ]
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite clock_offsets.json")
    parser.add_argument("--closed-loop", type=Path, help="closed_loop directory (default: common/paths.py)")
    args = parser.parse_args(argv)
    result = compute(args.closed_loop)
    if args.write:
        STORED.write_text(stored_form(result), encoding="utf-8", newline="\n")
    for name, entry in result["archives"].items():
        if "peers" not in entry:
            print(name, entry)
            continue
        for peer, row in entry["peers"].items():
            print(f"{name:22}{peer:9} exchanges {row['exchanges']:5}  one exchange: median "
                  f"{row['width_of_one_exchange_ns']['median']} ns  constant offset in "
                  f"[{row['constant_offset_low_ns']}, {row['constant_offset_high_ns']}] width "
                  f"{row['constant_offset_width_ns']} ns")
        search = entry["wall_clock_search"]
        print(f"{name:22}wall clock: iso strings {search['strings_like_an_iso_date']}, "
              f"integers {search['integers_in_a_wall_clock_range']} {search['keys_of_those_integers']}")
    print("constant offset fits:", result["pairs_where_a_constant_offset_fits_every_exchange"], "of",
          result["pairs_archive_and_guest"], "; not:", result["pairs_where_it_does_not"])
    print("largest width, ns:", result["largest_constant_offset_width_ns"], "at", result["largest_constant_offset_width_at"])
    for peer, entry in result["across_archives"].items():
        print("across archives", peer, entry)
    print("coordinator clock span of the archives, ns:", result["coordinator_clock_span_of_the_archives_ns"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
