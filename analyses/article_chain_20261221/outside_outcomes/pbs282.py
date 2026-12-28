"""Retrospective LPC-EGEE accounting check. No traffic, row export or phase labels.

Usage: python -B pbs282.py PATH_TO_THREE_GZ [--write]
Default mode verifies the checked-in JSON. --write emits the aggregate only.
Python 3.10+ standard library only.
"""
import argparse
import gzip
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path


BASE = "https://www.cs.huji.ac.il/labs/parallel/workload/l_lpc/"
FILES = {
    "LPC-EGEE-2004-0old.pbs.gz": "bac80470a4938567c605a36af815d55499c26efb81ca9a3ccfdb8188395ba736",
    "LPC-EGEE-2004-0ce1.pbs.gz": "584ab59ffbb56cbbc60102b2685e034f4fcae1c5e660c14fb62040fb6bb30a89",
    "LPC-EGEE-2004-0ce2.pbs.gz": "0d2ca0bb82dd744b3a0dfd02c5414a1c77c90400525d62e4de4219b65808613a",
}
OUTPUT = Path(__file__).with_suffix(".json")
# Europe/Paris changes between UTC+2 and UTC+1 twice during this pinned
# archive. Make both folds explicit even when the host lacks a zone database.
EPOCH = datetime(1970, 1, 1)
FALL = datetime(2004, 10, 31, 2)
SPRING = datetime(2005, 3, 27, 2)
HOUR = timedelta(hours=1)
# Q records enqueuing, S is the scheduler's start, E the retrospective end.
# A/D/R (server abort, requested deletion, rerun) do not attest receipt.
# Check the actual record types and stop for review on any new type.
EVIDENCE = {"Q": "enqueue", "S": "start", "E": "end",
            "A": "abort", "D": "delete", "R": "rerun"}
KEYS = {b"queue", b"ctime", b"qtime", b"start", b"end", b"Exit_status"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def seconds(stamp):
    """Return all valid UTC seconds. Do not select a fold using a later record."""
    wall = datetime(int(stamp[6:10]), int(stamp[:2]), int(stamp[3:5]),
                    int(stamp[11:13]), int(stamp[14:16]), int(stamp[17:19]))
    require(datetime(2004, 8, 1) <= wall < datetime(2005, 6, 1), "time outside archive")
    local = int((wall - EPOCH).total_seconds())
    if wall < FALL or wall >= SPRING + HOUR:
        return (local - 7200,)
    if wall < FALL + HOUR:
        return (local - 7200, local - 3600)
    if wall >= SPRING:
        return ()
    return (local - 3600,)


def values(message):
    fields = {}
    for part in message.split():
        name, sep, value = part.partition(b"=")
        if name in KEYS:
            require(sep and value and name not in fields, "invalid PBS field")
            fields[name] = value if name == b"queue" else int(value)
    return fields


def check_qse(events, counts):
    (_, qt, q), (_, st, s), (_, et, e) = events
    counts["attempts"] += 1
    # Compare S against E only after completion. E is never live evidence.
    checks = {
        "same_queue_q_s_e": q[b"queue"] == s[b"queue"] == e[b"queue"],
        "same_ctime_s_e": s[b"ctime"] == e[b"ctime"],
        "same_qtime_s_e": s[b"qtime"] == e[b"qtime"],
        "same_start_s_e": s[b"start"] == e[b"start"],
        "q_stamp_equals_s_qtime": qt == (s[b"qtime"],),
        "s_stamp_equals_s_start": st == (s[b"start"],),
        "e_stamp_equals_e_end": et == (e[b"end"],),
        "qtime_le_start_le_end": s[b"qtime"] <= s[b"start"] <= e[b"end"],
    }
    for key, value in checks.items():
        counts[key] += value
    counts["all_checks"] += all(checks.values())
    counts["all_event_times_compatible"] += (
        s[b"qtime"] in qt and s[b"start"] in st and e[b"end"] in et)
    counts["ambiguous_header_time"] += any(len(x) > 1 for x in (qt, st, et))
    counts["nonexistent_header_time"] += any(not x for x in (qt, st, et))
    if len(qt) == 1 and qt[0] != s[b"qtime"]:
        counts[f"q_stamp_minus_qtime_seconds_{qt[0] - s[b'qtime']}"] += 1
    counts["same_second_q_s"] += len(qt) == 1 and qt == st
    counts["same_second_s_e"] += len(st) == 1 and st == et
    counts["q_stamp_strictly_before_s"] += bool(qt and st) and max(qt) < min(st)
    counts["s_stamp_strictly_before_e"] += bool(st and et) and max(st) < min(et)
    counts["header_times_unique"] += len(qt) == len(st) == len(et) == 1
    counts["nonzero_exit_status"] += e[b"Exit_status"] != 0
    counts["zero_exit_status"] += e[b"Exit_status"] == 0


def check_auxiliary(kind, message, contents):
    """Verify what is actually present outside the Q/S/E records, without saving it."""
    if kind == "D" and message.startswith(b"requestor=") and len(message.split()) == 1:
        contents["D_requestor_only"] += 1
    elif kind in {"A", "R"} and not message:
        contents[kind + "_empty"] += 1
    else:
        raise ValueError("unclassified payload requires manual review")


def summarize(events, flows, qse, receipts):
    # Consecutive repeat deletion/abort codes are one pattern, not one row.
    flow = "".join(kind for kind, _, _ in events)
    flows[re.sub(r"([AD])\1+", r"\1+", flow)] += 1
    if flow == "QSE":
        check_qse(events, qse)
    if flow.count("E") != 1 or flow.count("S") != 1 or not flow.endswith("E"):
        return
    receipts["single_start_and_single_final_end"] += 1
    end = events[-1][1]
    # Audit the entire cohort including cancellations, not just QSE histories.
    # An event tied in wall time with E cannot prove it arrived before E.
    candidates = [(kind, stamps) for kind, stamps, _ in events[:-1] if kind not in {"Q", "S"}]
    others = {kind for kind, stamps in candidates if stamps and end and max(stamps) < min(end)}
    for kind in ("A", "D", "R"):
        receipts[f"with_{kind}_strictly_before_end"] += kind in others
    receipts["with_other_record"] += bool(candidates)
    receipts["with_other_record_strictly_before_end"] += bool(others)
    if flow == "QSE":
        qse["with_other_record_strictly_before_end"] += bool(others)


def analyze(path):
    records, flows, qse, receipts = Counter(), Counter(), Counter(), Counter()
    contents = Counter()
    parts = {}
    for name, digest in FILES.items():
        data = (path / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, "SHA-256 mismatch: " + name)
        histories = defaultdict(list)
        local = Counter()
        repeated = 0
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            for line in stream:
                stamp, code, job, message = line.rstrip().split(b";", 3)
                kind = code.decode("ascii")
                require(kind in EVIDENCE, "unclassified record type")
                local[kind] += 1
                if kind not in {"Q", "S", "E"}:
                    check_auxiliary(kind, message, contents)
                history = histories[job]
                # IDs are reused inside one partition. Preserve file order.
                if history and history[-1][0] == "E" and kind == "Q":
                    summarize(history, flows, qse, receipts)
                    history.clear()
                    repeated += 1
                history.append((kind, seconds(stamp), values(message)))
        for history in histories.values():
            summarize(history, flows, qse, receipts)
        parts[name] = {"sha256": digest, "bytes": len(data), "records": local,
                       "groups": len(histories), "reused_after_end": repeated}
        records.update(local)
    started = receipts["single_start_and_single_final_end"] + flows["QSEE"]
    before = flows["QD"] + flows["QD+"] + flows["QA+"]
    incomplete = flows["Q"] + flows["QS"] + flows["QSD"] + flows["QSRD"]
    require(started + before + incomplete == sum(flows.values()), "unclassified flow")
    # Cross-check the archive owner's conversion summary, not a phase oracle.
    require((started, before, incomplete) == (230448, 14373, 51), "conversion mismatch")
    groups = sum(v["groups"] for v in parts.values())
    reused = sum(v["reused_after_end"] for v in parts.values())
    require(groups + reused == sum(flows.values()), "attempt count mismatch")
    # Q/S/E are not independent receipts. Every other payload was verified
    # above. Discount the sole additional record type seen strictly before E,
    # a deletion request containing only its requestor. This counts available
    # evidence, never actual receipt success or failure.
    require(sum(contents.values()) == sum(records[k] for k in ("D", "A", "R")),
            "incomplete auxiliary payload review")
    require(not receipts["with_A_strictly_before_end"] and not receipts["with_R_strictly_before_end"],
            "review additional pre-end events")
    receipts["with_independent_acceptance_before_end"] = (
        receipts["with_other_record_strictly_before_end"] - receipts["with_D_strictly_before_end"])
    require(not qse["with_other_record_strictly_before_end"], "unexpected extra record in QSE")
    qse["with_independent_acceptance_before_end"] = qse["with_other_record_strictly_before_end"]
    return {"source": BASE + "index.html", "format": BASE + "pbs2swf/index.html",
            "conversion": BASE + "pbs2swf/l_lpc.conversion.txt",
            "files": parts, "record_types": EVIDENCE, "records": records,
            "auxiliary_payloads": contents,
            "rows": sum(records.values()), "groups": groups, "reused_after_end": reused,
            "attempts": sum(flows.values()), "flow_notation": "+ denotes two or more repeats",
            "flows": flows, "started_with_end": started, "cancelled_before_start": before,
            "incomplete": incomplete, "exact_QSE": qse, "pre_end_evidence": receipts,
            "scope": "PBS event timestamps in whole seconds. No independent executor receipt "
                     "type, no measured observer arrival or verified phase. Missing receipt "
                     "evidence does not imply non-execution."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = analyze(args.archive_dir)
    if args.write:
        OUTPUT.write_bytes((json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    else:
        require(json.loads(OUTPUT.read_bytes()) == result, "aggregate mismatch")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
