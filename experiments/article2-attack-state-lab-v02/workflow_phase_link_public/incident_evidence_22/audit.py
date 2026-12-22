"""Audit one anonymized Azure/Copilot metadata shard in memory, without extracting files."""
import argparse
from collections import Counter
from datetime import datetime
from decimal import Decimal
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import tarfile
from urllib.request import Request, urlopen

ARCHIVE = ("https://github.com/Azure/AzurePublicDataset/releases/download/"
           "ghcp-coding-agent-2026/date.2026-06-01.tar.gz")
MEMBER = "date=2026-06-01/shard-0000.jsonl.gz"
DIGEST = "8004cdf1382a699590d96be4bcbb919213e56781d6fed2c21dc9d476ee82e205"


def sessions():
    prefix = 6 * 1024 * 1024
    request = Request(ARCHIVE, headers={"Range": f"bytes=0-{prefix - 1}"})
    with urlopen(request, timeout=60) as stream:
        raw = stream.read(prefix)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for entry in archive:
            if entry.name != MEMBER:
                continue
            if not entry.isfile() or entry.size != 4902370:
                raise ValueError("unexpected archive member")
            compressed = archive.extractfile(entry).read()
            if sha256(compressed).hexdigest() != DIGEST:
                raise ValueError("shard digest mismatch")
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as data:
                for line in data:
                    yield json.loads(line, parse_float=Decimal)
            return
    raise ValueError("shard not found")


def ns(timestamp):
    # Nine fractional digits. Keep durations in Decimal, including fractional milliseconds.
    base, fraction = re.fullmatch(r"(.{19})\.(\d{9})Z", timestamp).groups()
    dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S") - datetime(2026, 6, 1)
    return (dt.days * 86400 + dt.seconds) * 10**9 + int(fraction)


def measure(rows):
    counts = Counter()
    groups = {key: Counter({"zero": 0, "one": 0, "multiple": 0, "both_initiators": 0})
              for key in ("same_id", "started_before", "ended_before")}
    by_status = Counter()
    session_ids, turn_ids = set(), set()
    for row in rows:
        sid = row["session_id"]
        if not sid or sid in session_ids or row["date"] != "2026-06-01":
            raise ValueError("wrong or repeated session")
        session_ids.add(sid)
        counts["sessions"] += 1
        for turn in row["turns"]:
            tid = turn["turn_id"]
            if not tid or (sid, tid) in turn_ids:
                raise ValueError("empty or repeated turn")
            turn_ids.add((sid, tid))
            counts["turns"] += 1
            calls = []
            for call in turn["llm_calls"]:
                start = ns(call["timestamp"])
                duration = call["duration_ms"] * 10**6
                if duration < 0 or not call["message_id"]:
                    raise ValueError("invalid call")
                calls.append((call["message_id"], start, start + duration, call["initiator_type"]))
            counts["llm_calls"] += len(calls)
            for batch in turn["tool_batches"]:
                counts["batches"] += 1
                cutoff = ns(batch["timestamp"])
                request = batch["request_id"]
                if not request:
                    raise ValueError("empty request id")
                same = [c for c in calls if c[0] == request]
                for name, candidates in (("same_id", same),
                                         ("started_before", [c for c in same if c[1] < cutoff]),
                                         ("ended_before", [c for c in same if c[2] < cutoff])):
                    groups[name][("zero", "one", "multiple")[min(2, len(candidates))]] += 1
                    if {"user", "agent"} <= {c[3] for c in candidates}:
                        groups[name]["both_initiators"] += 1
                codes = [call["status"] for call in batch["function_calls"]]
                if not set(codes) <= {0, 1, 2}:
                    raise ValueError("unrecognized function code")
                by_status.update(str(code) for code in codes)
                if batch["result"] == "Success":
                    counts["success_batches"] += 1
                    if 2 in codes:
                        counts["success_with_status_2"] += 1
    return {"member_sha256": DIGEST, "counts": dict(counts), "candidate_groups": groups,
            "function_status_counts": dict(by_status)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true", help="compare aggregates with result.json")
    args = cli.parse_args()
    result = measure(sessions())
    if args.verify:
        saved = Path(__file__).with_name("result.json")
        if result != json.loads(saved.read_text(encoding="utf-8")):
            raise SystemExit("aggregates differ")
        print("OK")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
