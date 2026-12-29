"""GHCP 2026-06-06, first shard. Retain only timing aggregates."""
from argparse import ArgumentParser
from collections import Counter
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile
from urllib.request import Request, urlopen


URL = ("https://github.com/Azure/AzurePublicDataset/releases/download/"
       "ghcp-coding-agent-2026/date.2026-06-06.tar.gz")
MEMBER = "date=2026-06-06/shard-0000.jsonl.gz"
DIGEST = "60c39f3898487fc6efadb5cbac10935fa485c911811854e113cf5b8e4c958db6"
OUTPUT = Path(__file__).with_suffix(".json")


def read_shard():
    size = 5 * 1024 * 1024
    request = Request(URL, headers={"Range": f"bytes=0-{size - 1}"})
    with urlopen(request, timeout=40) as response:
        prefix = response.read(size)
    with tarfile.open(fileobj=io.BytesIO(prefix), mode="r|gz") as archive:
        for member in archive:
            if member.name == MEMBER and member.isfile() and member.size < size:
                packed = archive.extractfile(member).read()
                if sha256(packed).hexdigest() != DIGEST:
                    raise ValueError("Check shard digest before using this revision")
                with gzip.open(io.BytesIO(packed)) as records:
                    for line in records:
                        yield json.loads(line)
                return
    raise ValueError("Missing shard")


def begin_ms(record):
    stamp = record["timestamp"]
    # Preserve the UTC day. The six sub-millisecond digits are zero in this shard.
    if stamp[:10] not in ("2026-06-05", "2026-06-06") or stamp[23:] != "000000Z":
        raise ValueError("Unexpected timestamp")
    day, h, m, s, ms = (int(stamp[a:b]) for a, b in ((8, 10), (11, 13), (14, 16), (17, 19), (20, 23)))
    return (((day * 24 + h) * 60 + m) * 60 + s) * 1000 + ms


def end_ns(record):
    duration = record["duration_ms"]
    if duration < 0:
        raise ValueError("Invalid duration")
    return begin_ms(record) * 1_000_000 + round(duration * 1_000_000)


def classify(gap_ns):
    if gap_ns < 0:
        return "overlap"
    if gap_ns <= 250_000_000:
        return "within250"
    return "later"


def turn_data(turn):
    calls, batches = turn["llm_calls"], turn["tool_batches"]
    events = calls + batches
    users = [c for c in calls if c["initiator_type"] == "user"]
    if not events:
        raise ValueError("Empty turn")
    start = min(map(begin_ms, events))
    clean = len(users) == 1 and begin_ms(users[0]) == start
    last = max(map(end_ns, events))
    cancelled = [end_ns(c) for c in calls if c["result"] == "UserCancel"]
    return start, last, clean, cancelled


def evaluate():
    totals = Counter()
    groups = {k: Counter() for k in ("pairs", "clean_pairs", "cancelled_calls", "clean_cancelled_pairs", "nonround_pairs")}
    sessions, turns = set(), set()
    for session in read_shard():
        sessions.add(session["session_id"])
        seq = session["turns"]
        totals["sessions"] += 1
        totals["turns"] += len(seq)
        summary = [turn_data(t) for t in seq]
        has_cancel = False
        for i, t in enumerate(seq):
            turns.add(t["turn_id"])
            calls, batches = t["llm_calls"], t["tool_batches"]
            totals["calls"] += len(calls)
            totals["batches"] += len(batches)
            totals["unique_user_call"] += sum(c["initiator_type"] == "user" for c in calls) == 1
            start, last, clean, cancelled = summary[i]
            totals["starts_at_integer_second"] += start % 1000 == 0
            totals["clean_turns"] += clean
            totals["turns_with_cancel"] += bool(cancelled)
            has_cancel |= bool(cancelled)
            if i + 1 == len(seq):
                groups["cancelled_calls"]["no_next_recorded_turn"] += len(cancelled)
                continue
            next_start, _, next_clean, _ = summary[i + 1]
            gap = next_start * 1_000_000 - last
            groups["pairs"][classify(gap)] += 1
            totals["reversed_start"] += next_start < start
            if clean and next_clean:
                groups["clean_pairs"][classify(gap)] += 1
                if next_start % 1000 and not any(
                        end_ns(e) == last and begin_ms(e) % 1000 == 0 for e in calls + batches):
                    groups["nonround_pairs"][classify(gap)] += 1
                totals["clean_pairs_later_than_one_second"] += gap > 1_000_000_000
                totals["clean_pairs_later_than_one_minute"] += gap > 60_000_000_000
                totals["clean_pairs_gap_within_1ms_of_250"] += abs(gap - 250_000_000) <= 1_000_000
            for stop in cancelled:
                after_cancel = classify(next_start * 1_000_000 - stop)
                groups["cancelled_calls"][after_cancel] += 1
                if clean and next_clean and stop == last and len(cancelled) == 1:
                    groups["clean_cancelled_pairs"][after_cancel] += 1
                    totals["clean_cancelled_later_than_one_second"] += gap > 1_000_000_000
        totals["sessions_with_cancel"] += has_cancel
    if len(sessions) != totals["sessions"] or len(turns) != totals["turns"]:
        raise ValueError("Repeated identifiers")
    if groups["pairs"].total() != totals["turns"] - totals["sessions"]:
        raise ValueError("Incomplete pairing")
    return {"source": URL, "member": MEMBER, "sha256": DIGEST, "counts": totals, **groups}


def main():
    parser = ArgumentParser()
    parser.add_argument("--capture", action="store_true", help="create initial aggregate file")
    args = parser.parse_args()
    current = evaluate()
    if args.capture:
        with OUTPUT.open("x", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(current, indent=2, sort_keys=True) + "\n")
    elif current != json.loads(OUTPUT.read_text(encoding="utf-8")):
        raise ValueError("Recomputation differs")
    print(json.dumps(current))


if __name__ == "__main__":
    main()
