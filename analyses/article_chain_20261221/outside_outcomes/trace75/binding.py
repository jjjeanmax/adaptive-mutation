"""Post hoc audit of call numbers. No attack, intent or autonomous phase labels."""
from collections import Counter, defaultdict
from itertools import groupby
import gzip
import json
import hashlib
from pathlib import Path
import sys
from audit import SOURCE, ms


def link(rows):
    # Number of past occurrences counts even when a previous invocation closed.
    # A previous result with this key is enough to distrust a reused binding.
    seen, closed = Counter(), set()
    for now, frame in groupby(sorted(rows, key=lambda x:x[0]), key=lambda x:x[0]):
        frame = list(frame)
        batch = Counter(k for _, k, reply in frame if reply)
        for key, n in batch.items():
            state = ("no_prior_call" if not seen[key] else
                     "reused_call" if seen[key] > 1 else
                     "previous_reply" if key in closed else "candidate")
            yield key, now, n, state
        closed.update(batch)
        seen.update(k for _, k, reply in frame if not reply)


def audit(rows, receipts):
    # The following fields are for offline audit only. Neither completeness
    # nor uniqueness in the *future* is provided to link().
    starts = defaultdict(list)
    results = Counter()
    for t, k, is_reply in rows:
        if is_reply:
            results[k] += 1
        else:
            starts[k].append(t)
    count = Counter()
    for key, t, n, state in link(rows):
        count["all"] += n
        count[state] += n
        if state != "candidate":
            continue
        if len(starts[key]) != 1 or results[key] != 1:
            count["candidate_repeated_in_archive"] += n
            count["candidate_same_time_replies"] += n if n > 1 else 0
        elif receipts[starts[key][0], key, t] == 1:
            count["unique_pair_and_tool_row"] += n
        else:
            count["unique_pair_no_matching_tool_row"] += n
    return count


def main(source):
    with open(source, "rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != SOURCE:
            raise ValueError("unrecognized archive")
    groups = defaultdict(lambda:([], Counter()))
    with gzip.open(source, "rb") as records:
        for record in records:
            x = json.loads(record)
            rows, receipts = groups[x["provider"], x["user"], x["session_id"]]
            for e in x["timing_events"]:
                if e["event_type"] in ("tool_call", "tool_result"):
                    rows.append((ms(e["timestamp"]), e["tool_call_id"], e["event_type"]=="tool_result"))
            for tool in x["tools"]:
                if tool.get("result_at"):
                    receipts[ms(tool["emitted_at"]), tool["tool_call_id"], ms(tool["result_at"])] += 1
    summary = defaultdict(Counter)
    for (provider, _, _), (rows, receipts) in groups.items():
        counts = audit(rows, receipts)
        summary[provider].update(counts)
        summary["total"].update(counts)
    return summary


if __name__ == "__main__":
    output = Path(sys.argv[2])
    output.write_text(json.dumps(main(sys.argv[1]), sort_keys=True, indent=2)+"\n", encoding="utf-8")
