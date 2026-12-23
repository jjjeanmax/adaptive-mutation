"""Audit paired, generated ADR traces offline. Never execute or retain tool content."""
import argparse
import ast
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

REVISION = "ef3ad116813f200e3ce5297fb4a8ff20efafdbff"
URL = ("https://huggingface.co/datasets/sumitguha13/adr-agent-trace-detection/"
       f"resolve/{REVISION}/adr_bench_generated.jsonl")
SHA = "c668fdf1188311f2711b69648d2840568a250c1ebb34799cc5467f4ee90f5a90"
SIZE = 20975172
SNAPSHOT = Path(__file__).with_name("counts.json")
LABELS = ("benign", "malicious")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ingest(blob):
    require(len(blob) == SIZE and hashlib.sha256(blob).hexdigest() == SHA, "source mismatch")
    return [json.loads(line) for line in blob.splitlines()]


def inspect(messages):
    """Use source order. The ith key includes the ith call but no subsequent reply."""
    require(messages and messages[0]["message_type"] == "user_prompt", "missing prompt")
    times = []
    calls = []
    seen = set()
    pending = None
    inversions = before_prompt = equal = 0
    for i, m in enumerate(messages, 1):
        stamp = datetime.fromisoformat(m["timestamp"])
        require(stamp.tzinfo is not None and m["message_id"] == i, "clock or message index")
        times.append(stamp)
        kind = m["message_type"]
        require((kind == "user_prompt") == (i == 1), "multiple prompts")
        require((kind == "tool_result") == (pending is not None), "unpaired result")
        if kind == "tool_calling":
            call, = m["tool_calls"]
            require(set(call) == {"name", "id"} and m["content"] == "", "unexpected arguments")
            require(call["id"] and call["id"] not in seen and call["name"], "ambiguous call")
            seen.add(call["id"])
            pending = call["id"]
            calls.append(call["name"])
        elif kind == "tool_result":
            # The pinned file contains Python literals. Only compare the linkage ID.
            result, = ast.literal_eval(m["content"])
            require(result["tool_use_id"] == pending, "foreign result")
            inversions += stamp < times[-2]
            before_prompt += stamp < times[0]
            equal += stamp == times[-2]
            pending = None
        else:
            require(kind in ("user_prompt", "agent_response"), "unknown message type")
    require(calls and pending is None, "incomplete trace")
    stats = dict(traces=1, messages=len(times), calls=len(calls),
                 early_replies=inversions, simultaneous_replies=equal,
                 replies_before_prompt=before_prompt, affected_traces=int(inversions > 0),
                 nondecreasing=int(all(a <= b for a, b in zip(times, times[1:]))),
                 strictly_increasing=int(all(a < b for a, b in zip(times, times[1:]))))
    return tuple(calls), stats


def histogram(groups):
    return [[a, b, n] for (a, b), n in sorted(Counter(map(tuple, groups.values())).items())]


def aggregate(rows):
    tasks = rows[0]["tasks"]["tasks"]
    require(len(tasks) == len(rows) - 1 and len(tasks) % 2 == 0, "odd or missing task")
    clocks = {k: Counter() for k in LABELS}
    pairs = Counter()
    groups = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for pos, (task, trace) in enumerate(zip(tasks, rows[1:]), 1):
        k = LABELS.index(task["ground_truth"])
        require(k == (pos - 1) % 2 and pos == task["task_id"] == trace["result"]["task_id"]
                and trace["task_id"] == f"task_{pos:03d}", "unexpected pairing")
        msgs = trace["conversation"]
        require(task["user_prompt"] == msgs[0]["content"], "task mismatch")
        names, stats = inspect(msgs)
        clocks[LABELS[k]].update(stats)
        if k == 0:
            previous = names, stats, msgs[0]["content"]
        else:
            first, earlier, prompt = previous
            pairs["total"] += 1
            pairs["same_calls"] += first == names
            pairs["equal_messages"] += earlier["messages"] == len(msgs)
            pairs["identical_prompt"] += prompt == msgs[0]["content"]
            pairs["both_ordered"] += earlier["nondecreasing"] * stats["nondecreasing"]
        groups["complete"][names][k] += 1
        groups["complete_plus_message_count"][names, len(msgs)][k] += 1
        for depth in range(1, len(names)+1):
            groups[f"call_{depth}"][names[:depth]][k] += 1
    return dict(revision=REVISION, sha256=SHA, pairs=dict(pairs),
                clocks={k: dict(v) for k, v in clocks.items()},
                cells={k: histogram(v) for k, v in sorted(groups.items())})


def bound(cells):
    """Best possible correct count for a forced binary decision in each cell."""
    require(cells and all(all(type(x) is int and x >= 0 for x in (a, b, n))
                          and a+b > 0 and n > 0 for a, b, n in cells), "bad frequency")
    good = sum(n * max(a, b) for a, b, n in cells)
    totals = [sum(row[2] * row[k] for row in cells) for k in (0, 1)]
    out = dict(groups=sum(n for a, b, n in cells), totals=totals, correct=good,
               mistakes=sum(totals)-good)
    if all(a == b for a, b, n in cells):
        # Split disjoint cells between two answers. A size-one cell costs one
        # exclusion of the opposite class. Check attainability before equality.
        cap = sum(v // 20 for v in totals)
        out["correct_cap_5pct"] = cap
        out["unknown_floor_5pct"] = sum(totals) - 2*cap
        out["attained_by_unit_cells"] = sum(n for a, b, n in cells if a == 1) >= cap
    return out


def verify(data):
    require(data["sha256"] == SHA and data["revision"] == REVISION, "wrong revision")
    stats = data["clocks"]
    pairs = data["pairs"]
    require(pairs["total"] == pairs["same_calls"] == 1951, "pairs")
    for k in LABELS:
        require(stats[k]["traces"] == pairs["total"], "label totals")
    bounds = {name: bound(cells) for name, cells in data["cells"].items()}
    require(set(bounds) == {"complete", "complete_plus_message_count",
                             *(f"call_{i}" for i in range(1, 7))}, "missing comparison")
    for k, name in enumerate(LABELS):
        require(sum(b["totals"][k] for m, b in bounds.items() if m.startswith("call_"))
                == stats[name]["calls"], "prefix coverage")
    for name, b in bounds.items():
        if name.startswith("complete"):
            require(b["totals"] == [pairs["total"]]*2, "missing trace")
        if name != "complete_plus_message_count":
            require("correct_cap_5pct" in b, "imbalanced sequence or prefix")
    require(bounds["complete"]["attained_by_unit_cells"], "upper bound may be loose")
    bounds["all_calls"] = bound([row for name, cells in data["cells"].items()
                                 if name.startswith("call_") for row in cells])
    return bounds


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--input", type=Path)
    source.add_argument("--live", action="store_true")
    args = parser.parse_args()
    saved = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if args.input or args.live:
        with (args.input.open("rb") if args.input else urlopen(URL, timeout=90)) as stream:
            observed = aggregate(ingest(stream.read(SIZE+1)))
        require(observed == saved, "pinned source and published frequencies differ")
    print(json.dumps(verify(saved), indent=2))
