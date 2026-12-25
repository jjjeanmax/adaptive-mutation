"""Reproduce the GATC workload audit. No payloads, phase labels or predictions."""
from collections import Counter
from hashlib import sha256
from itertools import groupby
import argparse
import json
from pathlib import Path
from urllib.request import urlopen


REVISION = "0be08beb262257985491c4d5ae1e36fd08e7da4b"
BASE = "https://huggingface.co/datasets/GOAT-AI/gatc-workload-1w"
SHA256 = {
    "sessions.jsonl": "5c540680ed9fe9aaf8fe8dcef1a8ebd764aa11aae56ea1b46eb16c714eaff691",
    "steps.jsonl": "d7e6a4c245162fcac61aadb18d1072d15c73eef92bfe40fd2b14ee3633e700a9",
}
CACHE = Path(__file__).resolve().parents[2] / ".venv" / "gatc165"
BUDGETS = (1, 5, 10, 25, 50, 100, 250)


def verify(name, data):
    if sha256(data).hexdigest() != SHA256[name]:
        raise ValueError(f"{name} checksum mismatch")


def rows(name, fetch):
    path = CACHE / name
    if fetch and not path.exists():
        with urlopen(f"{BASE}/resolve/{REVISION}/jsonl/{name}", timeout=120) as fh:
            data = fh.read()
        verify(name, data)
        CACHE.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    else:
        data = path.read_bytes()
        verify(name, data)
    return map(json.loads, data.splitlines())


def timing(steps):
    ts = [r["t_rel_ms"] for r in steps if r["t_rel_ms"] is not None]
    inversions = sum(a > b for a, b in zip(ts, ts[1:]))
    return Counter(
        missing_time=len(steps) - len(ts),
        session_missing_time=int(len(steps) != len(ts)),
        session_no_time=int(not ts),
        session_single_minute_residue=int(len(ts) >= 2 and len({t % 60000 for t in ts}) == 1),
        session_multiple_residues=int(len({t % 60000 for t in ts}) >= 2),
        adjacent_decreases=inversions,
        session_decreases=int(inversions > 0),
        repeated_timestamp_extra=len(ts) - len(set(ts)),
    )


def check_session(s, steps, tools):
    durations = [r["duration_ms"] for r in tools if r["duration_ms"] is not None]
    resolution = "ms" if any(d % 1000 for d in durations) else "s" if len(durations) >= 3 else None
    ends = [r["t_rel_ms"] + (r["duration_ms"] or 0)
            for r in steps if r["t_rel_ms"] is not None]
    if (len(steps) != s["n_steps"] or len(tools) != s["n_tool_calls"]
            or any(r["step_index"] != i for i, r in enumerate(steps))
            or any(d <= 0 for d in durations)
            or any(r["t_rel_ms"] is not None and r["t_rel_ms"] < s["start_rel_ms"] for r in steps)
            or sum(r["tool_ok"] is False for r in tools) != s["n_failures"]
            or resolution != s["duration_resolution"]
            or max(ends, default=None) != s["end_rel_ms"]):
        raise ValueError("inconsistent session metadata")


def read_stats(reads):
    durations = [r["duration_ms"] for r in reads if r["duration_ms"] is not None]
    ok = [r["duration_ms"] for r in reads if r["tool_ok"] is True]
    stats = Counter(
        sessions=1, with_reads=int(bool(reads)), reads=len(reads),
        known_duration=len(durations), missing_duration=len(reads) - len(durations),
        missing_start=sum(r["t_rel_ms"] is None for r in reads),
        recorded_failure=sum(r["tool_ok"] is False for r in reads),
        unknown_outcome=sum(r["tool_ok"] is None for r in reads),
        ok=len(ok), ok_missing_duration=ok.count(None),
        ok_longer_250=sum(d is not None and d > 250 for d in ok),
        equal_250=sum(d == 250 for d in durations),
        shorter_250=sum(d < 250 for d in durations),
    )
    for delay in BUDGETS:
        stats[f"longer_{delay}"] = sum(d > delay for d in durations)
    return stats


def audit(sessions, steps):
    expected = {}
    for s in sessions:
        if s["session_id"] in expected:
            raise ValueError("duplicate session")
        expected[s["session_id"]] = s
    quality = Counter()
    strata = {k: Counter() for k in
              ("all", "unflagged", "unflagged_ms", "ordered_ms", "strictly_ordered_ms")}
    for key, group in groupby(steps, lambda r: r["session_id"]):
        s = expected.pop(key, None)
        if s is None:
            raise ValueError("unmatched or fragmented session")
        batch = list(group)
        tools = [r for r in batch if r["step_type"] in ("tool_call", "retrieval", "subagent")]
        check_session(s, batch, tools)
        clock = timing(batch)
        quality.update(clock)
        quality.update(
            sessions=1, steps=len(batch), tool_calls=len(tools),
            missing_duration=sum(r["duration_ms"] is None for r in tools),
            recorded_failure=sum(r["tool_ok"] is False for r in tools),
            unknown_outcome=sum(r["tool_ok"] is None for r in tools),
            known_exit_status=sum(r["exit_code"] is not None for r in tools),
            ok_nonzero_exit=sum(r["tool_ok"] is True and r["exit_code"] not in (0, None)
                                for r in tools),
            eval_sessions=int(s["is_eval"]), subagents=int(s["is_subagent"]),
            sessions_end_unrecorded=int(s["end_rel_ms"] is None),
            sessions_ms=int(s["duration_resolution"] == "ms"),
        )
        stats = read_stats([r for r in tools if r["tool_verb"] == "read"])
        strata["all"].update(stats)
        if s["is_eval"] or s["is_subagent"]:
            continue
        strata["unflagged"].update(stats)
        if s["duration_resolution"] != "ms":
            continue
        strata["unflagged_ms"].update(stats)
        if (clock["session_multiple_residues"] and not clock["session_missing_time"]
                and not clock["session_decreases"]):
            strata["ordered_ms"].update(stats)
            if not clock["repeated_timestamp_extra"]:
                strata["strictly_ordered_ms"].update(stats)
    if expected:
        raise ValueError("session with no corresponding steps")
    return {"quality": quality, "reads": strata}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="download missing metadata to .venv")
    args = parser.parse_args()
    result = audit(rows("sessions.jsonl", args.fetch), rows("steps.jsonl", args.fetch))
    result.update(source=BASE, revision=REVISION, sha256=SHA256)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
