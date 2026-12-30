"""Replay public job transitions before each label event. Offline, Python 3.10+."""
from collections import Counter
from itertools import combinations
import json
from pathlib import Path


def current(seen, method):
    if method == "safe_outputs":
        started = {run for _, kind, run in seen if kind == "start"}
        ended = {run for _, kind, run in seen if kind == "end"}
        return started - ended
    if method != "last_agent":
        raise ValueError(method)
    latest = max((tm for tm, kind, _ in seen if kind == "agent_end"), default=None)
    return {run for tm, kind, run in seen if kind == "agent_end" and tm == latest}


def predict(seen, concurrent, method, policy):
    """Only clock ticks already seen, plus possible transitions in the same second."""
    if policy == "strict":
        return [current(seen, method)]
    if policy == "inclusive":
        return [current(seen + concurrent, method)]
    if policy != "partial":
        raise ValueError(policy)
    # No run has two transitions in a single second in this archive.
    # Any subset can precede this label. Include even the empty prefix.
    return [current(seen + list(subset), method)
            for n in range(len(concurrent) + 1)
            for subset in combinations(concurrent, n)]


def replay(rows):
    transitions = {}
    truth = {}
    binding = {}
    for row in rows:
        rid, issue = row["run"], row["issue"]
        assert rid not in binding and issue not in binding.values()
        binding[rid] = issue
        job_times = [row["agent_end"], row["safe_start"], row["safe_end"]]
        assert job_times[0] < job_times[1] < job_times[2]
        for tm, kind in zip(job_times, ("agent_end", "start", "end")):
            transitions.setdefault(tm, []).append((tm, kind, rid))
        for tm in row["labeled"]:
            truth.setdefault(tm, []).append(issue)
    before = []
    scores = {}
    for tm in sorted(set(transitions) | set(truth)):
        same = transitions.get(tm, [])
        if tm in truth:
            for method in ("safe_outputs", "last_agent"):
                for policy in ("strict", "inclusive", "partial"):
                    choices = predict(before, same, method, policy)
                    # The target label and issue number enter only here, for scoring.
                    score = scores.setdefault(method + "_" + policy, Counter(
                        correct=0, wrong=0, uncertain=0, excluded=0))
                    options = {binding[r] for runs in choices for r in runs}
                    unique = len(options) == 1 and all(choices)
                    for target in truth[tm]:
                        bucket = ("correct" if target in options else "wrong") if unique else "uncertain"
                        score[bucket] += 1
                        score["excluded"] += int(target not in options)
        before.extend(same)
    return {"changes": sum(map(len, truth.values())), "seconds": len(truth), "scores": scores}


def main():
    data = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
    rows = data["rows"]
    result = replay(rows)
    if result != data["result"] or replay(rows[::-1]) != result:
        raise ValueError("stored totals or order-invariance check failed")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
