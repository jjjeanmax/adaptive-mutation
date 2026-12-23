"""Replay association of review events only. No network, content or actor names."""
from datetime import datetime
from pathlib import Path
import json


def load():
    return json.loads(Path(__file__).with_name("events.json").read_text(encoding="utf-8"))


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def history(data):
    if data["repository_id"] != 1458208991:
        raise ValueError("unexpected source")
    pulls = {}
    for number, start, end in data["pulls"]:
        if number in pulls or (end and utc(end) <= utc(start)):
            raise ValueError("duplicate or inconsistent pull request")
        pulls[number] = utc(start), utc(end) if end else None
    reviews = {}
    for number, event, start, end in data["approvals"]:
        if event in reviews or number not in pulls:
            raise ValueError("duplicate or unbound review")
        opened, closed = pulls[number]
        if utc(start) < opened or (closed and utc(start) >= closed) or (end and utc(end) < utc(start)):
            raise ValueError("inconsistent approval")
        reviews[event] = number, utc(start), utc(end) if end else None
    return pulls, reviews


def select(pulls, reviews, target, cutoff):
    """Keep only submissions strictly before the cutoff, applying prior withdrawals."""
    opened = pulls[target][0]
    live = []
    for source, submitted, withdrawn in reviews.values():
        closed = pulls[source][1]
        if submitted >= cutoff or (withdrawn and withdrawn < cutoff) or (closed and closed < cutoff):
            continue
        live.append((submitted, source))
    if len(set(t for t, _ in live)) != len(live):
        raise ValueError("timestamp tie in archived observations")
    # Each ablation uses the same open requests and the same approvals.
    recent = [(t, source) for t, source in live if t >= opened]
    own = [(t, source) for t, source in recent if source == target]
    return {name: max(rows)[1] if rows else None for name, rows in (
        ("same_author", live), ("since_open", recent), ("same_pull", own)
    )}


def compare(data):
    pulls, reviews = history(data)
    merges = data["merges"]
    if len(set(merges)) != len(merges) or any(n not in pulls or not pulls[n][1] for n in merges):
        raise ValueError("missing or duplicate cutoff")
    decisions = {n: select(pulls, reviews, n, pulls[n][1]) for n in merges}
    # Retrospective report is reserved for comparison after all lookups.
    absent = set(data["listed_in_171"])
    if not absent <= set(merges):
        raise ValueError("unexpected retrospective record")
    summary = {}
    for key in ("same_author", "since_open", "same_pull"):
        proposed = {n: d[key] for n, d in decisions.items() if d[key] is not None}
        summary[key] = {
            "own": sum(n == source for n, source in proposed.items()),
            "foreign_on_list": sorted(n for n, source in proposed.items() if n != source and n in absent),
            "foreign_off_list": sorted(n for n, source in proposed.items() if n != source and n not in absent),
            "no_match": sorted(set(merges) - set(proposed)),
        }
    return {"selected_pull": decisions, "summary": summary}


if __name__ == "__main__":
    print(json.dumps(compare(load()), indent=2))
