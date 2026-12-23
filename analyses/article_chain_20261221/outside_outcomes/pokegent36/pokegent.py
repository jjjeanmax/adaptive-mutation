"""Retrospective checks of public records only. No network or third-party imports."""

from datetime import datetime
import hashlib
import json
from pathlib import Path


SNAPSHOT_SHA256 = "f21a61bf2731928b064513a9b0b3e4447e3578da904ba05a67f8a1665fa7943b"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load():
    text = Path(__file__).with_name("metadata.json").read_text(encoding="utf-8")
    require(hashlib.sha256(text.encode()).hexdigest() == SNAPSHOT_SHA256, "metadata checksum")
    return json.loads(text)


def utc(timestamp):
    return datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")


def delta(later, earlier):
    return int((utc(later) - utc(earlier)).total_seconds())


def review(request, revision, before):
    """Last explicit non-self opinion for this exact revision, strictly before cutoff."""
    eligible = [
        r for r in request["reviews"]
        if r["version"] == revision and r["same_author"] is False
        and r["state"] in ("CHANGES_REQUESTED", "APPROVED")
        and utc(request["created"]) <= utc(r["at"]) < utc(before)
    ]
    if not eligible:
        return {"opinion": "UNKNOWN", "lead_s": None}
    last = max(r["at"] for r in eligible)
    states = {r["state"] for r in eligible if r["at"] == last}
    if len(states) != 1:
        return {"opinion": "CONFLICT", "lead_s": None}
    return {"opinion": states.pop(), "lead_s": delta(before, last)}


def references(events, commit):
    hits = [e for e in events if e["sha"] == commit["sha"]]
    require(len(hits) == 1, "missing or ambiguous reference")
    return hits[0]["registered"]


def check_side_branch(request, objects, events):
    previous, proposal, integration, undo = objects
    require(request["base"] == "main" and request["merged"] is None
            and request["closed"] is not None, "unexpected disposition of #655")
    require(integration["parents"] == [previous["sha"], proposal["sha"]], "integration parents")
    require(undo["parents"] == [integration["sha"]], "undo parent")
    require(proposal["entries"] and proposal["entries"] == integration["entries"], "blob mismatch")
    require(previous["tree"] != integration["tree"], "no tree change")
    require(previous["tree"] == undo["tree"], "tree was not restored")
    first = references(events, integration)
    second = references(events, undo)
    git1, git2 = integration["git_time"], undo["git_time"]
    require(utc(first) < utc(second) and utc(git1) < utc(git2), "chronology")
    return {
        "merged_to_main": False,
        "integrated_files": len(integration["entries"]),
        "tree_restored": True,
        "before_git": review(request, proposal["sha"], git1),
        "before_reference": review(request, proposal["sha"], first),
        "git_interval_s": delta(git2, git1),
        "references_interval_s": delta(second, first),
        "reference_minus_git_s": [delta(first, git1), delta(second, git2)],
    }


def check_merge(request):
    obj = request["object"]
    require(request["merge_commit"] == obj["sha"] and len(obj["parents"]) == 2
            and obj["parents"][1] == request["head"], "revision not verified by parents")
    require(utc(request["created"]) < utc(request["merged"]), "merge time")
    revision = obj["parents"][1]
    return {
        "before_git": review(request, revision, obj["git_time"]),
        "before_merge": review(request, revision, request["merged"]),
        "merge_minus_git_s": delta(request["merged"], obj["git_time"]),
    }


def matched_changes(left, right):
    a, b = left["entries"], right["entries"]
    require(a and a.keys() == b.keys(), "different file sets")
    for record in (left, right):
        require(record["object"]["entries"] == {
            k: {"blob": v["blob"]} for k, v in record["entries"].items()
        }, "merged files differ from proposed files")
    return {
        "same_merging_app": left["merger"] == right["merger"] == "coach",
        "different_branches": left["base"] != right["base"],
        "files": len(a),
        "equal_normalized_changes": sum(a[k]["change"] == b[k]["change"] for k in a),
        "equal_merged_blobs": sum(a[k]["blob"] == b[k]["blob"] for k in a),
    }


def check_reports(data, requests):
    """Late review notes are checked separately, never used in review()."""
    _, _, integration, undo = data["objects"]
    refs = {tag: references(data["timeline"], obj)
            for tag, obj in (("integration", integration), ("reverted", undo))}
    delays = {}
    seen = set()
    for note in data["reports"]:
        require(note["id"] not in delays and utc(note["at"]) <= utc(note["updated"])
                < utc(data["snapshot"]), "invalid note")
        delays[note["id"]] = {}
        for n in note["requests"]:
            event = refs[note["finding"]] if n == 655 else requests[n]["merged"]
            lag = delta(note["at"], event)
            require(lag > 0, "retrospective note is not later")
            require((n, event) not in seen, "duplicate link")
            seen.add((n, event))
            delays[note["id"]][n] = lag
    require(len(seen) == len(requests) + 1, "incomplete links")
    return delays


def analyze(data):
    requests = {p["number"]: p for p in data["requests"]}
    require(len(requests) == len(data["requests"]) and
            set(requests) == {626, 655, 768, 770, 771, 841, 842, 843, 853, 855}, "sample")
    return {
        "side_branch_655": check_side_branch(requests[655], data["objects"], data["timeline"]),
        "ordinary_merges": {n: check_merge(p) for n, p in requests.items() if n != 655},
        "pair_853_855": matched_changes(requests[853], requests[855]),
        "later_notes_lag_s": check_reports(data, requests),
    }


if __name__ == "__main__":
    print(json.dumps(analyze(load()), indent=2, sort_keys=True))
