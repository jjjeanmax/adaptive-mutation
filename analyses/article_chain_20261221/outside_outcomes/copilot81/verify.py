"""Two reply chains in dotnet/runtime#137450. Stdlib only, read-only by default."""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
from urllib.request import Request, urlopen

PR = 137450
API = "https://api.github.com/repos/dotnet/runtime"
DISCUSSION = f"https://github.com/dotnet/runtime/pull/{PR}#discussion_r"
START = "2026-11-13T08:00:00Z"
END = "2026-11-13T10:00:00Z"
SOURCE = Path(__file__).with_name("evidence.json")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def time(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def public(path):
    req = Request(API + path, headers={"Accept": "application/vnd.github+json"})
    with urlopen(req, timeout=30) as resp:
        require('rel="next"' not in resp.headers.get("Link", ""), "Unexpected extra page")
        return json.load(resp)


def extract():
    # Keep only public links and metadata. No file diffs, usernames or logs in output.
    comments = public(f"/pulls/{PR}/comments?per_page=100")
    reviews = {r["id"]: r for r in public(f"/pulls/{PR}/reviews?per_page=100")}
    commits = {r["sha"]: r for r in public(f"/pulls/{PR}/commits?per_page=100")}
    events = public(f"/issues/{PR}/timeline?per_page=100")

    def reviewed(c):
        r = reviews[c["pull_request_review_id"]]
        require(r["user"]["id"] == c["user"]["id"], "Different reviewer")
        require(r["state"] == "COMMENTED", "Unexpected review status")
        return r

    window = [c for c in comments if START <= c["created_at"] < END]
    reqs = sorted((c for c in window if c["user"]["type"] == "User"
                   and c["author_association"] == "MEMBER"
                   and "@copilot" in c["body"].lower()), key=lambda c: c["created_at"])
    answers = sorted((c for c in window if c["user"]["type"] == "Bot"
                      and c["user"]["login"].lower() == "copilot" and c.get("in_reply_to_id")),
                     key=lambda c: c["created_at"])
    require(len(reqs) == len(answers) == 2, "Different selection of requests or answers")
    require(len({c["user"]["id"] for c in reqs}) == 1, "Different requesters")
    require(len({c["user"]["id"] for c in answers}) == 1, "Different agents")
    require(len({reviewed(c)["commit_id"] for c in reqs}) == 1, "Different input revisions")
    require(all(c["created_at"] == c["updated_at"] == reviewed(c)["submitted_at"]
                for c in reqs), "Request time changed")
    marks = [r for r in events if START <= (r.get("created_at") or "") < END
             and r["event"] in {"copilot_work_started", "copilot_work_finished"}]
    require(all(not r.get("commit_id") and r["actor"]["id"] == reqs[0]["user"]["id"]
                for r in marks), "Unexpected timeline attribution")
    replies = []
    for c in answers:
        r = reviewed(c)
        rev = r["commit_id"]
        require(commits[rev]["author"]["id"] == c["user"]["id"], "Publication author mismatch")
        replies.append(dict(url=DISCUSSION + str(c["id"]), reply_to=c["in_reply_to_id"],
                            review_id=r["id"], submitted=r["submitted_at"],
                            created=c["created_at"], updated=c["updated_at"], revision=rev))

    # Fixed retrospective selection. Do not select checks by success on a new sample.
    def check(i, app, name):
        c = public(f"/check-runs/{i}")
        require(c["app"]["slug"] == app and c["name"] == name, "Unexpected service")
        require(c["id"] == i and c["status"] == "completed", "Missing completed check")
        return dict(url=API + f"/check-runs/{i}", revision=c["head_sha"],
                    start=c["started_at"], end=c["completed_at"], outcome=c["conclusion"])

    return dict(request_role=reqs[0]["author_association"], reply_role=answers[0]["user"]["type"],
                original_revision=reviewed(reqs[0])["commit_id"],
                requests=[dict(id=c["id"], created=c["created_at"], url=c["html_url"])
                          for c in reqs], replies=replies,
                timeline=[dict(event=r["event"], at=r["created_at"], id=r["id"]) for r in marks],
                checkpoints=[check(i, "dotnet-policy-service", "license/cla")
                             for i in [131789600968, 131802100099]],
                next_agent=check(131790063356, "github-actions", "copilot"),
                build=check(131883772071, "azure-pipelines", "runtime"))


def link_time(reply):
    # At whole-second resolution use the latest timestamp of the response and its review.
    return max(time(reply[k]) for k in ("submitted", "created", "updated"))


def predict(data, cutoff, revision):
    """Use only the strict prefix. Resolve ties by keeping all candidates."""
    requests = [r for r in data["requests"] if time(r["created"]) < cutoff]
    visible = [r for r in data["replies"] if link_time(r) < cutoff]
    answered = {r["reply_to"] for r in visible}
    outstanding = [r for r in requests if r["id"] not in answered]
    direct = sorted({r["reply_to"] for r in visible if r["revision"] == revision})
    if direct:
        candidates = direct
    else:
        candidates = sorted(r["id"] for r in outstanding)
    def choose(pool, select):
        if not pool:
            return None
        stamp = select(r["created"] for r in pool)
        ids = [r["id"] for r in pool if r["created"] == stamp]
        return ids[0] if len(ids) == 1 else None

    return dict(last=choose(requests, max), last_open=choose(outstanding, max),
                first_open=choose(outstanding, min),
                direct=direct, candidates=candidates,
                pending=sorted(r["id"] for r in outstanding))


def evaluate(d):
    require(len(d["requests"]) == len(d["replies"]) == len(d["checkpoints"]) == 2, "Count")
    expected = {a["revision"]: a for a in d["replies"]}
    require(len(expected) == 2 and set(expected) == {c["revision"] for c in d["checkpoints"]},
            "Non-unique output binding")
    require({a["reply_to"] for a in d["replies"]} == {r["id"] for r in d["requests"]},
            "Unexpected reply keys")
    require([e["event"] for e in d["timeline"]] ==
            ["copilot_work_started", "copilot_work_finished"] * 2, "Timeline changed")
    require(all(time(a["created"]) < time(b["created"])
                for a, b in zip(d["requests"], d["requests"][1:])), "Unordered requests")
    result = []
    for i, check in enumerate(d["checkpoints"]):
        rev, end = check["revision"], time(check["end"])
        # First one-second grid point strictly following the service timestamp.
        t = end + timedelta(seconds=1)
        pred = predict(d, t, rev)
        # Compare with retrospective truth only after prediction.
        linked = expected[rev]
        truth = linked["reply_to"]
        without_future = {**d, "replies": [a for a in d["replies"] if link_time(a) < t]}
        require(pred == predict(without_future, t, rev), "Dependence on future links")
        visible_time = link_time(linked)
        require(rev not in {a["revision"] for a in d["replies"] if link_time(a) < t},
                "Reply already visible")
        require(not predict(d, visible_time, rev)["direct"], "Equal timestamp leaked")
        require(predict(d, visible_time + timedelta(seconds=1), rev)["direct"] == [truth],
                "Missing link after a full timestamp step")
        start, stop = [time(e["at"]) for e in d["timeline"][2*i:2*i+2]]
        require(start < end < t < visible_time < stop, "Different time ordering")
        require(predict(d, stop, rev)["direct"] == [truth], "No reply at end marker")
        # Start has no request ID. This is a retrospective check of chronological order only.
        preceding = predict(d, start, None)["last"]
        result.append(dict(prediction=pred, reply_to=truth, last_at_start=preceding,
                           decision_utc=t.isoformat(), direct_at_end=predict(d, stop, rev)["direct"],
                           delay_to_created_s=int((time(linked["created"]) - end).total_seconds()),
                           delay_to_last_stamp_s=int((visible_time - end).total_seconds()),
                           lead_to_end_s=int((stop - visible_time).total_seconds())))
    require(d["next_agent"]["revision"] == d["checkpoints"][0]["revision"]
            and d["build"]["revision"] == d["checkpoints"][1]["revision"], "Unexpected SHA")
    counts = {k: sum(row["prediction"][k] == row["reply_to"] for row in result)
              for k in ("last", "last_open", "first_open")}
    counts["last_at_start"] = sum(row["last_at_start"] == row["reply_to"] for row in result)
    rules = {name: [[row["prediction"][name]] if row["prediction"][name] is not None
                    else [] for row in result] for name in ("last", "last_open", "first_open")}
    for name in ("pending", "direct"):
        rules[name] = [row["prediction"][name] for row in result]
    scores = {}
    for name, picks in rules.items():
        good = sum(ids == [row["reply_to"]] for ids, row in zip(picks, result))
        undecided = sum(len(ids) != 1 for ids in picks)
        scores[name] = [good, len(result) - good - undecided, undecided]
    return dict(cases=result, correct=counts, correct_wrong_unresolved=scores, direct_before=sum(
        bool(row["prediction"]["direct"]) for row in result),
        agent_to_build_end_s=int((time(d["build"]["end"]) - time(d["next_agent"]["end"])).total_seconds()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--online", action="store_true", help="Compare GitHub metadata to local snapshot")
    args = parser.parse_args()
    saved = json.loads(SOURCE.read_text(encoding="utf-8"))
    if args.online:
        require(extract() == saved, "Source metadata changed, check the snapshot manually")
    print(json.dumps(evaluate(saved), indent=2))


if __name__ == "__main__":
    main()
