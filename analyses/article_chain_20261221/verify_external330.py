"""Recheck seven GitHub Actions alerts. No credentials, diffs, log bodies or artifacts."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from time import sleep
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API = "https://api.github.com/repos/github/gh-aw/"
WEB = "https://github.com/github/gh-aw/"
ALERTS = API + "issues/80253/comments?per_page=100"
ARCHIVE = "https://play.clickhouse.com/"
DAY = "2026-11-23"
FILE = Path(__file__).with_name("external330.json")
FLAG = "<!-- gh-aw-threat-detected -->"
CASES = {45122505357: 80291, 45178729252: 80338, 45232074370: 80479, 45243940261: 79612,
         45261608461: 80516, 45274251230: 80553, 45282934507: 80563}


def require(condition, label):
    if not condition:
        raise ValueError(f"Check public data or schema: {label}")


def request(url):
    sleep(0.7)
    with urlopen(Request(url, headers={"User-Agent": "Lab02-public-clock-audit/1.0"}),
                 timeout=40) as response:
        return response.read()


def get(path):
    return json.loads(request(API + path))


def run_ids(row):
    return sorted({int(x) for x in re.findall(
        r"https://github\.com/github/gh-aw/actions/runs/([0-9]+)", row.get("body") or "", re.I)})


def interval(jobs, job, step):
    row, = [j for j in jobs if j["name"] == job]
    if row["conclusion"] == "skipped" and not row["steps"]:
        return None
    item, = [s for s in row["steps"] if s["name"] == step]
    require(item["conclusion"] == "success" and item["started_at"] <= item["completed_at"], step)
    return [item["started_at"], item["completed_at"]]


def load_jobs(run, sha):
    result = get(f"actions/runs/{run}/attempts/1/jobs?per_page=100")
    jobs = result["jobs"]
    require(len(jobs) == result["total_count"] and all(
        j["run_id"] == run and j["run_attempt"] == 1 and j["head_sha"] == sha for j in jobs
    ), "attempt/revision")
    return jobs


def github():
    page = get(ALERTS.removeprefix(API))
    require(len(page) == 100 and page[-1]["created_at"] >= "2026-11-24", "alert page")
    selected = [a for a in page if a["created_at"].startswith(DAY)
                and a["body"].startswith("### PR Code Quality Reviewer")]
    require(sorted(run_ids(x) for x in selected) == sorted([k] for k in CASES), "alert keys")
    output = []
    for alert in selected:
        run, = run_ids(alert)
        require(alert["user"]["type"] == "Bot" and alert["created_at"] == alert["updated_at"]
                and "**Outcome:** `threat_finding`" in alert["body"], "alert")
        meta = get(f"actions/runs/{run}")
        require(meta["id"] == run and meta["run_attempt"] == 1 and meta["workflow_id"] == 272352638
                and meta["event"] == "pull_request", "workflow")
        sha = meta["head_sha"]
        require(re.fullmatch("[0-9a-f]{40}", sha), "revision")
        pr, = get(f"commits/{sha}/pulls")
        number = pr["number"]
        require(number == CASES[run], "PR association")
        timeline = get(f"issues/{number}/timeline?per_page=100")
        require(len(timeline) < 100, "timeline pagination")
        jobs = load_jobs(run, sha)
        case = {
            "pr": number, "run": run, "revision": sha, "result": meta["conclusion"],
            "alert": {"id": alert["id"], "created": alert["created_at"]},
            "agent": interval(jobs, "agent", "Execute GitHub Copilot CLI"),
            "detection": interval(jobs, "detection", "Execute threat detection with AWF"),
            "publish": interval(jobs, "safe_outputs", "Process Safe Outputs"),
            "comments": [], "reviews": []
        }
        for item in timeline:
            if item["event"] not in ("commented", "reviewed") or (item.get("user") or {}).get("type") != "Bot":
                continue
            linked = run_ids(item)
            marker = FLAG in (item.get("body") or "")
            if item["event"] == "commented" and linked == [run]:
                case["comments"].append(dict(id=item["id"], created=item["created_at"],
                                             updated=item["updated_at"], marker=marker))
            if (item["event"] == "reviewed" and item.get("submitted_at")
                    and item.get("commit_id") == sha and len(linked) == 1):
                other, = linked
                window = case["publish"] if other == run else interval(
                    load_jobs(other, sha), "safe_outputs", "Process Safe Outputs")
                case["reviews"].append(dict(id=item["id"], submitted=item["submitted_at"],
                                            run=other, marker=marker, publish=window,
                                            in_tracker=any(other in run_ids(x) for x in page)))
        case["comments"].sort(key=lambda c: (c["created"], c["id"]))
        case["reviews"].sort(key=lambda r: (r["submitted"], r["id"]))
        output.append(case)
    return sorted(output, key=lambda a: a["run"])


# GH Archive is a separate capture of GitHub events, not an independent source of intent.
SQL = """SELECT number, toUnixTimestamp(created_at) AS utc, comment_id,review_id,
position(body, 'gh-aw-threat-detected')>0 AS flagged, extract(body,'github.com/github/gh-aw/actions/runs/([0-9]+)') AS ref_run
FROM github_events
WHERE repo_name='github/gh-aw' AND created_at >= '2026-11-23' AND created_at < '2026-11-24'
AND number IN (80291,80338,80479,79612,80516,80553,80563) AND event_type IN ('IssueCommentEvent','PullRequestReviewEvent') AND action='created'
AND ref_run IN ('45122505357','45178729252','45232074370','45243940261','45261608461','45274251230','45282934507')
ORDER BY created_at FORMAT JSONEachRow"""
INDEX_URL = ARCHIVE + "?" + urlencode({"user": "play", "query": SQL})


def events():
    data = [json.loads(row) for row in request(INDEX_URL).splitlines() if row.strip()]
    return sorted(data, key=lambda r: (r["utc"], r["number"], r["comment_id"], r["review_id"]))


def gap(a, b):
    return int((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds())


def audit(cases, archived):
    require([c["run"] for c in cases] == sorted(CASES), "selected cases")
    require(all(CASES[int(e["ref_run"])] == e["number"] and e["flagged"] in (0, 1)
                for e in archived), "archived PR or marker")
    records = []
    for case in cases:
        rid, pr, alarm = case["run"], case["pr"], case["alert"]
        require(pr == CASES[rid], "run to PR")
        subset = [e for e in archived if int(e["ref_run"]) == rid and e["number"] == pr]
        comments = sorted(case["comments"], key=lambda x: (x["created"], x["id"]))
        first = comments[0]

        def archived_flag(c):
            candidates = [e for e in subset if e["comment_id"] == c["id"]]
            if not candidates:
                return None
            event, = candidates
            require(event["utc"] == int(datetime.fromisoformat(c["created"]).timestamp()), "creation time")
            return bool(event["flagged"])

        agent, detect, publish = case["agent"], case["detection"], case["publish"]
        require(agent and detect and agent[1] <= detect[0] and (not publish or detect[1] <= publish[0]),
                "step order")
        direct = []
        for review in case["reviews"]:
            window = review["publish"]
            require(window and window[0] <= review["submitted"] <= window[1], "review outside run step")
            if review["run"] == rid:
                require(window == publish and review["in_tracker"], "review to output")
                direct.append(review)
        require(len(direct) <= 1, "multiple reviews")
        outcome = direct[0]["submitted"] if direct else None
        # A later edit cannot be backdated. Even an unedited timestamp has only second precision.
        notices = [x for x in comments if x["marker"] and x["created"] == x["updated"]]
        early = [x for x in notices if outcome and x["created"] < outcome]
        when = early[0]["created"] if early else None
        initial_flag = archived_flag(first)
        urls = {
            "workflow": API + f"actions/runs/{rid}",
            "attempt": API + f"actions/runs/{rid}/attempts/1/jobs?per_page=100",
            "association": API + f"commits/{case['revision']}/pulls",
            "timeline": API + f"issues/{pr}/timeline?per_page=100",
            "tracker": WEB + f"issues/80253#issuecomment-{alarm['id']}",
            "other_attempts": [API + f"actions/runs/{r['run']}/attempts/1/jobs?per_page=100"
                               for r in case["reviews"] if r["run"] != rid]
        }
        records.append(dict(
            pr=pr, sources=urls,
            archived_run_link_before_agent=initial_flag is not None and first["created"] < agent[0],
            initial_link_lead_s=gap(first["created"], agent[0]) if initial_flag is not None else None,
            marker_on_first_comment_at_creation=initial_flag,
            marker_added_later=initial_flag is False and first["marker"] and first["created"] < first["updated"],
            unedited_alert_before_output_step=(any(c["created"] < publish[0] for c in notices)
                                                if publish else None),
            verified_review=bool(direct), other_reviews=len(case["reviews"]) - len(direct),
            detection_to_review_s=gap(detect[1], outcome) if outcome else None,
            comment_before_review_s=gap(when, outcome) if when else None,
            comment_in_output_step=publish[0] <= when <= publish[1] if when else None,
            archive_confirms_early_marker=archived_flag(early[0]) if early else None,
            review_to_tracker_s=gap(outcome, alarm["created"]) if outcome else None,
        ))
    stats = {key: sum(r[key] is True for r in records) for key in (
        "archived_run_link_before_agent", "marker_on_first_comment_at_creation",
        "marker_added_later", "unedited_alert_before_output_step", "verified_review",
        "comment_in_output_step", "archive_confirms_early_marker")}
    stats.update(selected_runs=len(records), output_steps=sum(c["publish"] is not None for c in cases),
                 other_reviews=sum(r["other_reviews"] for r in records),
                 early_comments=sum((r["comment_before_review_s"] or 0) > 0 for r in records))
    return dict(sources={"alerts": ALERTS, "archive_query": INDEX_URL}, cases=cases, archive=archived,
                checks=records, totals=stats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="Compare the archive to live public APIs")
    args = parser.parse_args()
    saved = json.loads(FILE.read_text(encoding="utf-8"))
    report = audit(saved["cases"], saved["archive"])
    require(report == saved, "saved comparison")
    if args.online:
        require(audit(github(), events()) == report, "source changed since 2026-12-29")
    print(json.dumps(report["totals"], sort_keys=True))


if __name__ == "__main__":
    main()
