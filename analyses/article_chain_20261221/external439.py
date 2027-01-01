"""Check public lifecycle timestamps of the 0chain incident (Dec 2026).

Offline verification works from the small event table in external439.json.
--check-sources compares it with public GitHub REST metadata. No file
contents, patches, outputs, artifacts or job logs are opened or retained.
"""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import sys
from urllib.request import urlopen


OUT = Path(__file__).with_suffix(".json")
CASE = "s3-migration"
OTHER = "system_test"
DAYS = {CASE: {21: (154, 155, 156), 26: (157,)}, OTHER: {22: (1172,)}}


def need(ok):
    if not ok:
        raise ValueError("Check published records or assumptions")


def seconds(a, b):
    return int((datetime.fromisoformat(a) - datetime.fromisoformat(b)).total_seconds())


def get(repo, suffix):
    url = f"https://api.github.com/repos/0chain/{repo}/{suffix}"
    with urlopen(url, timeout=16) as response:
        need(response.geturl() == url and response.headers.get("Link") is None)
        return json.load(response)


def query():
    rows = []
    for repo, dates in DAYS.items():
        # Restrict to the week in question, then use full hashes for equality.
        pulls = {i: get(repo, f"pulls/{i}") for numbers in dates.values() for i in numbers}
        for day, numbers in dates.items():
            runs = get(repo, f"actions/runs?created=2026-12-{day}&per_page=100")
            need(runs["total_count"] == len(runs["workflow_runs"]))
            for number in numbers:
                pr = pulls[number]
                need(pr["number"] == number and pr["closed_at"] and not pr["merged_at"])
                need(pr["created_at"].startswith(f"2026-12-{day}"))
                work = [w for w in runs["workflow_runs"] if w["event"] == "pull_request"
                        and w["head_sha"] == pr["head"]["sha"]]
                need(len(work) == (1 if repo == OTHER else 2))
                need(len({w["workflow_id"] for w in work}) == len(work))
                for w in sorted(work, key=lambda x:x["id"]):
                    need(w["run_attempt"] == 1 and w["status"] == "completed")
                    jobs = get(repo, f"actions/runs/{w['id']}/jobs?filter=all")
                    need(jobs["total_count"] == len(jobs["jobs"]))
                    detail = []
                    for j in sorted(jobs["jobs"], key=lambda x:x["id"]):
                        need(j["run_id"] == w["id"] and j["head_sha"] == w["head_sha"])
                        steps = j.get("steps") or []
                        cancelled = [s for s in steps if s["conclusion"] == "cancelled"]
                        need(len(cancelled) <= 1)
                        detail.append(dict(
                            job=j["id"], start=j["started_at"], end=j["completed_at"],
                            status=j["conclusion"], steps=len(steps),
                            successful=sum(s["conclusion"]=="success" for s in steps),
                            cancelled_step_end=cancelled[0]["completed_at"] if cancelled else None,
                        ))
                    rows.append(dict(repo=repo, pr=number, opened=pr["created_at"],
                                     closed=pr["closed_at"], run=w["id"],
                                     start=w["run_started_at"], status=w["conclusion"],
                                     jobs=detail))
    issue = get(CASE, "issues/158")
    return dict(rows=rows, advisory=issue["created_at"])


def measure(table):
    rows = table["rows"]
    need(len({r["run"] for r in rows}) == len(rows) == 9)
    need(Counter(r["pr"] for r in rows) == {154:2,155:2,156:2,157:2,1172:1})
    pairs = []
    parallel = []
    with_steps = []
    upper = 0
    wide_upper = 0
    wide_n = 0
    for i in (154,155,156):
        same = [r for r in rows if r["pr"]==i]
        need(len({(r["repo"], r["start"], r["opened"], r["closed"]) for r in same})==1)
        need({len(r["jobs"]) for r in same} == {1,2})
        single, double = sorted(same, key=lambda r:len(r["jobs"]))
        need(single["repo"] == CASE and double["status"]=="cancelled")
        active, empty = sorted(double["jobs"], key=lambda j:j["steps"], reverse=True)
        need(active["successful"]>0 and active["cancelled_step_end"] and empty["steps"]==0)
        x = single["jobs"][0]
        need(x["status"]==single["status"])
        # A recorded job interval crossing the PR closing time. Do not infer
        # physical work from this flag. Only strictly positive intervals count.
        labels, separated = [], []
        for r in same:
            dated = [z for z in r["jobs"] if z["start"] < z["end"]]
            need(len(dated)==1 and dated[0]["start"]<r["closed"])
            gap = seconds(dated[0]["end"], r["closed"])
            labels.append(gap>0)
            separated.append(min(abs(gap),seconds(r["closed"],dated[0]["start"]))>1)
        need(sorted(labels)==[False,True])
        best = max(Counter(labels).values())
        upper += best
        if all(separated):
            wide_n += len(labels)
            wide_upper += best
        parallel.append(dict(
            pr=i, single_job_steps=x["steps"], cancelled_step_vs_close_s=seconds(
                active["cancelled_step_end"], double["closed"]),
            cancelled_job_vs_close_s=seconds(active["end"], double["closed"]),
            no_step_duration_s=seconds(empty["end"], empty["start"]),
        ))
        if single["status"]=="success":
            need(x["steps"] == x["successful"] == 3)
            need(active["start"] < x["start"] < x["end"] < single["closed"] < active["end"])
            pairs.append(i)
        with_steps.extend(j for r in same for j in r["jobs"] if j["steps"])
    need(pairs == [155,156] and len(with_steps) == 5)
    need((upper,wide_upper,wide_n)==(3,2,4))
    without = []
    for i in (1172,157):
        idle = [r for r in rows if r["pr"]==i]
        need(all(r["start"] and r["status"]=="failure" and not r["jobs"] for r in idle))
        need(len({(r["start"],r["opened"],r["closed"]) for r in idle})==1)
        r = idle[0]
        without.append(dict(pr=i, runs=len(idle), open_to_close_s=seconds(r["closed"],r["opened"]),
                            run_to_close_s=seconds(r["closed"],r["start"])))
    need(r["repo"]==CASE and r["start"] < table["advisory"] < r["closed"])
    return dict(
        paired_prs=len(parallel), different_run_outcomes=pairs, timing=parallel,
        stepped_jobs=len(with_steps),
        same_record_bound=dict(max_correct=upper,total=len(parallel)*2,
                               both_over_one_second=dict(max_correct=wide_upper,total=wide_n)),
        closed_before_last_job=sum(z["cancelled_job_vs_close_s"]>0 for z in parallel),
        closed_before_cancelled_step_end=sum(z["cancelled_step_vs_close_s"]>0 for z in parallel),
        without_jobs=without, public_notice_to_close_s=seconds(r["closed"],table["advisory"]),
        run_to_public_notice_s=seconds(table["advisory"],r["start"]),
    )


if __name__ == "__main__":
    need(sys.argv[1:] in (["--write"],["--verify"],["--check-sources"]))
    if sys.argv[1] == "--write":
        metadata = query()
        result = measure(metadata)
        with OUT.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(dict(metadata=metadata,result=result),f,indent=2,sort_keys=True)
            f.write("\n")
    data = json.loads(OUT.read_bytes())
    if sys.argv[1] == "--check-sources":
        need(query()==data["metadata"])
    need(measure(data["metadata"])==data["result"])
    print(data["result"])
