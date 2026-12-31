"""Independent time-order checks. --live reads GitHub Activity and jobs only.

Offline rows below are projections of those responses, not another observation.
Run creation clocks are fixed inputs, independent of job and step start times.
"""
import argparse
from datetime import datetime, timedelta
import json
from pathlib import Path
import sys
from urllib.request import build_opener, HTTPRedirectHandler

HERE = Path(__file__).resolve().parent
OLD, NEW = 47757396391, 48212881445
CREATED = ("2026-12-07T05:35:19Z", "2026-12-09T02:24:56Z")
ASYNC = "ff010ef38e1be1ffc4112c8903f43637ecbf4041"
# UTC, kind, before/after abbreviations for checking continuity of the projection.
MASTER = """07T05:35:16 push d2e3fbcb 546cd328
08T23:48:08 push 546cd328 e94c2c64
08T23:53:54 push e94c2c64 5b4d9d9f
09T00:00:14 push 5b4d9d9f 9ca1717b
09T00:13:24 push 9ca1717b abc4904e
09T00:27:47 push abc4904e 0b4814a2
09T02:24:54 force_push 0b4814a2 546cd328
09T02:28:25 pr_merge 546cd328 4d655913"""
OTHER = [("2026-07-11T04:08:29Z", "master", "pr_merge", "97161a53"),
         ("2026-07-14T05:46:04Z", "next", "force_push", "14da44f7")]
SECOND = ("2026-12-09T02:24:57Z", "2026-12-09T02:37:43Z",
          "2026-12-09T02:38:04Z", "failure")


def check(ok):
    if not ok:
        raise ValueError("inconsistent or incomplete metadata")


def archived():
    def saved(n):
        return json.loads((HERE / f"external{n}.json").read_bytes())

    refs = saved(366)
    for version, row in saved(306)["rows"].items():
        attempt = row["attempts"][0]
        step, pr = attempt["publish"]["step"], row["request"]
        start = step["started_at"]
        merge = bool(pr["merged_at"] and pr["merged_at"] < start
                     and pr["merge_commit_sha"] == attempt["head_sha"])
        check(attempt["run_attempt"] == 1 and attempt["run_started_at"] < start)
        if version == "0.18.2":
            check(merge and step["conclusion"] == "failure")
        else:
            check(refs["zotero/" + version] == dict(start=start, linked_exact_prior=merge))
    for row in saved(351)["records"]:
        key = "pyxcp/" + row["version_candidate"]
        if key in refs:
            ref = refs[key]
            check((row["run"], row["start"]) == (ref["run"], ref["start"]))
            check(row["queued"] < row["start"] and all(
                item and item["run"] == row["run"] and item["attempt"] == 1
                and row["start"] < item["integrated"] < row["end"]
                for item in row["provenance"].values()))
    first = refs["pyxcp/0.31.0"]
    check(first["run"] == OLD and first["revision"].startswith("546cd328"))
    return first["revision"], first["start"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def live(revision, expected):
    sys.path.insert(0, str(HERE))
    from external351 import REPO  # repository name only

    def read(path):
        url = "https://api.github.com/repos/" + path
        with build_opener(NoRedirect()).open(url, timeout=15) as result:
            return json.load(result)

    def history(repo, branch):
        path = repo + "/activity?ref=refs%2Fheads%2F" + branch + "&time_period=year&per_page=100"
        events = read(path)
        check(all(r["ref"] == "refs/heads/" + branch for r in events))
        return sorted(events, key=lambda r: r["timestamp"])

    rows = [r for r in history(REPO, "master")
            if "2026-12-06" <= r["timestamp"] < SECOND[1]]
    check(rows[0]["timestamp"] < expected[0][0])
    rows = [r for r in rows if r["timestamp"] >= expected[0][0]]
    check(all(a["after"] == b["before"] for a, b in zip(rows, rows[1:])))
    check([r["timestamp"] for r in rows if r["after"] == revision]
          == [expected[0][0], expected[-2][0]])
    check([(r["timestamp"], r["activity_type"], r["before"][:8], r["after"][:8])
           for r in rows] == expected)
    other = [(r["timestamp"], branch, r["activity_type"], r["before"][:8])
             for branch in ("master", "next") for r in history("asyncapi/generator", branch)
             if "2026-07-10" <= r["timestamp"] < "2026-07-15" and r["after"] == ASYNC]
    check(other == OTHER)
    data = read(REPO + f"/actions/runs/{NEW}/attempts/1/jobs")
    jobs = data["jobs"]
    check(data["total_count"] == len(jobs))
    job, = [j for j in jobs if j["name"] == "upload_pypi"]
    check((job["run_id"], job["run_attempt"], job["head_branch"], job["head_sha"])
          == (NEW, 1, "master", revision))
    step, = [s for s in job["steps"] if s["number"] == 3]
    check((min(j["created_at"] for j in jobs), step["started_at"],
           step["completed_at"], step["conclusion"]) == SECOND)


def verify(refresh):
    revision, first = archived()
    events = [("2026-12-" + t + "Z", kind, old, new)
              for t, kind, old, new in map(str.split, MASTER.splitlines())]
    if refresh:
        live(revision, events)
    check(all(a[0] < b[0] and a[3] == b[2] for a, b in zip(events, events[1:])))
    for run, created, start in zip((OLD, NEW), CREATED, (first, SECOND[1])):
        before = [e for e in events if e[0] < created]
        candidates = [e for e in before if e[3] == revision[:8]]
        check(candidates[-1] == before[-1] and created < start)
        check(len(candidates) == (1 if run == OLD else 2))
        at_step = max(e for e in events if e[0] < start)
        check((at_step[3] == revision[:8]) == (run == OLD))
        print(run, "prior arrivals", len(candidates), "latest at creation", before[-1][1],
              "head at step", at_step[3], "trigger ID unavailable")
        for boundary in (created, start):
            gaps = [datetime.fromisoformat(boundary) - datetime.fromisoformat(e[0])
                    for e in candidates]
            print(boundary, "prior arrivals at delays 0/1/10/60",
                  [sum(g > timedelta(seconds=d) for g in gaps) for d in (0, 1, 10, 60)])
    check(OTHER[0][0] < OTHER[1][0] and OTHER[0][1] != OTHER[1][1])
    print("AsyncAPI", ASYNC[:8], "prior merge anywhere", OTHER[0][2] == "pr_merge",
          "arrival on next", OTHER[1][2], "publication not inferred")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    verify(parser.parse_args().live)
