"""Reconcile two public GitHub workflow cases. Read only, no local data files."""
import argparse
from datetime import datetime
from hashlib import sha256
import json
import re
from urllib.request import Request, urlopen


ROOT = "https://api.github.com/repos/github/gh-aw/"
PAIRS = ((61044, 61079), (61543, 61568))
PIN = "3068e16958e6af29f3d5144dca3e83f6a1438df319c4772ff68e4d0e0e8ba6d1"


def require(ok, field):
    if not ok:
        raise ValueError(field)


def get(path):
    req = Request(ROOT + path, headers={"User-Agent": "public-history-research"})
    with urlopen(req, timeout=30) as reply:
        require(reply.status == 200 and reply.geturl() == ROOT + path, "source")
        return json.load(reply)


def stamp(text):
    require(text.endswith("Z"), "UTC")
    return datetime.fromisoformat(text)


def run(ref, workflow):
    log = get("actions/runs/" + ref)
    require((str(log["id"]), log["name"], log["run_attempt"], log["conclusion"]) ==
            (ref, workflow, 1, "success"), "workflow")
    return log["run_started_at"]


def agent(body, workflow, engine):
    marker = re.search(r"gh-aw-agentic-workflow: ([^,]+),.{0,150}?engine: (\w+).{0,80}?id: (\d+),",
                       body)
    require(marker and marker.groups()[:2] == (workflow, engine), "agent record")
    ref = marker[3]
    require("github/gh-aw/actions/runs/" + ref in body, "run reference")
    return ref, run(ref, workflow)


def observe(issue, change):
    ticket = get(f"issues/{issue}")
    pull = get(f"pulls/{change}")
    require((ticket["number"], ticket["state"], ticket["state_reason"]) ==
            (issue, "closed", "not_planned"), "issue")
    require((pull["number"], pull["merged"], pull["base"]["ref"], pull["merged_by"]["type"]) ==
            (change, True, "main", "User"), "merge")
    require(ticket["user"]["type"] == pull["user"]["type"] == "Bot" and
            ticket["user"]["id"] == pull["user"]["id"], "shared account")
    require(re.findall(r"#(\d+)", pull["body"]) == [str(issue)], "unique issue reference")
    ref1, start1 = agent(ticket["body"], "ESLint Refiner", "claude")
    ref2, start2 = agent(pull["body"], "ESLint Miner", "copilot")
    # Check that the modified rule is the one named in the issue, plus its test.
    paths = {f["filename"] for f in get(f"pulls/{change}/files")}
    code, = [p for p in paths if not p.endswith(".test.ts")]
    require(pull["changed_files"] == len(paths) == 2 and code in ticket["body"]
            and code.endswith(".ts") and code[:-3] + ".test.ts" in paths, "changed objects")
    expires, = re.findall(r"gh-aw-expires: (\S+)", ticket["body"])
    notice, = [c for c in get(f"issues/{issue}/comments")
               if "automatically closed" in c["body"] and expires in c["body"]]
    require(notice["user"]["type"] == "Bot" and
            notice["user"]["id"] == ticket["closed_by"]["id"], "closure")
    ref3, = re.findall(r"github/gh-aw/actions/runs/(\d+)", notice["body"])
    start3 = run(ref3, "Agentic Maintenance")
    require(len({ref1, ref2, ref3}) == 3, "distinct runs")
    times = (start1, ticket["created_at"], start2, pull["created_at"], pull["merged_at"],
             expires, start3, notice["created_at"], ticket["closed_at"])
    ts = list(map(stamp, times))
    require(all(a < b for a, b in zip(ts[:7], ts[1:8])) and ts[7] <= ts[8], "order")
    def diff(end, start):
        return round((ts[end] - ts[start]).total_seconds() * 1000)

    return (issue, change, ref1, ref2, ref3, times, pull["merge_commit_sha"]), {
        "issue_to_merge_ms": diff(4, 1),
        "merge_to_close_ms": diff(8, 4),
        "expiry_to_close_ms": diff(8, 5),
        "comment_to_close_ms": diff(8, 7),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", required=True)
    parser.parse_args()
    projection, spans = zip(*(observe(*p) for p in PAIRS))
    digest = sha256(json.dumps(projection, separators=(",", ":")).encode()).hexdigest()
    require(digest == PIN, "source projection changed")
    bounds = {
        key: [min(row[key] for row in spans), max(row[key] for row in spans)]
        for key in spans[0]}
    require(bounds == {"issue_to_merge_ms": [23770000, 34590000],
                       "merge_to_close_ms": [574716000, 585621000],
                       "expiry_to_close_ms": [4506074, 4590697],
                       "comment_to_close_ms": [0, 1000]}, "differences")
    print(json.dumps({"pairs": len(spans), "digest": digest, "bounds_ms": bounds}, sort_keys=True))


if __name__ == "__main__":
    main()
