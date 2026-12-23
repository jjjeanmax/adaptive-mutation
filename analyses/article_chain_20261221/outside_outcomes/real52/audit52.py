"""Link selected public releases to production attempts, never infer agent intent."""

from collections import Counter
from datetime import datetime
import json
from pathlib import Path


def load():
    return json.loads(Path(__file__).with_name("events.json").read_text(encoding="utf-8"))


def require(condition):
    if not condition:
        raise ValueError("unmatched or inconsistent public record")


def index(rows):
    out = {}
    for key, *rest in rows:
        require(key not in out)
        out[key] = rest
    return out


def instant(ts):
    require(ts.endswith("Z"))
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def audit(data):
    marker = data["policy"]
    require(marker["event"] == "push" and marker["branch"] == "main")
    seen = instant(marker["created"])
    revisions = index(data["revisions"])
    pulls = index(data["pulls"])
    runs = index(data["runs"])
    jobs = index([[j, r, *v] for r, j, *v in data["jobs"]])
    deploy = index(data["deployments"])
    updates = index([[s, d, *v] for d, s, *v in data["statuses"]])
    require(len(deploy) == len(runs) == 6 and len(jobs) == 2 * len(runs))
    require({v[0] for v in updates.values()} == set(deploy))
    result = []
    used = set()
    for did, (sha, created_at) in deploy.items():
        statuses = sorted((instant(t), state, r, j)
                          for d, r, j, t, state in updates.values() if d == did)
        require(len(statuses) in (2, 3))
        start, end = statuses[:2]
        require(start[1] == "in_progress" and end[1] in ("failure", "success"))
        require(len(statuses) == 2 or (end[1] == "success" and
                statuses[2][1] == "inactive" and statuses[2][0] > end[0]))
        require(all(row[2:] == start[2:] for row in statuses))
        rid, jid = start[2:]
        require(rid in runs and jid in jobs and rid not in used)
        used.add(rid)
        revision, event, registered = runs[rid]
        require(sha == revision and sha in revisions)
        candidates = [job for job, (r, kind, *_) in jobs.items()
                      if r == rid and kind == "publish"]
        require(len(candidates) == 1)
        _, _, public_start, public_end, publication = jobs[candidates[0]]
        r, kind, deploy_start, deploy_end, outcome = jobs[jid]
        require(r == rid and kind == "deploy" and outcome == end[1])
        require(instant(registered) <= instant(public_start) <= instant(public_end)
                <= instant(created_at) <= instant(deploy_start) <= start[0]
                <= instant(deploy_end) <= end[0])
        earlier = [(instant(t), n, ref) for n, (t, ref) in pulls.items()
                   if instant(t) < instant(registered)]
        exact = [n for _, n, ref in earlier if ref == sha]
        require(len(exact) == 1 and event in ("push", "workflow_dispatch"))
        candidates = sum(ref == sha for ref, *_ in runs.values())
        result.append(dict(run=rid, event=event, exact=exact[0],
                           latest=max(earlier)[1] if event == "push" else None,
                           same_revision_runs=candidates,
                           pause=seen < instant(registered) and
                           revisions[sha] == [marker["blob"]],
                           published=publication, status=outcome,
                           seconds_after_job=int((end[0] - instant(deploy_end)).total_seconds())))
    return sorted(result, key=lambda x: x["run"])


if __name__ == "__main__":
    rows = audit(load())
    for item in rows:
        print(json.dumps(item))
    print(Counter((r["pause"], r["published"], r["status"]) for r in rows))
