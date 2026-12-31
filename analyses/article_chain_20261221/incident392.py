"""Passive matching. No commit contents, diffs, logs, or requester data on disk."""
from collections import Counter
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import incident384 as base
from incident384 import REPO, CASES, WORKFLOW, seconds

BEGIN = "2026-11-15T00:00:00Z"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def gh(path):
    req = Request("https://api.github.com/repos/"+REPO+"/"+path,
                  headers={"Accept":"application/vnd.github+json",
                           "User-Agent":"Lab02-metadata-only"})
    with urlopen(req, timeout=30) as f:
        blob = f.read(12_000_001)
        require(len(blob) < 12_000_001, "oversize response")
        return json.loads(blob)


def cohort():
    x = gh(f"actions/workflows/{WORKFLOW}/runs?created=2026-11-15..2026-12-09&per_page=100")
    runs = {r["id"]:r for r in x["workflow_runs"]}
    original = base.gh
    try:
        # Supply this exact response to the frozen registration routine.
        base.gh = lambda path:x
        pred, created = base.registration()
    finally:
        base.gh = original
    bg = [i for i in pred if "2026-11-25" <= created[i] < "2026-12-08T22:00:00Z"]
    sub = [i for kind in ("push", "pull_request")
           for i in [i for i in bg if pred[i].kind == kind][-10:]]
    prior = json.loads((HERE/"results384.json").read_text("utf8"))
    for name, ids in (("creation", bg), ("same_step",sub)):
        cmp = base.compare(CASES, ids, pred)
        require(json.loads(json.dumps(cmp)) == prior[name], "cohort changed")
    cases = {r["run"]:seconds(created[r["run"]])+r["created_to_step"]
             for r in prior["cases"]}
    return runs, pred, bg, sub, cases


def merges():
    all_pr = []
    for p in range(1,6):
        group = gh(f"pulls?state=all&sort=created&direction=desc&per_page=100&page={p}")
        all_pr.extend(group)
        if len(group) < 100 or group[-1]["created_at"] < BEGIN:
            break
    require(all(a["created_at"] >= b["created_at"] for a,b in zip(all_pr,all_pr[1:])),
            "unexpected order")
    require(len({x["number"] for x in all_pr})==len(all_pr),"unstable pagination")
    return p, [r for r in all_pr if r["created_at"] >= BEGIN], (
        len(group)<100 or group[-1]["created_at"] < BEGIN)


def compatible(run, prs):
    return [p for p in prs if p["merged_at"] and
            p["base"]["repo"]["id"] == run["repository"]["id"] and
            p["base"]["ref"] == run["head_branch"] and
            p["merge_commit_sha"] == run["head_sha"]]


def reviews(p):
    rows = gh(f"pulls/{p['number']}/reviews?per_page=100")
    if len(rows) >= 100:
        return None, None
    other = {}
    seen = False
    for v in rows:
        if not v.get("submitted_at") or v["submitted_at"] >= p["merged_at"]:
            continue
        if not v.get("user") or not p.get("user"):
            return None, None
        uid = v["user"]["id"]
        if uid == p["user"]["id"] or v["state"] not in (
                "APPROVED","CHANGES_REQUESTED","DISMISSED"):
            continue
        positive = v["state"]=="APPROVED" and v.get("commit_id")==p["head"]["sha"]
        seen |= positive
        stamp = v["submitted_at"]
        if uid not in other or stamp > other[uid][0]:
            other[uid] = stamp, positive
        elif stamp == other[uid][0]:
            other[uid] = stamp, other[uid][1] and positive
    return seen, any(v for _, v in other.values())


def table(ids, pred, inputs):
    def group(groupids):
        return dict(n=len(groupids),
                    observed=[sum(inputs[i][k] is True for i in groupids) for k in range(3)],
                    missing=[sum(inputs[i][k] is None for i in groupids) for k in range(3)],
                    novel=sum(pred[i].kind_new is True for i in groupids),
                    novel_unconfirmed=[sum(pred[i].kind_new is True and inputs[i][k] is not True
                                           for i in groupids) for k in range(3)])

    def lowest(k):
        key = lambda i: tuple(pred[i])+inputs[i][:k]
        return sum(key(i) in set(map(key,CASES)) for i in ids)

    return dict(reported=group(CASES), background=group(ids),
                same_at_full_coverage=[lowest(k) for k in range(4)])


def measure():
    runs, pred, bg, sub, times = cohort()
    pages, prs, covered = merges()
    pairs = {i:compatible(runs[i],prs) for i in (*CASES,*bg)}
    require(covered and max(map(len,pairs.values())) <= 1, "review coverage or multiplicity")
    evidence = {}
    register, at_step = {}, {}
    lead, delta = [], []
    for i, pp in pairs.items():
        register[i] = at_step[i] = (False,False,False)
        if not pp:
            continue
        p, = pp
        if p["number"] not in evidence:
            evidence[p["number"]] = reviews(p)
        entry = (True,)+evidence[p["number"]]
        merged = seconds(p["merged_at"])
        gap = seconds(runs[i]["created_at"])-merged
        delta.append(gap)
        if gap > 0:
            register[i] = entry
        if i not in sub and i not in CASES:
            continue
        if i not in times:
            step, ok = base.test_step(i)
            require(ok=="matched","step no longer observable")
            times[i] = step[0]
        lead.append(times[i]-merged)
        if times[i] > merged:
            at_step[i] = entry
    return dict(pages=pages, created_in_range=len(prs), unique_review_lists=len(evidence),
                exact_match_count_distribution=sorted(Counter(map(len,pairs.values())).items()),
                matched_creation_minus_merged_s=sorted(delta),
                matched_test_minus_merged_s=sorted(lead),
                created_all=table(bg,pred,register), created_subset=table(sub,pred,register),
                test_subset=table(sub,pred,at_step))


if __name__ == "__main__":
    result = json.loads(json.dumps(measure()))
    p = HERE/"incident392.json"
    if sys.argv[1:] == ["--save"]:
        with p.open("x", encoding="utf8", newline="\n") as f:
            json.dump(result,f,sort_keys=True, indent=1)
            f.write("\n")
    else:
        require(json.loads(p.read_text("utf8")) == result,"updated external history")
    print(json.dumps(result))
