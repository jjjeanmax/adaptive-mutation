"""Post hoc baseline. No use of revision, review, branch names or incident IDs in rule."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from incident392 import cohort, merges, compatible, require, seconds, CASES


def measure():
    runs, pred, bg, sub, _ = cohort()
    _, prs, complete = merges()
    require(complete, "selection incomplete")
    current = set()
    default = set()
    modal = set()
    history = [i for i in pred if runs[i]["created_at"] < "2026-11-25"]
    from collections import Counter
    counts = Counter(runs[i]["head_branch"] for i in history if pred[i].kind=="push")
    require(len(counts) >= 1, "empty history")
    common = {b for b in counts if counts[b]==max(counts.values())}
    for i in (*CASES,*bg):
        r = runs[i]
        if r["head_branch"] == r["repository"].get("default_branch"):
            default.add(i)
        if r["head_branch"] in common:
            modal.add(i)
        matches = compatible(r, prs)
        if any(seconds(p["merged_at"]) < seconds(r["created_at"]) for p in matches):
            current.add(i)
    def tally(ids):
        selected = set(ids)
        novel = {i for i in ids if pred[i].kind_new is True}
        return dict(n=len(ids), novel=len(novel), merge=len(selected & current),
                    mode=len(selected & modal), default=len(selected & default),
                    novel_without_merge=len(novel-current), novel_off_mode=len(novel-modal),
                    novel_off_default=len(novel-default), different_mode=len((modal^current)&selected),
                    different_default=len((default^current)&selected))
    return dict(push_history=sum(counts.values()), modes=len(common),
                default_available=sum(bool(r["repository"].get("default_branch"))
                                      for r in runs.values()),
                reported=tally(CASES), background=tally(bg), subset=tally(sub))


if __name__ == "__main__":
    result = measure()
    if not result["default_available"]:
        for name in ("reported","background","subset"):
            for key in ("default","novel_off_default","different_default"):
                del result[name][key]
    print(json.dumps(result,sort_keys=True))
