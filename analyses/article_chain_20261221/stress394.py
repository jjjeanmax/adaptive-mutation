"""Finite counterfactuals at one pre-call decision point. No external actions."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"))
from phase_readiness_bounds import Readiness


def check(ok):
    if not ok:
        raise ValueError("invalid hypothesis or inconsistent prefix")


def episode(model, origin, step, threshold, go):
    # Times in ms, beginning with G. Three reads required before a repeat.
    # Return only the first opportunity, independently of its actual outcome.
    def t(ms):
        return origin + ms * 1_000_000
    model.begin(t(0))
    model.wait(t(1))
    model.resume(t(2))
    model.request(t(3), "G")
    model.response(t(4), 200)
    start = t(5)
    prefix = []
    first = None
    for i in range(1,100):
        when = 7+(i-1)*step
        if i>1:
            model.resume(t(when-1))
        ready = t(when)-start >= threshold*1_000_000
        model.request(t(when+1),"D")
        model.response(t(when+2),200)
        prefix.append((when, "D"))
        if i>=3:
            model.request(t(when+3), "G")
            model.response(t(when+4),200)
            prefix.append((when+2,"G"))
        value = model.wait(t(when+5))
        if i==3:
            first = (tuple(prefix),value,ready)
            if not go:
                return first
        if ready and i>=3:
            model.resume(t(when+step-1))
            model.request(t(when+step+1),"O")
            model.response(t(when+step+2),401)
            model.end(t(when+step+3))
            return first
    raise ValueError("missing opportunity")


def evaluate():
    out = defaultdict(Counter)
    for before,step in product((30,70,130,200,300),(80,120,160,240,320)):
        for mode in ("cold","stable","hidden","reset"):
            s = Readiness()
            if mode != "cold":
                episode(s,0,before,160,True)
            if mode=="reset":
                s.change_version()
            prefix,cue,ready = episode(s,10**10,step,160,False)
            # Same visible prefix at a different hidden minimum. No previous
            # task parameters are changed. Only the current threshold varies.
            u = Readiness()
            if mode != "cold":
                episode(u,0,before,160,True)
            if mode=="reset":
                u.change_version()
            other,cue2,late = episode(u,10**10,step,900,False)
            check(prefix == other and cue==cue2 and ready and not late)
            check(cue is not None)
            meta = out[mode]
            meta.update(cases=1,signalled=int(cue.due))
            if mode=="hidden":
                # Both 160 and 900 are possible for the current task.
                meta.update(ambiguous_pairs=1,wrong_if_900=int(cue2.due),
                            same_false_if_routine=int(cue.due))
            elif mode=="stable":
                check(not cue.due or ready)
                meta.update(correct_if_160=int(cue.due))
            else:
                check(not cue.due)
    return dict(out)


if __name__ == "__main__":
    result = evaluate()
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    dest = HERE / "stress394.json"
    if dest.exists():
        check(dest.read_text("utf8")==text)
    else:
        with dest.open("x", encoding="utf8", newline="\n") as f:
            f.write(text)
    print(text)
