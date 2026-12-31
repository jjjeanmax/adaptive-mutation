"""Replay the value of one answer. No clocks from 392 are reused."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture392 import recipes, prepare, check, OPERATIONS
from phase_joint_dispatch import Batch, accept, solve, project
from phase_dispatch_question import ask, resolve


def record(c, b, answer, plan, queries):
    op, ij, jk, _, roles, *_ = plan
    n = len(ij)
    c["queries"] += queries
    c["batches"] += 1
    if not accept(b, answer):
        c["unavailable"] += n
    blind = project(Batch(b.operations, (None,)*n), answer.pairs)
    for i, j in enumerate(ij):
        c["n"] += 1
        target = 1 << (i*n+jk[j])
        role = 1 << (1+OPERATIONS.index(op)) if roles[i] else 1
        c["pair"] += answer.pairs[j] == target
        c["pair_excluded"] += not (answer.pairs[j] & target)
        c["phase"] += answer.phases[j] == role
        c["phase_excluded"] += not (answer.phases[j] & role)
        c["blind"] += blind[j] == role


def measure():
    rows = defaultdict(Counter)
    paired = defaultdict(Counter)
    main = json.loads((HERE/"results392.json").read_text("utf8"))
    for key, plan, _ in recipes(48, 0):
        mode = key[-1]
        b, links, _ = prepare(plan, mode)
        ij, swap = plan[1], plan[-1]
        initial = solve(b, links)
        record(rows[mode+".base"], b, initial, plan, 0)
        known = links._replace(ij=tuple(m & (1 << j) for m,j in zip(links.ij,ij)))
        q = len(ij) if accept(b, initial) else 0
        record(rows[mode+".full"], b, solve(b, known), plan, q)
        hits = {}
        for rule in ("first", "maximin", "echo"):
            question = ask(b, links, first=rule=="first")
            answer = initial
            if question is not None:
                i = question.order
                if rule == "echo" and mode == "swapped" and i in swap:
                    i = swap[1-swap.index(i)]
                answer = resolve(b, links, question, (question,ij[i]))
            record(rows[mode+"."+rule], b, answer, plan, int(question is not None))
            hits[rule] = {j for i,j in enumerate(ij)
                          if answer.pairs[j] == 1 << (i*len(ij)+plan[2][j])}
        paired[mode]["only_first"] += len(hits["first"]-hits["maximin"])
        paired[mode]["only_maximin"] += len(hits["maximin"]-hits["first"])
    for mode in paired:
        prior = rows[mode+".base"]
        for target, label in (("pair","pair"),("known","phase")):
            ref = main["rows"][mode+".joint."+target+".all"]
            check([prior["n"],prior[label],prior[label+"_excluded"]] == ref[:3])
        check(rows[mode+".first"]["queries"] == rows[mode+".maximin"]["queries"])
    return dict(paired=paired, rows=rows)


if __name__ == "__main__":
    result = measure()
    p = HERE / "questions392.json"
    if sys.argv[1:] == ["--save"]:
        with p.open("x", encoding="utf8", newline="\n") as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write("\n")
    else:
        check(result == json.loads(p.read_text("utf8")))
    for name in sorted(result["rows"]):
        r = result["rows"][name]
        print(name, *(r[x] for x in ("queries","pair","pair_excluded","phase",
                                    "phase_excluded","blind","unavailable")))
    print(result["paired"])
