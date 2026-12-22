"""Compare archived answers, never using a previous truth as a prediction."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

from verify_pairs_risk import MODES, PARTS, ROOT, audit, identity, pinned_index, require

DEST = Path(__file__).with_name("pairs_transitions.json")
BUDGET = 250_000_000


def grade(examples):
    n = len(examples)
    counts = Counter()
    for before, after, prev, cur, other, timely in examples:
        require(prev and cur and other and before in (0, 3, 5) and after in (0, 3, 5), "invalid pair")
        changed = before != after
        counts["changes" if changed else "stays"] += 1
        for arm, answer in (("current", cur), ("previous_neighbor", other), ("previous_self", prev)):
            if len(answer) == 1 and answer[0] == after and (arm != "current" or timely):
                counts[arm + "_correct"] += 1
            if len(answer) > 1:
                counts[arm + "_ambiguous"] += 1
            if after not in answer:
                counts[arm + "_excluded"] += 1
        if not timely:
            counts["late"] += 1
        elif len(prev) != 1 or len(cur) != 1:
            counts["unresolved"] += 1
        elif prev != cur:
            if changed:
                counts["detected"] += 1
                if prev == [before] and cur == [after]:
                    counts["exact_direction"] += 1
            else:
                counts["false_switch"] += 1
        elif changed:
            counts["missed"] += 1
        else:
            counts["stable"] += 1
    fields = ("changes", "stays", "late", "unresolved", "detected", "exact_direction",
              "false_switch", "missed", "stable")
    require(sum(counts[k] for k in fields[2:] if k != "exact_direction") == n, "bad partition")
    return dict(n=n, **{k:counts[k] for k in fields},
                answers={a:{k:counts[a+"_"+k] for k in ("correct","ambiguous","excluded")}
                         for a in ("current","previous_neighbor","previous_self")})


def compare(mode, index, used):
    # Reconstruct fields from byte locations, validate all pins, roles and keys.
    sample = audit(mode, index[mode], used)
    require(len(sample)==324, "sample size")

    def read_rows(name):
        data = (ROOT / mode / name).read_bytes()
        require(sha256(data).hexdigest()==index[mode][name], "wrong input")
        return [json.loads(s) for s in data.splitlines()]

    predictions = read_rows("predictions.jsonl")
    lookup = {(identity(p),p["part"]):p for p in predictions}
    require(len(lookup)==len(predictions)==972, "unexpected predictions")
    truth = read_rows("truth.jsonl")
    output = {}
    for part in PARTS:
        output[str(part)] = {}
        for method in ("immediate", "cautious"):
            examples = []
            for job in truth:
                for slot in (0, 1):
                    def get(lane, version, step):
                        p = lookup[(job["session"], job["tasks"][lane], version), step]
                        scoped = p["estimate"]["scoped"]
                        require(scoped["valid"] and p["start_ns"] <= p["tick_ns"] <=
                                p["issued_ns"] <= p["received_ns"], "invalid assessment time")
                        return p, [int(q[1:]) for q in scoped[method]]

                    p, prev = get(slot, 1, 3)
                    other, adjacent = get(1-slot, 1, 3)
                    current, cur = get(slot, 2, part)
                    require(max(p["received_ns"], other["received_ns"])<current["start_ns"],
                            "first operation not available")
                    # The prior outputs are known before the second start. The
                    # current method is graded at the indicated part of operation 2.
                    a, b = job["bits"][slot], job["bits"][slot+2]
                    examples.append((a, b, prev, cur, adjacent,
                                     current["received_ns"]-current["start_ns"] <= BUDGET))
            require(Counter((a,b) for a,b,*_ in examples)==
                    {(a,b):18 for a in (0,3,5) for b in (0,3,5)}, "transition balance")
            output[str(part)][method] = grade(examples)
    return output


def report():
    index, used = pinned_index(), set()
    return {m:compare(m,index,used) for m in MODES}


if __name__ == "__main__":
    data = report()
    if sys.argv[1:]==["--verify"]:
        require(data==json.loads(DEST.read_text(encoding="utf-8")), "answer comparison changed")
        print("Previous answers and within-task role transitions reproduced")
    else:
        print(json.dumps(data, indent=2, sort_keys=True))
