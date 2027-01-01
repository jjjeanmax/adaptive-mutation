"""Audit one generator's regular request language, not an attack classifier.

Replay a prefix from completed records only. Current operation O selects a
previously cached reply. Unknown line always uses both caches. No labels,
indices, targets, timing, scenario or lane roles enter the recognizer.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture445 import sequence
from capture447e import c, contexts, require, split, validation, load
from collision447e import PATTERN
from return445 import sources

# States after an initial/reset, G, O, a main operation, H and J.
ARCS = ({"G": 1}, {"O": 2}, {"D": 3, "C": 3, "X": 3},
        {"G": 1, "H": 4}, {"G": 1, "J": 5}, {"G": 1, "R": 0})
ENDINGS = tuple("GO"+a+b+"G" for a in "DCX" for b in ("", "H", "HJ", "HJR"))
METHODS = ("last", "prefix", "no_code", "no_lane", "first_pair")
OPEN = 1 << 2
ROUTINE = 1


@lru_cache(maxsize=16384)
def close(history, op):
    text, k = history
    return text[-6:]+op, ARCS[k].get(op, -1) if k >= 0 else -1


class Recognizer:
    def __init__(self):
        # A state holds both histories and at most one pending entry per line.
        self.states = {(("", 0), ("", 0), None, None)}
        self.suffix = [OPEN, OPEN]
        self.cache = [OPEN, OPEN]
        self.started = [None, None]

    def register(self, op, status):
        pending = op, status
        result = set()
        for a,b,x,y in self.states:
            if x is None:
                result.add((a,b,pending,y))
            if y is None:
                result.add((a,b,x,pending))
        require(result)
        self.states = result

    def returned(self, line, status):
        result = set()
        for state in self.states:
            pending = state[2+line]
            if pending is None or pending[1] != status:
                continue
            updated = list(state)
            updated[line] = close(state[line], pending[0])
            updated[2+line] = None
            result.add(tuple(updated))
        require(result)
        self.states = result
        compatible = {s[line] for s in result}
        if self.started[line] is None and all(len(t) == 2 for t, _ in compatible):
            self.started[line] = ROUTINE if any(t == "GO" for t, _ in compatible) else OPEN
        last = any(t == "G" or t.endswith(ENDINGS) for t, _ in compatible)
        prefix = any(k == 1 for _, k in compatible)
        require(not prefix or last)
        self.suffix[line] = ROUTINE if last else OPEN
        self.cache[line] = ROUTINE if prefix else OPEN


def predict(seq, flip):
    full, hidden = Recognizer(), Recognizer()
    output = {}
    for stamp, index, event in seq:
        if index is None:
            line = c.ref.ACTORS.index(event["actor"]) ^ flip
            full.returned(line, event["status"])
            hidden.returned(line, None)
        else:
            op = c.operation(event)
            if op == "O":
                u = full.cache[0] | full.cache[1]
                output[stamp] = tuple((full.suffix[i], full.cache[i], hidden.cache[i], u,
                                       full.started[i] or (ROUTINE | OPEN))
                                      for i in (flip, 1-flip))
            # The current status is never consulted to obtain this reply.
            full.register(op, event["status"])
            hidden.register(op, None)
    for r in (full, hidden):
        require(all(s[2:] == (None,None) for s in r.states))
    return output


def hit(values, q):
    return tuple((int(m == (1 << q)), int(not (m & (1 << q)))) for m in values)


def add(group, alternatives):
    n = len(alternatives[0])
    require(n and all(len(a) == n for a in alternatives))
    group["n"] += n
    for i, method in enumerate(METHODS):
        group[method+"_h"] += min(sum(r[i][0] for r in a) for a in alternatives)
        group[method+"_e"] += max(sum(r[i][1] for r in a) for a in alternatives)


def assess(row, lines, out, totals, audit):
    events = c.ref.direct(row)
    links = c.ref.compatibility(events, row["clients"])
    known = {}
    prev = [None, None]
    for (i, _, h, op), r in zip(contexts(row, lines), sum(lines, []), strict=True):
        t, q = r[7], r[6]
        change = prev[i] is not None and q != prev[i]
        prev[i] = q
        if op != "O":
            continue
        require(q in (0, 2) and t not in known)
        tags = ["known", "known_q"+str(q)]
        if (h,op) == PATTERN:
            tags.extend(("pattern", "pattern_q"+str(q)))
        if any(a is None for a, _ in h):
            tags.append("gap_q"+str(q))
        if change:
            tags.append("change_q"+str(q))
        known[t] = i, q, tags
    truth_t = [x["time_s"] for x in row["truth"]]
    pending, left = [], 0
    for t, idx, e in sequence(row):
        if idx is not None:
            pending.append((t,idx,e))
            left += 1
            continue
        left -= 1
        if left:
            continue
        opened, pending = pending, []
        group = [(s,j) for s,j,x in opened if s < row["observation_end_s"] and s in out]
        if not group:
            continue
        disputed = [(s,j) for s,j in group if links[j][0] == "ambiguous"]
        if not disputed:
            for s,j in group:
                line,q,tags = known.pop(s)
                require(c.ref.ACTORS[line] == links[j][0])
                for tag in [*tags, "all"]:
                    add(totals[tag], [[hit(out[s][line], q)]])
            continue
        require(group == disputed and len(opened) == 2 and
                all(links[j][0] == "ambiguous" for s,j,x in opened))
        qvals = [row["truth"][bisect_right(truth_t,s)-1]["state"] for s,j in disputed]
        require(len(set(qvals)) == 1)
        q = qvals[0]
        audit["q"+str(q)] += len(disputed)
        both = []
        for reverse in (0,1):
            values = []
            for s,j in disputed:
                line = reverse ^ int(opened[1][1] == j)
                values.append(hit(out[s][line], q if line else 0))
            both.append(values)
        for tag in ("disputed","all"):
            add(totals[tag],both)
    require(not known and not pending)


def stress():
    # One extra lookup in an otherwise serial, permitted routine.
    cases = Counter()
    for extra in ("", "G"):
        service = Recognizer()
        for operation in ("G"+extra+"OD") + "GOD"*10:
            if operation == "O":
                for name, value in (("prefix", service.cache[0]), ("last", service.suffix[0])):
                    cases[("repeat_" if extra else "control_")+name] += int(value == ROUTINE)
            service.register(operation, 200)
            service.returned(0, 200)
    require(cases == dict(control_prefix=11, control_last=11, repeat_prefix=0, repeat_last=10))
    return dict(cases)


def compute():
    checks = sources()
    require(checks == load("arrival447.json")["source"])
    metrics = {}
    counts = Counter()
    disputed = defaultdict(Counter)
    for group, records in (("train",split(True)), ("validation",validation()), ("test",split(False))):
        dest = defaultdict(lambda:defaultdict(Counter))
        for src, _, row, lines in records:
            counts[group] += 1
            seq = sequence(row)
            result = predict(seq,0)
            require(result == predict(seq,1))
            assess(row, lines, result, dest[src], disputed[group])
        total = defaultdict(Counter)
        for source in dest.values():
            for tag, values in source.items():
                total[tag].update(values)
        dest["total"] = total
        metrics[group] = dict(dest)
    require(counts == {"train":72, "validation":48, "test":276})
    test = metrics["test"]["total"]
    require(test["known"]["n"] == 49092 and test["disputed"]["n"] == 404)
    require(test["pattern_q2"]["n"] == 4 and test["pattern_q0"]["n"] == 52)
    require(test["gap_q2"]["n"] == 82)
    require(test["change_q2"]["n"] == 626)
    return dict(counts=counts, sources=checks, metrics=metrics, disputed=disputed,
                serial_check=stress())


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"], ["--verify"]))
    doc = compute()
    if sys.argv[1] == "--collect":
        with (HERE/"prefix448.json").open("x", encoding="utf8", newline="\n") as f:
            json.dump(doc, f, sort_keys=True, indent=1)
            f.write("\n")
    require(doc == load("prefix448.json"))
    print(doc["metrics"]["test"]["total"]["pattern"])
