"""Second tally of 320 controls. Run with python -I -B verify320.py.

No archive, score320 or collection run. Reconstruct the omission schedules
independently, compare the emitted streams and replay the older 311B model.
"""
from base64 import b64decode
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture320 as source
import controls298b as template

NAMES = ("base", "once", "widen", "force", "opened", "restricted", "combined")
START = ("complete", "unknown")
STEPS = (4000000, 25000000, 40000000, 62500000, 63000000)
OLD = "6b686e7f1ea2dd4379bdbc74068ec5e2f17caafd745bdf690d4584c8109611c9"
NEW = "626365d5dcf0e1c4096f705a36e44697e709a33011b6767bf325a725dbf67139"


def require(test, *msg):
    if not test:
        raise ValueError(msg)


def decode(item, width=7):
    n, encoded, signature = item
    data = zlib.decompress(b64decode(encoded, validate=True))
    require(len(data) == n*width and sha256(data).hexdigest() == signature
            and min(data) > 0 and max(data) < 64, "column hash")
    return [tuple(data[i:i+width]) for i in range(0, len(data), width)]


def tally(rows, truth=1, full=None):
    out = {}
    for j, method in enumerate(NAMES):
        x = [r[j] for r in rows]
        old = [r[j] for r in (rows if full is None else full)]
        different = [(p, q) for p, q in zip(x, old, strict=True) if p != q]
        delta = [(p, r[0]) for p, r in zip(x, rows) if p != r[0]]
        t = dict(n=len(x), correct=x.count(truth), excluded=sum(not (p & truth) for p in x),
                 uncertain=sum(p & (p-1) != 0 for p in x), different_from_full=len(different),
                 lost_full=sum(q == truth for p, q in different),
                 new_full=sum(p == truth for p, q in different),
                 false_extra=sum(bool(q & truth) and not p & truth for p, q in different),
                 false_recovered=sum(bool(p & truth) and not q & truth for p, q in different))
        if delta:
            t.update(changed=len(delta), gained=sum(p == truth for p, q in delta),
                     added=sum(bool(q & truth) and not p & truth for p, q in delta))
        out[method] = t
    return out


def prior(new, old):
    rows = decode(new)
    require([r[:2] for r in rows] == [r[:2] for r in decode(old, 3)], "baseline changed")
    return rows


def controls(new, old):
    rows = {k: prior(v, old["controls"][k]) for k, v in new["controls"].items()}
    require(sum(map(len, rows.values())) == 20270 and rows.keys() == old["controls"].keys(),
            "control support")
    checks = []
    for (p, t, x), (q, u, y) in zip(new["challenge"], old["challenge"], strict=True):
        require((p, t) == (q, u), "challenge order")
        checks.extend(prior(x, y))
    require(len(checks) == 800, "challenge support")
    return dict({k: tally(v) for k, v in rows.items()}, challenge_0=tally(checks),
                challenge_3=tally(checks, 8))


def schedules():
    for slots, kinds, step in product(combinations(range(5), 2), product((2, 4, 5), repeat=2), STEPS):
        suffix = "".join("B" if i in slots else "A" for i in range(5))
        codes = iter(kinds)
        ops = [3, 3, 4, 4] + [next(codes) if lane == "B" else 2 for lane in suffix]
        yield suffix, kinds, step, ops


def projected(whole, loss, suffix, step, ops):
    # Compare every field, including the receipt of the last retained prefix
    # action, which can arrive alongside the first suffix request.
    skip = {i for i, bit in enumerate((1, 2, 4, 4)) if loss & bit}
    stream = tuple(source.omit(whole, loss))
    visible = sorted(set(range(9))-skip)
    require(len(stream) == len(visible)*2, "visible length")
    last = None
    for j, i in enumerate(visible):
        at, call, acks, notice, change, notes = stream[2*j]
        response = stream[2*j+1]
        before = "y" if ("ABBB"+suffix)[i] == "A" else "x"
        if i >= 2:
            before = "linked"+before
        after = "linked"+before if i < 2 else before
        kind = ops[i]
        verb = "POST" if kind in (3, 4) else "GET"
        require(at == (i+1)*step and call == (str(i), before, verb, 0, kind)
                and change is None and notice is None, "call", i, loss)
        size = 47 if i == 3 else {2: 73, 3: 47, 4: 50, 5: 1212}[kind]
        require(response == ((str(i), after, 200, i == 3 or kind == 5),
                             True if i < 2 else None, size, i < 2), "result", i, loss)
        require((acks, notes) == (last or ((), ())), "ack", i, loss)
        last = (((str(i), after, at+1),), ((str(i), before, after, at+1, at+1, True),))
    return stream


def omissions(docs):
    setup = source.cap.base.f.model()
    model = json.loads(source.a.old.c.MODEL.read_bytes())["tables"]["kind"]
    expected = {s: {k: decode(v) for k, v in docs[s]["omitted"].items()} for s in START}
    for s, buckets in expected.items():
        require(set(buckets) == set(map(str, range(8))) and
                all(len(v) == 2250 for v in buckets.values()) and
                buckets["0"] == decode(docs[s]["controls"]["opened"]), "full source", s)
    for k, (suffix, kinds, step, ops) in enumerate(schedules()):
        full = tuple(template.observations("opened", suffix, kinds, step))
        subtypes = {str(i): "J" if i == 3 else "H" for i, op in enumerate(ops) if op == 4}
        for loss in range(8):
            stream = projected(full, loss, suffix, step, ops)
            first = list(template.issued(iter(stream), setup))
            base = [v.wide_second for v in source.a.old.answers(iter(stream), iter(first), subtypes, model)]
            starts = source.b.capture(iter(stream), subtypes, iter(base))
            answers = source.capture(iter(stream), [iter([r[-1] for r in rows]) for rows in starts])
            for s, block in zip(START, answers, strict=True):
                require(block[-5:] == expected[s][str(loss)][5*k:5*k+5], "replay", k, loss, s)
    return {s: {k: tally(rows, full=buckets["0"]) for k, rows in buckets.items()}
            for s, buckets in expected.items()}


def load(name, pin):
    raw = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == pin, name)
    return json.loads(raw)


def main():
    old, new = load("forecasts317b.json", OLD), load("forecasts320.json", NEW)
    scores = json.loads((HERE / "scores320.json").read_bytes())
    require(scores["predictions"] == NEW and new["pins"] == source.pins()
            and tuple(new["arms"]) == NAMES and tuple(old["arms"]) == ("base", "once", "feedback")
            and tuple(source.b.START) == START, "sources")
    omitted = omissions(new["results"])
    for s in START:
        regular = controls(new["results"][s], old["results"][s])
        require(regular == scores["results"][s]["controls"], "regular", s)
        require(omitted[s] == scores["results"][s]["omitted"], "omissions", s)
        print(s, "combined (correct, excluded) by loss bits A=1 B=2 HJ=4:",
              [(omitted[s][str(i)]["combined"]["correct"], omitted[s][str(i)]["combined"]["excluded"])
               for i in range(8)])
    print("Verified per start: 20270 routine, 800 dual references, 8 x 2250 omission controls.")


if __name__ == "__main__":
    main()
