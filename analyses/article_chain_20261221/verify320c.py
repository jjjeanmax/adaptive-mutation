"""Independent causal audit of the two-task controls in 320C.

Run python -I -B verify320c.py. No archive or collection. Build the streams
from the declared design. Neither capture320c nor score320c is imported.
The prefix supplied to any prediction ends before that request's outcome.
"""
from base64 import b64decode
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from capture281d import f
from phase_request_arrival import Call, Result, Seen
from phase_request_kind_check import KindCheck
from phase_request_line_history import LineHistory
from phase_request_opening_order import OpeningOrder
from phase_request_outcome_history import Note
from phase_request_prefix_evidence import PrefixEvidence
from phase_request_scoped_exchange import ScopedExchange

STAMP = "96b00486e72f91968895e4685302ca452836aff3167750cd05544534409ab2f9"
DELAYS = {"both": 0, "late25": 25, "late100": 100, "late250": 250,
          "auth": 0, "client": 0, "wrong": 0}
STARTS = ("complete", "unknown")
WIDTH = (4_000_000, 25_000_000, 40_000_000, 62_500_000, 63_000_000)
CODES = {"O": 3, "C": 2, "H": 4, "J": 4, "R": 5}


def check(condition, *why):
    if not condition:
        raise ValueError(why)


def read(path, pin):
    data = path.read_bytes().replace(b"\r\n", b"\n")
    check(sha256(data).hexdigest() == pin, "source hash", path)
    return data


def decode(item, width):
    n, encoded, pin = item
    data = zlib.decompress(b64decode(encoded, validate=True))
    check(n == 2250 and len(data) == n*width and sha256(data).hexdigest() == pin,
          "column hash")
    return [tuple(data[i:i+width]) for i in range(0, len(data), width)]


def schedules():
    for positions, kinds, step in product(combinations(range(5), 2), product("CHR", repeat=2), WIDTH):
        second = iter(kinds)
        tail = tuple(("linkedx", next(second)) if j in positions else ("linkedy", "C")
                     for j in range(5))
        yield step, tail


def prefix_events(step, loss, mode, tail):
    # Opening evidence is not part of the visible request stream. Model
    # a separate ledger and a client spool with independent arrival times.
    grants, returns, historical = [], [], []
    for j, before in enumerate(("y", "x")):
        token, after, at = str(j), "linked"+before, (j+1)*step
        if not (loss & (1 << j)):
            historical.append((at, token, before, "O", at+1, 47))
            continue
        if mode != "client":
            grants.append((token, before, after, 0, at))
        if mode != "auth":
            key = after if mode == "wrong" else before
            returns.append((token, key, after, at+1, at+1+DELAYS[mode]*1_000_000))
    # No later grant or receipt can repair a failed first use of that key.
    visited = set()
    seen = 0
    now = [] if loss & 4 else [("linkedx", "H"), ("linkedx", "J")]
    for j, (key, op) in enumerate(now+list(tail), start=4-len(now)):
        at = (j+1)*step
        if key not in visited:
            visited.add(key)
            matched = [g for g in grants if g[2] == key and g[3] == 0 and g[4] < at]
            if len(matched) == 1:
                g = matched[0]
                early = [r for r in returns if r[0] == g[0] and r[4] < at]
                if (len(early) == 1 and g[:3] == early[0][:3] and g[1] != g[2]
                        and g[4] <= early[0][3] <= early[0][4]):
                    historical.append((g[4], g[0], g[1], "O", early[0][4], None))
                    seen += 1
        query = at, str(j), key, op
        if j >= 4:
            yield tuple(sorted(historical)), query, seen
        # The response is not available until the generator resumes.
        historical.append((*query, at+1, {"C": 73, "H": 50, "J": 47, "R": 1212}[op]))


def estimator(setup, table):
    @lru_cache(maxsize=16384)
    def predict(history, query):
        exchange, check_kind, opening = ScopedExchange(*setup), KindCheck(table), OpeningOrder()
        starts = [(LineHistory(complete_start=b), PrefixEvidence()) for b in (True, False)]
        pending, proofs = [], {}
        for event in (*history, query):
            at, token, key, op = event[:4]
            call = Call(token, key, "POST" if op in "OHJ" else "GET", 0, CODES[op])
            available = tuple(sorted((n for n in pending if n.received < at),
                                     key=lambda n: n.received))
            pending = [n for n in pending if n.received >= at]
            receipts = tuple(Seen(n.token, n.after, n.received) for n in available)
            mask = exchange.chain(at, call, receipts, notice=None, change=None,
                                  notes=available, proof=proofs.get(key)).grouped
            subtype = op if op in "HJ" else None
            mask = check_kind.issue(mask, at, call, receipts, subtype=subtype)
            mask = opening.issue(mask, at, call, receipts, subtype=subtype).wide_second
            answers = []
            for line, candidate in starts:
                previous = line.issue(mask, at, call, receipts, subtype=subtype)
                out = candidate.issue(previous[-1], at, call, receipts)
                answers.append((out.base, out.widen, out.combined))
                check(not line.stopped and not candidate.stopped, "issue")
            check(not exchange.broken and not check_kind.stopped and not opening.stopped, "chain")
            if len(event) == 4:
                return tuple(answers)
            received, size = event[4:]
            grant = op == "O"
            witness = True if grant else None
            after = "linked"+key if grant else key
            result = Result(token, after, 200, op in "JR")
            ticket = exchange.close(result, witness, size=size, access_source=grant)
            if grant:
                proofs.pop(key, None)
                proofs[after] = ticket
            for obj in [check_kind, opening] + [o for pair in starts for o in pair]:
                obj.close(result, witness, verified=grant)
                check(not obj.stopped, "close")
            pending.append(Note(token, key, after, at+1, received, True))
        raise ValueError("no query")
    return predict


def compare(rows, old, full):
    stats = {}
    for j, (name, col) in enumerate((("base", 0), ("widen", 2), ("combined", 6))):
        x = [r[j] for r in rows]
        cross = Counter((b[col], r[j]) for b, r in zip(old, rows, strict=True))
        def changes(condition):
            return sum(n for (before, now), n in cross.items() if condition(before, now))
        stats[name] = dict(n=len(x), correct=x.count(1), excluded=sum(not (m & 1) for m in x),
                           retained_uncertain=sum(m > 1 and (m & 1) for m in x),
                           gained=changes(lambda b, m: b != 1 and m == 1),
                           lost=changes(lambda b, m: b == 1 and m != 1),
                           new_errors=changes(lambda b, m: b & 1 and not m & 1),
                           recovered=changes(lambda b, m: not b & 1 and m & 1),
                           different_full=sum(m != f[col] for m, f in zip(x, full, strict=True)))
    return stats


def main():
    doc = json.loads(read(HERE / "forecasts320c.json", STAMP))
    check(doc["columns"] == ["base", "widen", "combined"], "column order")
    for filename, pin in doc["pins"].items():
        read((LAB if filename.startswith("phase_") else HERE) / filename, pin)
    reference = json.loads((HERE / "forecasts320.json").read_bytes())["results"]
    report = json.loads((HERE / "scores320c.json").read_bytes())
    check(report["source"] == STAMP, "score source")
    predict = estimator(f.model(), json.loads((HERE / "model299.json").read_bytes())["tables"]["kind"])
    stored = {k: decode(v, 3) for k, v in doc["stored"].items()}
    recovered = Counter()
    metrics = {}
    for loss in range(8):
        for mode in DELAYS:
            observed = 0
            keys = [f"{s}/{loss}/{mode}" for s in STARTS]
            for step, tail in schedules():
                for history, query, joined in prefix_events(step, loss, mode, tail):
                    masks = predict(history, query)
                    for key, result in zip(keys, masks, strict=True):
                        check(result == stored[key][observed], key, observed, result, stored[key][observed])
                    observed += 1
                if joined:
                    recovered[f"{loss}/{mode}"] += joined
            check(observed == 2250, "observed", observed)
            for s, key in zip(STARTS, keys, strict=True):
                prior = reference[s]["omitted"]
                metrics[key] = compare(stored[key], decode(prior[str(loss)], 7), decode(prior["0"], 7))
    check(metrics.keys() == stored.keys() and metrics == report["scores"], "scores")
    check({k: {"opened": v} for k, v in recovered.items()} == doc["recovery"], "reconstructed")
    print("Verified", len(metrics)*2250, "prefix predictions x 3 masks,", predict.cache_info())
    for loss in (3, 7):
        print("Restored openings, loss", loss, {m: recovered[f"{loss}/{m}"] for m in DELAYS})


if __name__ == "__main__":
    main()
