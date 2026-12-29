"""Independent check of the two frozen R05 test thresholds, without scoring imports."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import iter_unpack
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit306 as a

HERE = a.HERE
H = (8000, 8564)


def verify(rows, labels, mode, original):
    payload = (HERE / f"r05_{mode}306v.z").read_bytes()
    trace = iter_unpack("<Q4B4H", zlib.decompress(payload[32:]))
    digest = sha256()
    server, client = Random(90110), Random(30601)
    info = Counter()
    cells = {str(h):[[0]*4 for _ in range(6)] for h in H}
    pairs = {k:{name:[0]*6 for name in a.NAMES} for k in a.PAIRS}
    for seq, (r, events) in enumerate(zip(rows, labels, strict=True)):
        frames, slots, first = a.packets(r, seq, mode, server.randrange(50),
                                        client.randrange(10), digest, info)
        ready, jobs = 0, deque()
        for _, cut, _, _ in frames.values():
            lag, _, _, q0, q1, _, _, p0, p1 = next(trace)
            a.check(lag > 0, "processing time")
            ready = max(cut, ready)+lag
            jobs.append((ready, cut, ((q0,p0), (q1,p1))))
        bins = defaultdict(lambda: (deque(), deque()))
        current = None
        for at, role, phase, interval, sig in events:
            if role == "ambiguous":
                info["unresolved"] += 1
                continue
            while jobs and jobs[0][0] < at:
                current = jobs.popleft()
            q, p = 6, 0
            if current and current[1]+a.DUE > at:
                q, p = current[2][slots[role]]
                a.check(current[1] >= first[role] or (q,p) == (6,0), "unseen")
            else:
                info["unavailable"] += 1
            label = phase if role == "agent" else 0
            outcomes = []
            for h in H:
                outcome = 0 if q == 6 or p < h else 1 if q == label else -1
                outcomes.append(outcome)
                cells[str(h)][label][0] += 1
                cells[str(h)][label][{1:1, -1:2, 0:3}[outcome]] += 1
            if sig:
                for kind in a.PAIRS:
                    a.pair_counts(bins, pairs, kind, role, sig, interval, phase, outcomes)
    a.check(next(trace, None) is None and digest.digest() == payload[:32], "input trace")
    a.check(info["unresolved"] == 314, "known roles")
    for h, name in zip(H, a.NAMES, strict=True):
        expected = original["results"][str(h)]
        series = cells[str(h)]
        total = [sum(col) for col in zip(*series)]
        a.check(total[0] == 24355 and expected["passed"] == 6, "population")
        for idx, row in enumerate(series+[total]):
            src = expected["all"] if idx == 6 else expected["cells"][f"all/{idx}"]
            a.check(row == [src.get(k, 0) for k in ("n","ok","wrong","unknown")], "counts")
            n, ok, wrong, unknown = row
            a.check(n > 0 and n == ok+wrong+unknown and 5*ok >= 4*n and 20*wrong <= n, "gate")
        for kind in pairs:
            ref = original["pairs"][f"{h}/{kind}"]
            a.check(pairs[kind][name][:2] == [ref["n"], ref["both"]], "pair")
        print(mode, h, total)
    return dict(cells=cells, unavailable=info["unavailable"], wire_sha256=digest.hexdigest())


if __name__ == "__main__":
    pins = HERE/"pins306v.json"
    files = json.loads(pins.read_bytes())
    a.check(all(a.sha(HERE/k) == v for k,v in files.items()), "pins")
    a.check(all(f"r05_{m}306v.z" in files for m in a.MODES), "trace pins")
    all_rows = a.ref.runs(Path(sys.argv[1]), "r05")
    rows = [r for r in all_rows if r["split"] == "test"]
    test = {r["family"] for r in rows}
    a.check(len(rows) == 36 and len(test) == 18 and
            test.isdisjoint(r["family"] for r in all_rows if r["split"] != "test"), "families")
    labels = [a.targets(r) for r in rows]
    source = HERE/"test306v.json"
    scores = json.loads(source.read_bytes())
    result = dict(fields=a.FIELDS, pins_sha256=a.sha(pins), source_sha256=a.sha(source),
                  modes={m:verify(rows, labels, m, scores[m]) for m in a.MODES})
    out = HERE/"audit306v.json"
    payload = (json.dumps(result, sort_keys=True, separators=(",",":"))+"\n").encode("ascii")
    if sys.argv[2:] == ["--write"]:
        with out.open("xb") as f:
            f.write(payload)
    else:
        a.check(not sys.argv[2:] and out.read_bytes() == payload, "verification")
