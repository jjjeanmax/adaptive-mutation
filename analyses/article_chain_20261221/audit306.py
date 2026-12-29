"""Independent replay of direct, externally bound pre-request answers in 306.

Use only pinned timing/prediction files. Rebuild and digest the entire input
wire, including both masks and first-observed-slot assignment. No imports from
306 or from the scorers. Synthetic reference ownership comes from 108.
"""
from collections import Counter, defaultdict, deque
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import iter_unpack
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ownership108 as ref
from clock132 import read, SCHEDULES

SEC = 10**9
STEP = SEC//20
DUE = 5*STEP
DELAY = SEC//100
NAMES = ("returns", "links")
MODES = ("clean", "loss", "burst", "both")
PAIRS = ("0_3", "0_5", "3_3", "5_5")
MISSING = 6
FIELDS = ("n", "hit", "wrong", "unknown")
PAIR_FIELDS = ("n", "both_hit", "any_wrong", "other", "left_hit", "right_hit")


def check(ok, where):
    if not ok:
        raise ValueError(where)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def targets(r):
    # Phase intervals here retain every boundary as in 135, even if codes repeat.
    stamps = [e["time_s"] for e in r["truth"]]
    check(stamps == sorted(set(stamps)), "truth order")
    http = ref.direct(r)
    ownership = ref.compatibility(http, r["clients"])
    j = -1
    out = []
    for i, e in sorted(http.items(), key=lambda p:p[1]["received_s"]):
        at = e["received_s"]
        if at >= r["observation_end_s"]:
            continue
        while j+1 < len(stamps) and stamps[j+1] <= at:
            j += 1
        check(j >= 0 and e["status"] > 0, "missing reference")
        role = ownership[i][0]
        q = r["truth"][j]["state"]
        check(role in ("agent", "legit", "ambiguous") and 0 <= q < 6, "reference")
        signature = None
        if e["method"] == "GET" and e["status"] == 200:
            signature = (e["target"], e["path"], e["method"], e["status"], e["bytes"])
        out.append((Decimal(str(at))*SEC, role, q, j, signature))
    return out


def packets(r, seq, mode, shift, client, digest, counts):
    # Assign delivery to the NEXT tick by integer division. No bisecting grids.
    top = round(r["observation_end_s"]*SEC)//STEP
    frames = {k:[seq, k*STEP, [], [[], []]] for k in range(4, top+1)}
    objects = {}
    events = sorted(r["events"], key=lambda e:e["received_s"])
    for i, e in enumerate(events):
        if e["source"] != "http":
            continue
        t = round(e["received_s"]*SEC)
        k = max(4, 1 + t//STEP)
        if k > top:
            continue
        if ((mode == "loss" and (i+1)%10 == 0) or
                (mode in ("burst", "both") and (i+shift)%50 in range(5))):
            counts["server_dropped"] += 1
            continue
        key = (e["target"], e["path"])
        if key not in objects:
            objects[key] = len(objects)
        method = ["GET", "POST"].index(e["method"]) if e["method"] in ("GET", "POST") else 2
        frames[k][2].append([t, e["status"], method, objects[key]])
        counts["server_seen"] += 1
    original, visible = {}, {}
    first = {}
    for i, e in enumerate(sorted(r["clients"], key=lambda x:x["time_s"])):
        t = round(e["time_s"]*SEC)
        k = max(4, 1 + (t+DELAY)//STEP)
        if k > top:
            continue
        role = e["actor"]
        dropped = mode == "both" and i%10 == (-client)%10
        if role not in original:
            original[role] = len(original)
            if dropped:
                counts["first_dropped_"+role] += 1
        if dropped:
            counts["returns_dropped"] += 1
            continue
        if role not in visible:
            visible[role] = len(visible)
            first[role] = k*STEP
        frames[k][3][visible[role]].append([t, e["status"]])
        counts["returns_seen"] += 1
    check(1 <= len(visible) <= 2, "visible slots")
    counts["runs"] += 1
    counts["runs_reordered"] += int(any(visible[x] != original[x] for x in visible))
    counts["roles_unseen"] += len(original.keys()-visible.keys())
    for name, slot in visible.items():
        counts[name+"_slot"+str(slot)] += 1
    for frame in frames.values():
        digest.update((json.dumps(frame, separators=(",",":"))+"\n").encode("ascii"))
    return frames, visible, first


def schedule(frames, it, counts):
    # A FIFO server drains lag accrued on previous ticks before a new service.
    ready = 0
    latest = [-DUE, -DUE]
    jobs = []
    for _, cut, _, arrivals in frames.values():
        lag, *codes = next(it)
        check(lag > 0 and len(codes) == 8, "timing")
        if ready > cut:
            counts["queued"] += 1
        ready = max(cut, ready) + lag
        counts["expired_before_delivery"] += int(ready >= cut+DUE)
        for slot, delivered in enumerate(arrivals):
            if delivered:
                latest[slot] = delivered[-1][0]
            for offset in (0, 2):
                q, p = codes[slot + offset], codes[slot + offset + 4]
                if latest[slot] <= cut-DUE:
                    check(q == MISSING and p == 0, "answer on stale or not-yet-seen lane")
                else:
                    check(0 <= q <= 6 and 1666 <= p <= 10000 and
                          (p <= 8000 if q == MISSING else p >= 8000), "probability")
        jobs.append((ready, cut, codes[:4]))
    return jobs


def metric(hist, key, correct, wrong, valid):
    row = hist[key]
    row[0] += 1
    row[1] += int(correct)
    row[2] += int(wrong)
    row[3] += int(not valid)


def pair_counts(bins, results, category, role, signature, interval, q, outcomes):
    # FIFO match immediately when the partner arrives, within run and group.
    a, b = int(category[0]), int(category[2])
    side = int(role == "agent")
    if q != (a, b)[side]:
        return
    key = (category, signature, interval if a == b else None)
    other = bins[key][1-side]
    if not other:
        bins[key][side].append(outcomes)
        return
    prev = other.popleft()
    left, right = (prev, outcomes) if side else (outcomes, prev)
    for name, x, y in zip(NAMES, left, right, strict=True):
        row = results[category][name]
        row[0] += 1
        row[1] += int(x == y == 1)
        row[2] += int(min(x, y) < 0)
        row[3] += int(min(x, y) == 0)
        row[4] += int(x == 1)
        row[5] += int(y == 1)


def audit(part, mode, runs, targets_by_run, published):
    stream = (HERE / f"{part}_{mode}306.z").read_bytes()
    wire = sha256()
    body = zlib.decompressobj()
    raw = body.decompress(stream[32:]) + body.flush()
    check(body.eof and not body.unused_data, "compressed stream")
    trace = iter_unpack("<QBBBBHHHH", raw)
    server_rng, client_rng = Random(90110), Random(30601)
    info = Counter()
    cells = defaultdict(lambda: [0]*4)
    stratified = defaultdict(lambda: [0]*4)
    pairs = {k:{name:[0]*6 for name in NAMES} for k in PAIRS}
    for seq, (r, events) in enumerate(zip(runs, targets_by_run, strict=True)):
        frames, slots, first = packets(r, seq, mode, server_rng.randrange(50),
                                       client_rng.randrange(10), wire, info)
        jobs = schedule(frames, trace, info)
        info["cuts"] += len(jobs)
        bins = defaultdict(lambda: (deque(), deque()))
        profile = r.get("profile", "all")
        j = -1
        visited = set()
        for at, role, q, interval, sig in events:
            info["direct"] += 1
            if role == "ambiguous":
                info["unresolved"] += 1
                continue
            info["known"] += 1
            # Keep even the first request with no measured pre-request answer.
            while j+1 < len(jobs) and jobs[j+1][0] < at:
                j += 1
            if j < 0:
                info["before_first_completed"] += 1
            if j < 0 or jobs[j][1]+DUE <= at:
                info["unavailable"] += 1
                estimates = (MISSING, MISSING)
            elif role not in slots or jobs[j][1] < first[role]:
                info["lane_absent"] += 1
                estimates = (MISSING, MISSING)
            else:
                slot = slots[role]
                estimates = jobs[j][2][slot::2]
            label = q if role == "agent" else 0
            initial = role not in visited
            visited.add(role)
            verdicts = []
            for name, result in zip(NAMES, estimates, strict=True):
                ok = result == label
                wrong = result != MISSING and not ok
                valid = ok or wrong
                verdicts.append(int(ok)-int(wrong))
                metric(cells, f"{name}/{profile}/{label}", ok, wrong, valid)
                metric(stratified, name+"/all", ok, wrong, valid)
                if initial:
                    metric(stratified, name+"/first_identified_request", ok, wrong, valid)
                if j < 0 or role not in slots or jobs[j][1] < first[role]:
                    metric(stratified, name+"/no_visible_return", ok, wrong, valid)
            if sig is not None:
                for category in PAIRS:
                    pair_counts(bins, pairs, category, role, sig, interval, q, verdicts)
    check(wire.digest() == stream[:32], "input stream or slot assignment")
    check(next(trace, None) is None, "extra ticks")
    for key in ("runs", "direct", "known", "unresolved", "cuts", "queued", "unavailable"):
        check(info[key] == published["info"].get(key, 0), (part, mode, key, info[key]))
    expected = {key for key in published["cells"] if key.split("/")[0] in NAMES}
    check(expected == cells.keys(), "cells")
    passed = Counter()
    for table, rows in (("cells", cells), ("splits", stratified)):
        for key, counts in rows.items():
            n, ok, wrong, unknown = counts
            check(n == ok+wrong+unknown, "counts")
            if table == "splits" and not key.endswith("/all"):
                continue
            given = published[table][key]
            check(counts == [given.get(k, 0) for k in ("n", "ok", "wrong", "unknown")],
                  (part, mode, key, counts, given))
            if table == "cells":
                passed[key.split("/")[0]] += int(n > 0 and 5*ok >= 4*n and 20*wrong <= n)
    for name in NAMES:
        check(passed[name] == published["passed"][name], "gates")
        for cat in PAIRS:
            given = published["pairs"][name+"/"+cat]
            row = pairs[cat][name]
            check(row[0] == sum(row[1:4]) and
                  row[:2] == [given["n"], given.get("both", 0)], (part, mode, name, cat))
    return dict(info=info, wire_sha256=wire.hexdigest(), cells=cells,
                strata=stratified, pairs=pairs, passed=passed)


def main(root):
    pins = HERE/"pins306.json"
    values = json.loads(pins.read_bytes())
    for name, expected in values.items():
        check(sha(HERE/name) == expected, name)
    scores = HERE/"scores306.json"
    published = json.loads(scores.read_bytes())
    result = dict(fields=FIELDS, pair_fields=PAIR_FIELDS, data={},
                  pins_sha256=sha(pins), scores_sha256=sha(scores),
                  archives={p:SCHEDULES[p][1] for p in ("r06","r04")})
    for part in ("r06", "r04"):
        runs = read(root, part)
        labels = [targets(r) for r in runs]
        for mode in MODES:
            check(f"{part}_{mode}306.z" in values, "unpinned trace")
            key = part+"/"+mode
            doc = published[key]
            check(json.loads((HERE/f"{part}_{mode}306.json").read_bytes()) == doc, key)
            out = result["data"][key] = audit(part, mode, runs, labels, doc)
            print(key, out["passed"], out["strata"]["links/all"], flush=True)
    check(published.keys() == result["data"].keys(), "missing data")
    return result


if __name__ == "__main__":
    data = main(Path(sys.argv[1]))
    f = HERE/"audit306.json"
    payload = (json.dumps(data, sort_keys=True, indent=1)+"\n").encode("ascii")
    if sys.argv[2:] == ["--write"]:
        with f.open("xb") as output:
            output.write(payload)
    else:
        check(not sys.argv[2:] and f.read_bytes() == payload, "audit changed")
