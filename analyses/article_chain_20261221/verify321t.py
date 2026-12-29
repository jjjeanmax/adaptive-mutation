"""Read-only recount of PLAN321T. Run python -I -B verify321t.py ROOT.
Decode the sealed stream without invoking either live321t or score321t.
The earlier audit supplies only archived deadlines, never this trial's results.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
import reference_order146 as order
from score138 import reference, m
import verify311t as old

SEAL = "07e62910a980e3f7a3a10fddfa9d8be65a046a51e002bafb4ddfd888cc797c67"
PRIOR = "c78ebb00942265811507b1e33734f454d38d89419d39b92f7262a9896a638d01"
LIMIT = 250_000_000


def ns(t):
    return Decimal(str(t)) * 1_000_000_000


def require(ok, where):
    if not ok:
        raise ValueError(where)


def read(name, pin):
    p = HERE / name
    raw = (p if p.exists() else LAB / name).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == pin, name)
    return raw


def decode():
    raw = read("records321t.zb64", SEAL)
    h, data = zlib.decompress(b64decode(raw.strip(), validate=True)).split(b"\n", 1)
    meta = json.loads(h)
    require(meta["ns"] == 1, "unit")
    for path, digest in meta["pins"].items():
        read(path, digest)
    clean = json.loads(read("forecasts321.json", meta["pins"]["forecasts321.json"]))["results"]
    layout = Struct("<11Q4B")
    ptr, table = 0, {}
    for i, mode, n, digest in meta["index"]:
        raw = bytearray(n * layout.size)
        for k in range(layout.size):
            raw[k::layout.size] = data[ptr:ptr+n]
            ptr += n
        require(sha256(raw).hexdigest() == digest and (i, mode) not in table, "frame")
        rows = list(layout.iter_unpack(raw))
        if mode == "clean":
            count, blob, forecast_pin = clean[i]["both"]
            predictions = zlib.decompress(b64decode(blob, validate=True))
            require(count == n and len(predictions) == 8*n and
                    sha256(predictions).hexdigest() == forecast_pin and
                    bytes(r[11] for r in rows) == predictions[7::8], "clean O")
        for r in rows:
            require(min(r[:11]) > 0 and list(r[4:11]) == sorted(r[4:11]), "order")
            require(1 <= r[11] < 64 and r[12] == (r[11] if r[7] < LIMIT else 63)
                    and max(r[13:]) <= 1, "flags")
        table[i, mode] = rows
    require(ptr == len(data) and set(table) == {(i, mode) for i in old.FULL for mode in old.MODES},
            "inventory")
    return table


def deadlines(lengths):
    # Reuse archived readers from verify297 and verify311t only for earlier clocks.
    truth = {i: range(n) for i, n in lengths.items()}
    base = old.historic_limits(truth)
    masks = json.loads(read("forecasts274d.json", old.MASKS))["records"]
    pairs = old.paired_archive("records277d.zb64", old.LOCK277D)[1]
    inputs = [old.runs("records276d.zb64", old.BASE), old.runs("records277c.zb64", old.LOCK277C),
              pairs["old"], pairs["new"]]
    clocks = old.paired_archive("records297.zb64", old.LOCK297)[1]
    prior = {(i, mode): [min(r[:4]) for r, _ in rows] for i, mode, rows in old.segments(PRIOR)}
    for i in old.FULL:
        cases, _ = old.group_data(i, truth[i], masks, base[i], inputs, clocks)
        for mode, (_, _, cuts) in cases.items():
            prior[i, mode] = [min(x, y) for x, y in zip(prior[i, mode], cuts, strict=True)]
    return prior


def labels(rec):
    stop = ns(rec["observation_end_s"])
    direct = [e for e in rec["events"] if e["source"] == "http" and e["target"] != "peer"
              and ns(e["received_s"]) < stop]
    visible = [j for j, e in enumerate(direct) if not
               (e["method"] == "POST" and e["path"] == "/session" and e["status"] == 200)]
    views = [(r[3], r[4] if tag == "before" else r[3]) for r, tag in
             zip(reference(rec), order.ordering(rec), strict=True)]
    require(len(views) == len(direct), "reference alignment")
    clients = {c["actual_response_binding"]["request_id"]: c for c in rec["clients"]}
    require(len(clients) == len(rec["clients"]), "client duplicates")
    requests = []
    for j, e in enumerate(direct):
        c = clients[e["request_id"]]
        if c["actor"] == "agent":
            requests.append((j, ns(e["received_s"]), ns(c["time_s"])))
    states = [(ns(s["time_s"]), s["state"]) for s in rec["truth"]]
    spans = []
    for k, (t, q) in enumerate(states):
        if k == 0 or t >= stop:
            continue
        end = min(stop, states[k+1][0]) if k+1 < len(states) else stop
        points = [(j, a, b) for j, a, b in requests if t < a < end]
        require(all(views[j][0] == q and a <= b for j, a, b in points), "state")
        require(not points or points[0][0] in visible, "hidden first")
        spans.append((k, q, min(end, t+LIMIT), points))
    return visible, views, spans


def position(r, q, cut, shared):
    bit = 1 << q
    issued = r[11] == bit
    timely = issued and r[12] == bit and r[5] < r[6] and r[8] < LIMIT
    upper = timely and r[8] < min(*r[:4], r[9])
    return dict(n=1, correct=issued, excluded=not r[11] & bit, used_excluded=not r[12] & bit,
                correct_in_250=timely, strict=upper and r[8] < cut, common=upper and r[8] < shared,
                uncertain=not issued and bool(r[11] & bit), same_tick=r[5] == r[6], over250=r[8] >= LIMIT,
                upper=upper, cost_only=r[8] < min(r[:4]))


def interval(seq, deadline, rows, q, cuts, common):
    flags = {"n"}
    for j, at, back in seq:
        if j not in rows:
            continue
        flags.add("observed")
        if at >= deadline:
            continue
        flags.add("inside")
        if at < back:
            flags.add("window")
        p = position(rows[j], q, cuts[j], common[j])
        if p["correct"]:
            flags.add("correct_before_time")
        end = at + rows[j][8]
        if end >= deadline:
            continue
        for key in ("correct_in_250", "upper", "strict", "common"):
            if p[key]:
                name = "clock_only" if key == "correct_in_250" else key
                flags.add(name)
                if end < back:
                    flags.add(("clock" if name == "clock_only" else name) + "_return")
    return flags

def run(root):
    data = decode()
    order.provenance(root)
    records = {i: labels(rec) for i, rec in enumerate(m.source(root)) if i in old.FULL}
    require(sum(len(x[2]) for x in records.values()) == 53, "transitions")
    prev = deadlines({i: len(x[1]) for i, x in records.items()})
    groups, totals, transitions = (defaultdict(Counter) for _ in range(3))
    for i, (indices, views, spans) in records.items():
        starts = {s[3][0][0] for s in spans if s[3]}
        rows = {mode: dict(zip(indices, data[i, mode], strict=True)) for mode in old.MODES}
        shared = {j: min(min(*rows[mode][j][:4], prev[i, mode][j]) for mode in old.MODES)
                  for j in indices}
        for mode, table in rows.items():
            cut = prev[i, mode]
            kind, _, offset = mode.partition("/")
            lost = list(m.losses(len(views), kind.removeprefix("both_"), i+int(offset or 0)))
            require(all(lost[j] == r[14] for j, r in table.items()), "loss positions")
            for j, phases in enumerate(views):
                for view, q in zip(("primary", "ordered"), phases, strict=True):
                    x = position(table[j], q, cut[j], shared[j]) if j in table else {"missing": 1}
                    groups[view, i, mode, q].update(x)
                    totals[view].update(x)
                    totals[f"{view}/{q}"].update(x)
                    if j in starts:
                        totals[view + "/first"].update(x)
            for k, q, stop, points in spans:
                for rule, seq in (("first", points[:1]), ("any", points)):
                    flags = interval(seq, stop, table, q, cut, shared)
                    for key in (rule, f"{rule}/{q}", f"{rule}/record/{i}/{k}/{q}"):
                        transitions[key].update(flags)
    for k in ("primary", "ordered", "primary/first"):
        print(k, dict(totals[k]))
    for k in ("first", "any", "first/0", "any/0", "first/4", "any/4"):
        print(k, dict(transitions[k]))
    report = json.loads((HERE / "scores321t.json").read_bytes())
    require(report["capture"] == SEAL, "seal")
    for section, results in (("totals", totals), ("transitions", transitions)):
        require(set(results) == set(report[section]), section)
        for key, counts in results.items():
            for name in set(counts) | set(report[section][key]):
                if name in {"upper", "upper_return", "cost_only", "late", "failed", "common_late",
                            "lost_receipt", "expired", "slower"}:
                    continue
                require(counts[name] == report[section][key].get(name, 0), (section, key, name))
    for view in ("primary", "ordered"):
        for method in ("correct", "correct_in_250", "strict", "common", "upper"):
            for extra in ("visible", "all"):
                fails = Counter()
                pairs = Counter()
                full = 0
                for mode in old.MODES:
                    passed = 0
                    for i in old.FULL:
                        ok = True
                        for q in range(6):
                            x = groups[view, i, mode, q]
                            n = x["n"] + (x["missing"] if extra == "all" else 0)
                            if 5*x[method] < 4*n or 20*max(x["excluded"], x["used_excluded"]) > n:
                                fails[f"{i}/{q}"] += 1
                                ok = False
                        pairs[str(i)] += int(ok)
                        passed += int(ok)
                    full += int(passed == 4)
                key = f"{view}/{method}/{extra}"
                print(key, full, sum(pairs.values()))
                if method != "upper":
                    require(report["passes"][key] == dict(modes=full, cells=sum(pairs.values()),
                                                         per_record=pairs, failed=fails), key)
    print("321T verified")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
