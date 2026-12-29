"""Independent, read-only reconstruction of series 318. Run with python -I -B.

No collector, predictor or scorer imports. The stored SHA-256 digests attest
to the recorded payloads, not to the hidden intent of a real operation.
"""
import base64
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import random
import zlib

ROOT = Path(__file__).resolve().parent
LIMIT = 250_000_000
KINDS = (0, 3, 5)
NAMES = ("unknown", "order", "use", "linked", "cautious")
GROUPS = ("regular", "ambiguous", "changed", "cancel", "lost", "foreign", "unfinished")
SIZES = (40, 2000)
LOCK = {
    "records318.zb64": "ef70426a9692d027feaa2797fb1b303f24a34e1c03d74ed6f88056856e4e67c1",
    "outcomes318.zb64": "3cc9e9d9c307b2b261c6e8c4538b2dade2746aeac3b9ed065beaabb6f669095d",
}


def check(test, why):
    if not test:
        raise ValueError(why)


def raw(path):
    return (ROOT / path).read_bytes().replace(b"\r\n", b"\n")


def digest(data):
    return sha256(data).hexdigest()


def unpack(name, hashes):
    data = raw(name)
    check(digest(data) == LOCK[name], name)
    body = zlib.decompress(base64.b64decode(data.strip(), validate=True))
    hashes[name] = digest(body)
    return json.loads(body)


@lru_cache(None)
def payload(n, block, used):
    # Reconstruct the persisted little-endian uint32 vector without the instrumented code.
    values = bytearray()
    for i in range(n):
        sku = 100_000 + 3_000 * block + i
        qty = 2 + (block + 13*i) % 23
        price = 50 + (block + 7*i) % 43
        value = {0: qty*price, 3: sku, 5: qty}[used]
        values.extend(value.to_bytes(4, "little"))
    return digest(values)


def masks(case, grant, used):
    if case == "unfinished":
        return [63]*5
    if case in {"lost", "foreign", "cancel"}:
        return [63, 1, 63, 63, 63]
    observed = KINDS[KINDS.index(used)-1] if case == "changed" else used
    bit = 1 << observed
    linked = 1 if grant == observed else (bit if observed else 63)
    return [63, 1, bit, linked, 1 | bit]


def reconstruct(rec, out):
    rng = random.Random(318701)
    groups = [(c, n) for c in GROUPS for n in SIZES]
    rng.shuffle(groups)
    controls = random.Random(318773)
    options = [(0, 0), (0, 3), (0, 5), (3, 3), (3, 5), (5, 5), (5, 3)]
    check(len(rec["rows"]) == len(out["rows"]) == len(out["evidence"]) == 1176, "count")
    check(set(rec["order"]) == set(map(str, range(1, 15))), "groups")
    rows = []
    previous_end = 0
    for sid, (case, n) in enumerate(groups, 1):
        order = controls.sample([False, True], 2)
        check(rec["order"][str(sid)] == order, ("order", sid))
        times = {True: [], False: []}
        previous = None
        for b in range(12):
            for j, (g, u) in enumerate(rng.sample(options, 7)):
                v = b*7 + j + 1
                key = [sid, v]
                i = len(rows)
                record, actual, receipt = rec["rows"][i], out["rows"][i], out["evidence"][i]
                check(record[:2] == actual[:2] == receipt[:2] == key, ("join", i))
                check(actual[2:7] == [case, n, b, g, u], ("schedule", key))
                role = u if (g == u) == (case == "ambiguous") else 0
                check(actual[7] == role and actual[-1] is True, ("role", key))
                check(receipt[2:4] == [payload(n, b, u)]*2, ("payload", key))
                check(len({payload(n, b, z) for z in KINDS}) == 3, ("collision", key))
                start, sent, got, reg, pred = record[2:]
                begin, apply, end, bare, checked = actual[8:]
                cold, use, done = receipt[4:]
                check(all(type(z) is int for z in (start, sent, got, reg, begin, apply, end,
                                                    bare, cold, use, done)), ("noninteger", key))
                check(0 < begin == start < sent <= got <= reg and sent <= apply < end,
                      ("monotonic", key))
                check(0 < cold < use < done and bare == use-cold, ("control", key))
                times[True].append((start, end))
                times[False].append((cold, done))
                check(pred == masks(case, g, u), ("mask", key))
                elapsed = reg-start
                timely = sent < got and elapsed < LIMIT and reg < apply
                strict = timely and elapsed < bare
                kind = "initial" if previous is None else (
                    "continued" if role == previous else "transition")
                rows.append(dict(group=case, n=n, session=sid, b=b, grant=g, used=u, role=role,
                                 masks=dict(zip(NAMES, pred)), timely=timely, strict=strict,
                                 tied=sent == got, kind=kind, received=sent < got and elapsed < LIMIT,
                                 latency=dict(send=sent-start, register=elapsed, transit=got-sent,
                                              finish=end-start, use=apply-start, bare=bare,
                                              lead=apply-reg, bare_lead=bare-elapsed),
                                 got_before_use=got < apply, reg_before_commit=reg < end))
                previous = role
        for tracing in order:
            for start, end in times[tracing]:
                check(previous_end < start, ("overlap", sid, tracing))
                previous_end = end
    return rows


def exact(row, name):
    return row["masks"][name] == 1 << row["role"]


def counts(rows):
    methods = {}
    for method in NAMES:
        good = [row for row in rows if exact(row, method)]
        excluded = sum(not (r["masks"][method] & (1 << r["role"])) for r in rows)
        timely = sum(r["timely"] for r in good)
        strict = sum(r["strict"] for r in good)
        n = len(rows)
        methods[method] = dict(correct=len(good), excluded=excluded, uncertain=n-len(good)-excluded,
                               timely=timely, strict=strict,
                               passed=(5*timely >= 4*n and 20*excluded <= n),
                               passed_strict=(5*strict >= 4*n and 20*excluded <= n))
    return dict(n=len(rows), methods=methods, **{k: sum(row[k] for row in rows)
                                               for k in ("timely", "strict", "received")})


def by_phase(rows):
    roles = defaultdict(list)
    for row in rows:
        roles[str(row["role"])].append(row)
    return dict(**counts(rows), by_role={k: counts(v) for k, v in roles.items()})


def paired(rows):
    blocks = defaultdict(dict)
    for r in rows:
        blocks[r["session"], r["b"]][r["grant"], r["used"]] = r
    results = {}
    for g, u in ((0, 3), (0, 5), (3, 5), (5, 3)):
        pairs = [(block[g, g], block[g, u]) for block in blocks.values()]
        methods = {}
        for name in NAMES:
            both = [(x, y) for x, y in pairs if exact(x, name) and exact(y, name)]
            methods[name] = dict(correct=len(both), **{
                k: sum(x[k] and y[k] for x, y in both) for k in ("timely", "strict")})
        results[f"{g}:{g}-{u}"] = dict(n=len(pairs), methods=methods,
                                       different_roles=sum(x["role"] != y["role"] for x, y in pairs))
    return results


def quantiles(data):
    data = sorted(data)
    n = len(data)
    return dict(n=n, minimum=data[0], maximum=data[-1], p50=data[(n-1)//2], p95=data[(95*n-1)//100])


def summary(rows):
    result = {k: by_phase([r for r in rows if r["kind"] == k])
              for k in ("initial", "continued", "transition")}
    result["all"] = by_phase(rows)
    result["pairs"] = paired(rows)
    result["tied_send_receive"] = sum(row["tied"] for row in rows)
    result["latency_ns"] = {k: quantiles(row["latency"][k] for row in rows)
                            for k in rows[0]["latency"]}
    return result


def ambiguity(rows, n):
    classes = defaultdict(Counter)
    matched = defaultdict(list)
    for row in rows:
        if row["n"] == n and row["group"] in {"regular", "ambiguous"}:
            g, u = row["grant"], row["used"]
            classes[f"{g}:{u}"][str(row["role"])] += 1
            matched[g, u, row["b"]].append(row)
    # Even revealing the exact block (thus all the document's values)
    # cannot improve the deterministic single-label bound on these inputs.
    ceiling = sum(max(c.values()) for c in classes.values())
    check(len(matched) == 84 and all(len(p) == 2 and p[0]["masks"] == p[1]["masks"]
                                     for p in matched.values()), ("unpaired", n))
    fine = sum(max(Counter(r["role"] for r in pair).values()) for pair in matched.values())
    check(ceiling == fine == 96, ("bound", n))
    return dict(n=sum(sum(v.values()) for v in classes.values()),
                classes=classes, ceiling=ceiling)


def compare(expected, actual, path="scores"):
    if isinstance(expected, dict):
        check(isinstance(actual, dict) and expected.keys() == actual.keys(),
              (path, "keys", set(expected) ^ set(actual)))
        for k, v in expected.items():
            compare(v, actual[k], path + "/" + k)
    else:
        check(type(expected) is type(actual) and expected == actual, (path, expected, actual))


def main():
    hashes = {"PLAN318.md": digest(raw("PLAN318.md"))}
    r = unpack("records318.zb64", hashes)
    o = unpack("outcomes318.zb64", hashes)
    check(o["records"] == LOCK["records318.zb64"], "orphan labels")
    for path in ("PLAN318.md", "live318.py"):
        check(r["sources"][path] == digest(raw(path)), path)
    rows = reconstruct(r, o)
    total = summary(rows)
    ceiling = {str(n): ambiguity(rows, n) for n in SIZES}
    groups = {c: {str(n): summary([x for x in rows if x["group"] == c and x["n"] == n])
                  for n in SIZES} for c in GROUPS}
    expected = dict(deadline_ns=LIMIT, quantiles="nearest rank", groups=groups,
                    regular_ambiguous=ceiling, total=total, sha256=hashes)
    compare(expected, json.loads(raw("scores318.json")))
    print("verified registrations/outcomes:", len(rows), "paired payload digests:", 2*len(rows))
    print("transitions:", total["transition"]["n"], "on time:", total["all"]["timely"],
          "strict:", total["all"]["strict"], "received before use:", sum(r["got_before_use"] for r in rows))
    print("registered before commit returned:", sum(r["reg_before_commit"] for r in rows))
    print("regular + ambiguous, per size, maximum:", {n: (v["ceiling"], v["n"]) for n, v in ceiling.items()})


if __name__ == "__main__":
    main()
