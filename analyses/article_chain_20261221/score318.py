"""Independent, post-capture analysis for PLAN318. Python 3.12 -I -B score318.py."""
import base64
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from typing import NamedTuple
import zlib

HERE = Path(__file__).resolve().parent
PLAN = "c127a87cd2bd7b39f162cb945cfe5c06dd9cd463c2282d2a3e723055ade43c6e"
CASES = ("regular", "ambiguous", "changed", "cancel", "lost", "foreign", "unfinished")
SIZES = (40, 2000)
METHODS = ("unknown", "order", "use", "linked", "cautious")
PAIRS = (((0, 0), (0, 3)), ((0, 0), (0, 5)), ((3, 3), (3, 5)), ((5, 5), (5, 3)))
DESIGN = {item for pair in PAIRS for item in pair}
BLOCKS = 12
COUNT = BLOCKS * len(DESIGN)
DEADLINE = 250_000_000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unpack(name, hashes):
    data = base64.b64decode((HERE / name).read_bytes().strip(), validate=True)
    stream = zlib.decompressobj()
    raw = stream.decompress(data) + stream.flush()
    require(stream.eof and not stream.unused_data, f"invalid compressed object: {name}")
    hashes[name] = sha256(raw).hexdigest()
    rows = json.loads(raw)["rows"]
    require(type(rows) is list and len(rows) == COUNT * len(CASES) * len(SIZES), name)
    return rows


class Event(NamedTuple):
    sid: int
    block: int
    operation: tuple
    role: int
    cohort: str
    masks: list
    timely: bool
    strict: bool
    times: dict


def integers(*values):
    return all(type(x) is int and x >= 0 for x in values)


def validated(pred, truth):
    """Match by key, never by wall-clock proximity or the order of role labels."""
    forecasts = {}
    for sid, ver, start, sent, got, reg, masks in pred:
        key = sid, ver
        require(integers(sid, ver, start, sent, got, reg) and key not in forecasts, key)
        require(type(masks) is list and len(masks) == len(METHODS)
                and integers(*masks) and all(0 < x <= 63 for x in masks) and masks[0] == 63, key)
        if sent:
            require(start <= sent <= got <= reg, key)
        else:
            require(got == reg == 0 and masks == [63] * len(METHODS), key)
        forecasts[key] = start, sent, got, reg, masks

    sessions = defaultdict(dict)
    for sid, ver, case, n, block, grant, used, role, start, applied, end, bare, checked in truth:
        key = sid, ver
        require(integers(sid, ver, n, block, grant, used, role, start, applied, end, bare)
                and key in forecasts and case in CASES and n in SIZES and checked is True, key)
        require(1 <= ver <= COUNT and block == (ver - 1) // len(DESIGN), key)
        require(0 < start <= applied <= end and (grant, used) in DESIGN, key)
        extra = (grant == used) if case == "ambiguous" else (grant != used)
        require(role == (used if extra else 0), key)
        since, sent, got, reg, masks = forecasts.pop(key)
        require(start == since, key)
        sessions[sid][ver] = (case, n), block, (grant, used), role, start, applied, end, bare, sent, got, reg, masks
    require(not forecasts and len(sessions) == len(CASES) * len(SIZES), "unmatched observations")

    groups = {}
    for sid, rows in sessions.items():
        require(set(rows) == set(range(1, COUNT + 1)), sid)
        group = rows[1][0]
        require(group not in groups, group)
        group_rows = groups[group] = []
        prev_end = 0
        prev_role = None
        for ver in range(1, COUNT + 1):
            ident, block, op, role, start, applied, end, bare, sent, got, reg, masks = rows[ver]
            require(ident == group and prev_end <= start, (sid, ver))
            cohort = "initial" if prev_role is None else "continued" if prev_role == role else "transition"
            prev_end, prev_role = end, role
            # A late decision still counts for exclusions. Equal send/receipt fails both deadlines.
            timely = bool(sent and got > sent and reg < min(start + DEADLINE, applied))
            strict = timely and reg - start < bare
            times = dict(use=applied-start, finish=end-start, bare=bare)
            if sent:
                times.update(send=sent-start, transit=got-sent, register=reg-start,
                             lead=applied-reg, bare_lead=bare-(reg-start))
            group_rows.append(Event(sid, block, op, role, cohort, masks, timely, strict, times))
        for b in range(BLOCKS):
            require({r.operation for r in group_rows if r.block == b} == DESIGN, (sid, b))
    return groups


def summarize(rows):
    n = len(rows)
    methods = {}
    for i, method in enumerate(METHODS):
        correct = excluded = timely = strict = 0
        for e in rows:
            expected = 1 << e.role
            if e.masks[i] == expected:
                correct += 1
                timely += e.timely
                strict += e.strict
            elif not e.masks[i] & expected:
                excluded += 1
        safe = n > 0 and excluded * 20 <= n
        methods[method] = dict(correct=correct, excluded=excluded, uncertain=n-correct-excluded,
                               timely=timely, strict=strict,
                               passed=safe and 5 * timely >= 4 * n,
                               passed_strict=safe and 5 * strict >= 4 * n)
    return dict(n=n, received=sum("register" in e.times for e in rows),
                timely=sum(e.timely for e in rows), strict=sum(e.strict for e in rows),
                methods=methods)


def phases(rows):
    result = summarize(rows)
    result["by_role"] = {str(role): summarize([e for e in rows if e.role == role])
                         for role in sorted({e.role for e in rows})}
    return result


def compare(rows):
    index = {(e.sid, e.block, e.operation): e for e in rows}
    keys = sorted({(e.sid, e.block) for e in rows})
    result = {}
    for a, b in PAIRS:
        pairs = [(index[s, k, a], index[s, k, b]) for s, k in keys]
        different = sum(l.role != r.role for l, r in pairs)
        counts = {}
        for i, name in enumerate(METHODS):
            both = [(l, r) for l, r in pairs
                    if l.masks[i] == 1 << l.role and r.masks[i] == 1 << r.role]
            counts[name] = dict(correct=len(both),
                                timely=sum(l.timely and r.timely for l, r in both),
                                strict=sum(l.strict and r.strict for l, r in both))
        # The two comparisons for grant 0 share one observation per block.
        result[f"{a[0]}:{a[1]}-{b[1]}"] = dict(n=len(pairs), different_roles=different, methods=counts)
    return result


def latency(rows):
    values = defaultdict(list)
    for e in rows:
        for name, value in e.times.items():
            values[name].append(value)
    result = {}
    for name, items in values.items():
        items.sort()
        n = len(items)
        result[name] = dict(n=n, minimum=items[0], p50=items[(50*n-1)//100],
                            p95=items[(95*n-1)//100], maximum=items[-1])
    return result


def describe(rows):
    result = {cohort: phases([e for e in rows if e.cohort == cohort])
              for cohort in ("initial", "transition", "continued")}
    result["all"] = phases(rows)
    result["pairs"] = compare(rows)
    result["latency_ns"] = latency(rows)
    result["tied_send_receive"] = sum(e.times.get("transit") == 0 for e in rows)
    return result


def same_observables(groups, n):
    """Empirical upper limit for one forced label per fixed size, grant and use."""
    classes = defaultdict(Counter)
    for case in ("regular", "ambiguous"):
        for e in groups[case, n]:
            classes[e.operation][str(e.role)] += 1
    return dict(n=sum(c.total() for c in classes.values()),
                ceiling=sum(max(c.values()) for c in classes.values()),
                classes={f"{g}:{u}": dict(c) for (g, u), c in classes.items()})


def main():
    hashes = {"PLAN318.md": sha256((HERE / "PLAN318.md").read_bytes().replace(b"\r\n", b"\n")).hexdigest()}
    require(hashes["PLAN318.md"] == PLAN, "plan changed")
    groups = validated(unpack("records318.zb64", hashes), unpack("outcomes318.zb64", hashes))
    result = dict(sha256=hashes, deadline_ns=DEADLINE, quantiles="nearest rank",
                  groups={c: {str(n): describe(groups[c, n]) for n in SIZES} for c in CASES},
                  total=describe([e for g in groups.values() for e in g]),
                  regular_ambiguous={str(n): same_observables(groups, n) for n in SIZES})
    path = HERE / "scores318.json"
    payload = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    if path.exists():
        require(path.read_text(encoding="utf-8") == payload, "saved scores differ")
    else:
        with path.open("x", encoding="utf-8", newline="\n") as f:
            f.write(payload)
    print("case, rows, linked correct, excluded, timely, strict, timely transitions / all transitions")
    for case, sizes in result["groups"].items():
        for n, data in sizes.items():
            arm = data["all"]["methods"]["linked"]
            trans = data["transition"]
            print(case, n, arm["correct"], arm["excluded"], arm["timely"], arm["strict"],
                  trans["methods"]["linked"]["timely"], "/", trans["n"])


if __name__ == "__main__":
    main()
