"""Format consistency on completed responses only. No incident labels."""
from collections import defaultdict
import json
from pathlib import Path
import sys

import capture221 as a
from phase_request_handler_history import (CATALOG, DESCRIBE, FORWARD, OPEN,
                                           READ_REMOTE, UNKNOWN, UNMAPPED, handler)


DEST = a.HERE / "format261b.json"
FIT = ("train", "validation")
KINDS = {"GET": (UNKNOWN, DESCRIBE, CATALOG, READ_REMOTE, UNMAPPED),
         "POST": (UNKNOWN, OPEN, FORWARD, UNMAPPED)}
MIN_RECORDS, MIN_FAMILIES = 10, 3


def require(condition):
    if not condition:
        raise ValueError("invalid format evidence")


def pins():
    files = (Path(__file__), Path(a.__file__), Path(a.ARCH.p.__file__),
             Path(a.REF.__file__), a.LAB / "phase_request_handler_history.py")
    return {f.name:a.pin(f.read_bytes().replace(b"\r\n", b"\n")) for f in files}


def sources():
    return {"r04":a.R04, **{name:rec[1] for name, rec in a.REF.ARCHIVES.items()}}


def check_fields(method, size, ok, kind):
    require(type(method) is str and method in KINDS)
    require(type(size) is int and size >= 0 and type(ok) is bool)
    require(type(kind) is int and kind in KINDS[method])


def records(runs, *, training):
    for run in runs:
        family = run["family"] if training else None
        if training:
            require(type(family) in (str, int) and family != "")
        for _, _, event in a.ARCH.p.events(run):
            if event["target"] == "peer":
                continue
            method, size = event["method"], event["bytes"]
            status = event["status"]
            require(type(status) is int and 100 <= status <= 599)
            ok = 200 <= status < 300
            kind = handler(method, event["path"])
            check_fields(method, size, ok, kind)
            require(kind != UNKNOWN)
            yield (method, size), family, ok, kind


def summarize(rows):
    groups = defaultdict(lambda: [0, set(), set(), set()])
    for key, family, ok, kind in rows:
        cell = groups[key]
        cell[0] += 1
        cell[1].add(family)
        cell[2].add(ok)
        cell[3].add(kind)
    return groups


def learn(train, validation):
    rules = []
    for method, size in sorted(train.keys() & validation.keys()):
        x, y = train[method, size], validation[method, size]
        if min(x[0], y[0]) < MIN_RECORDS or min(len(x[1]), len(y[1])) < MIN_FAMILIES:
            continue
        bits, kinds = x[2] | y[2], x[3] | y[3]
        if len(bits) != 1:
            continue
        rules.append(dict(method=method, size=size, ok=next(iter(bits)),
                          kind=next(iter(kinds)) if len(kinds) == 1 else UNKNOWN,
                          records=[x[0], y[0]], families=[len(x[1]), len(y[1])]))
    return rules


def validate_rules(rules):
    require(type(rules) is list and rules)
    result = {}
    for row in rules:
        require(type(row) is dict and row.keys() ==
                {"method", "size", "ok", "kind", "records", "families"})
        method, size, ok, kind = (row[k] for k in ("method", "size", "ok", "kind"))
        check_fields(method, size, ok, kind)
        for field in ("records", "families"):
            require(type(row[field]) is list and len(row[field]) == len(FIT))
        for part, n, f in zip(FIT, row["records"], row["families"], strict=True):
            require(type(n) is int and MIN_RECORDS <= n <= a.N[part])
            require(type(f) is int and MIN_FAMILIES <= f <= min(n, 18))
        require((method, size) not in result)
        result[method, size] = ok, kind
    require(list(result) == sorted(result))
    for index, part in enumerate(FIT):
        require(sum(r["records"][index] for r in rules) <= a.N[part])
    return result


def compare(rows, rules):
    n = matched = kinds = wrong_bit = wrong_kind = 0
    for key, _, ok, kind in rows:
        n += 1
        if key in rules:
            bit, code = rules[key]
            matched += 1
            wrong_bit += bit != ok
            if code != UNKNOWN:
                kinds += 1
                wrong_kind += code != kind
    return dict(n=n, bit_checked=matched, bit_errors=wrong_bit,
                kind_checked=kinds, kind_errors=wrong_kind)


def checksum(payload):
    return a.pin(a.pack(payload).encode())


def decode(document):
    require(type(document) is dict and document.keys() == {"payload", "sha256"})
    payload = document["payload"]
    require(type(payload) is dict and payload.keys() == {"pins", "sources", "rules", "checks"})
    require(document["sha256"] == checksum(payload))
    require(payload["pins"] == pins() and payload["sources"] == sources())
    checks = payload["checks"]
    require(type(checks) is dict and checks.keys() == set(a.PARTS))
    for name, item in checks.items():
        require(type(item) is dict and item.keys() ==
                {"n", "bit_checked", "bit_errors", "kind_checked", "kind_errors"})
        require(all(type(v) is int for v in item.values()) and item["n"] == a.N[name])
        require(0 <= item["bit_errors"] <= item["bit_checked"] <= item["n"])
        require(0 <= item["kind_errors"] <= item["kind_checked"] <= item["bit_checked"])
    return validate_rules(payload["rules"])


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def table():
    """Verify local code and aggregates only. Do not reopen any archive."""
    return decode(json.loads(DEST.read_bytes(), object_pairs_hook=unique))


def build(folder):
    version = pins()
    training = []
    for part in FIT:
        counts = summarize(records(a.source(folder, part), training=True))
        require(sum(cell[0] for cell in counts.values()) == a.N[part])
        training.append(counts)
    rules = learn(*training)
    fixed = validate_rules(rules)
    checks = {part:compare(records(a.source(folder, part), training=False), fixed)
              for part in a.PARTS}
    payload = dict(pins=version, sources=sources(), rules=rules, checks=checks)
    doc = dict(payload=payload, sha256=checksum(payload))
    require(decode(doc) == fixed)
    return doc


if __name__ == "__main__":
    require(len(sys.argv) == 2 or sys.argv[2:] == ["--write"])
    result = build(Path(sys.argv[1]))
    print(a.verify_or_write(DEST, result, len(sys.argv) == 3))
    print(len(table()), result["payload"]["checks"])
