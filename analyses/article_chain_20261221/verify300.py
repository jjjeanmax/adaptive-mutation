"""Recount archived synthetic selections and deadlines without loading the evaluator."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from zlib import decompress

ROOT = Path(__file__).parent
UNKNOWN = "unknown"


def require(x):
    if not x:
        raise ValueError("archive consistency check failed")


def doc(name):
    return json.loads((ROOT / name).read_bytes())


def rows(suffix):
    payload = (ROOT / f"records300{suffix}.zb64").read_bytes().strip()
    require(sha256(payload).hexdigest() == doc(f"scores300{suffix}.json")["packet"])
    pack = json.loads(decompress(b64decode(payload, validate=True)))
    seen = set()
    for entry in pack["rows"]:
        row = dict(zip(pack["columns"], entry, strict=True))
        mode, size, b = (row[field] for field in ("mode", "size", "block"))
        name = row["kind" if suffix else "mechanism"]
        key = (mode, size, b, name, row.get("early", 0))
        require(key not in seen and b in range(32))
        seen.add(key)
        plan = b % 2
        equal = mode == "equal"
        require(row["actual"] == plan)
        require(row["sum"] == 11*b + 37 + 6*plan + size*(2*b + 4 + (0 if equal else 1+b%7)))
        seq = sorted(row["copies"])
        require([i for i,*_ in seq] == [0,1,2,3])
        require(all(v == 2*b + 7 + 6*x for _,x,v,_ in seq))
        pattern = "".join(str(x ^ plan) for _,x,_,_ in seq)
        require({"0000":"fixed","0011":"direct","0101":"queue","0111":"joint"}[pattern]
                == ("fixed" if equal else name))
        require(row["choice"] == (name if mode in ("complete","switch") else UNKNOWN))
        yield key, row
    require(len(seen) == (2560 if suffix else 1280))


def main():
    first = Counter()
    for (mode,size,b,name,_), r in rows(""):
        if mode != "complete":
            require(r["accepted"] == UNKNOWN)
            continue
        limit = min(r["gap1"], r["gap2"], r["queued"], 250_000_000)
        first[size,"ready"] += r["reply"] < min(limit, r["switched"])
        first[size,"sent"] += r["sent"] < limit
        first[size,"strict"] += r["accepted"] == name and r["applied"] < limit
    print(first)
    for size in (512,262144):
        group = doc("scores300.json")["counts"][f"complete/{size}"]
        require(first[size,"strict"] == group["strict"])
    pairs = defaultdict(dict)
    counts = defaultdict(Counter)
    for (mode,size,b,name,early), r in rows("c"):
        ok = r["final"] == name
        require(r["final"] == (name if mode == "complete" and r["checked"] is not None else UNKNOWN))
        valid = ok and r["used"] < min(250_000_000,r["queued"])
        cap = min(r["gap1"], r["gap2"])
        strict = valid and r["checked"] < cap
        final = valid and r["used"] < cap
        revoked = r["accepted"] != UNKNOWN and not ok
        if revoked:
            require(mode == "switch" and early and r["checked"] <= r["newver"] <= r["used"])
        counts[mode,size,early].update(n=1,timely=valid,strict=strict,strict_final=final,withdrew=revoked)
        pairs[mode,size,b,name][early] = (cap, r["checked"], r["used"], valid)
    saved = doc("scores300c.json")["stats"]
    require(len(counts) == 20 and len(pairs) == 1280)
    for (mode,size,early), tallies in counts.items():
        group = saved[f"{mode}/{size}/" + ("first" if early else "end")]
        require(tallies["n"] == 128 and all(group[k] == v for k,v in tallies.items()))
    cross = Counter()
    for (mode,size,b,name), p in pairs.items():
        require(set(p) == {0,1})
        if mode != "complete":
            continue
        limit = min(p[0][0],p[1][0])
        for col in (1,2):
            flags = tuple(p[j][3] and p[j][col] < limit for j in (0,1))
            cross[size,col,flags] += 1
    print(cross)
    groups = doc("sample300e.json")["groups"]
    for k,g in groups.items():
        require(sum(g.values()) == {"open":19,"early_open":18,"prior":122,"early_prior":118}[k.split("/")[0]])
    versions = doc("revision300e.json")["rows"]
    require(len(versions) == 31 and sum(bool(r["expected"]) for r in versions) == 24)
    require(sum(r["status"] == "matched" for r in versions) == 22)
    print("verified")


if __name__ == "__main__":
    main()
