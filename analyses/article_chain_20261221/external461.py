"""Recheck EXTERNAL461 from published diagrams, in memory, without fetching linked content."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from urllib.parse import quote
from urllib.request import build_opener, HTTPRedirectHandler
from uuid import UUID

REPO = "center-for-threat-informed-defense/attack-flow"
REV = "5f904bb759786d57268e0517a360add8a8c50243"
TREE = f"https://api.github.com/repos/{REPO}/git/trees/{REV}?recursive=1"
AFB = f"https://raw.githubusercontent.com/{REPO}/{REV}/corpus/"
STIX = "https://center-for-threat-informed-defense.github.io/attack-flow/corpus/"
NERVE = "MITRE NERVE"
BEE = "DFIR - BumbleBee Round 2"


def check(ok, label):
    if not ok:
        raise ValueError(f"Verification failed — {label}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def read(url):
    with build_opener(NoRedirect).open(url, timeout=30) as response:
        body = response.read(2_000_001)
    check(len(body) <= 2_000_000, "response size")
    return json.loads(body), sha256(body).hexdigest()


def nerve(a, b, h1, h2):
    check(h1 == "6c683c3c18c566acba6206205e903934d77f2e44338b1004c3fb0a1e6586ee90", "NERVE AFB")
    check(h2 == "7c2dec8eb23818d86fe90a770f580917ebbc0ada436a7f52545fed477636673d", "NERVE STIX")
    groups = [defaultdict(Counter), defaultdict(Counter)]
    differences = Counter()
    for key, x in a.items():
        y = b[key]
        check(all(x.get(k) == y.get(k) for k in ("name", "description", "technique_id")), "metadata")
        ttp = dict(x["ttp"])
        check(ttp["tactic"] == x["tactic_id"] and ttp["technique"] == x["technique_id"], "AFB ttp")
        if x["tactic_id"] != y["tactic_id"]:
            differences[x["tactic_id"], ttp["tactic"], y["tactic_id"]] += 1
        for g, row in zip(groups, (x, y)):
            g[row["execution_start"]][row["tactic_id"]] += 1
    check(differences == {("TA0007", "TA0007", "TA0009"): 2, ("TA0001", "TA0001", "TA0003"): 1},
          "tactic_id, ttp.tactic, STIX tactic_id")
    check(len(a) == 33 and len(groups[0]) == 7, "NERVE sample")
    print("NERVE tactic_id / ttp.tactic / STIX tactic_id", dict(differences))
    for start in sorted(groups[0]):
        print(start, *(sorted(g[start].values(), reverse=True) for g in groups))
    limits = [sum(max(c.values()) for c in g.values()) for g in groups]
    check(limits == [16, 13], "time-only bounds")
    print("NERVE upper bounds", limits)


def measure(name):
    check(name and "/" not in name and "\\" not in name, "filename")
    afb, h1 = read(AFB + quote(name) + ".afb")
    objects = afb["objects"]
    rows = [o for o in objects if o["id"] == "action"]
    if dict(objects[0]["properties"])["scope"] != "incident":
        return len(rows), None, None
    stix, h2 = read(STIX + quote(name) + ".json")
    exported = [o for o in stix["objects"] if o["type"] == "attack-action"]
    a = {UUID(o["instance"]): dict(o["properties"]) for o in rows}
    b = {UUID(o["id"].removeprefix("attack-action--")): o for o in exported}
    check(len(a) == len(rows) == len(b) == len(exported) and a.keys() == b.keys(), "one-to-one IDs")
    counts = Counter()
    for key, x in a.items():
        y = b[key]
        start, end = x.get("execution_start"), x.get("execution_end")
        check((start, end) == (y.get("execution_start"), y.get("execution_end")), "times")
        check(not end or start, "end without start")
        counts["both" if end else "start" if start else "neither"] += 1
        if start:
            check(name in (NERVE, BEE), "unexpected dated incident")
        if end:
            if name == NERVE:
                check((start, end) == ("2024-01-04T10:00:00.000Z", "2024-01-05T08:00:00.000Z"), "interval")
            else:
                check(start.startswith("1970-") and end.startswith("1970-"), "calendar")
        u, v = x.get("tactic_id") or None, y.get("tactic_id") or None
        if u == v:
            counts["same" if u else "empty"] += 1
        else:
            counts["different" if u and v else "afb_only" if u else "stix_only"] += 1
            counts["changed_diagrams"] = 1
    if name == NERVE:
        check(counts["both"] == 2, "NERVE full intervals")
        nerve(a, b, h1, h2)
    return len(rows), counts, h2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="verify the complete survey")
    parser.add_argument("--nerve", action="store_true", help="check only the NERVE pair")
    args = parser.parse_args()
    if args.nerve:
        measure(NERVE)
        return
    if not args.verify:
        parser.error("select --verify or --nerve")
    tree, _ = read(TREE)
    check(not tree["truncated"] and tree["sha"] == REV, "tree revision")
    names = [e["path"][7:-4] for e in tree["tree"]
             if e["path"].startswith("corpus/") and e["path"].endswith(".afb")]
    check(len(names) == len(set(names)) == 41 and NERVE in names, "corpus")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(measure, names))
    check(sum(n for n, _, _ in results) == 952, "all actions")
    incidents = [(n, c, h) for n, c, h in results if c is not None]
    check(len(incidents) == 25 and sum(n for n, _, _ in incidents) == 465, "incidents")
    hashes = "".join(h for _, _, h in incidents)
    digest = sha256(hashes.encode("ascii")).hexdigest()
    check(digest == "574eafbec7b59f0abdbb3f20f1efa4ab2c620083fc80f4fd9fdb2280366b4a04", "STIX digest")
    stats = sum((c for _, c, _ in incidents), Counter())
    check(stats == Counter(neither=419, start=39, both=7, same=366, different=11,
                           stix_only=74, empty=14, changed_diagrams=15), "aggregate counts")
    print("41 diagrams, 952 actions. 25 incident diagrams, 465 actions", dict(stats))
    print("STIX SHA-256", digest)


if __name__ == "__main__":
    main()
