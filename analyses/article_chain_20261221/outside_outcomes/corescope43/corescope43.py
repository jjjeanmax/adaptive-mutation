"""Audit event order, CI eligibility and object equality in three related public merges."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.request import urlopen


API = "https://api.github.com/repos/dborup/CoreScope/"
SNAPSHOT = Path(__file__).with_name("public.json")
# (merge event, Git object, pull request head). The second merge parent binds the checks.
MERGES = {
    261: (32532754484, "5e889a88bd8c40824478f5ff2c8ffaaa0c1dada2", "4688f5bfa0d36713be31aecc6f32a56e35e92f92"),
    275: (32533260665, "ecc450594d970baaab9e8c125ea409992d6f1ee3", "079cc7eeed430e84c0d6c550d53e780c147bb4f7"),
    293: (32563232724, "4f1de049002a7768367123d7fc2fbf0aba4acfd8", "643012483ca53051c181da7559548a2067ab7f62"),
}
COMMENTS = {261: [5999949988, 6000136556, 6000202398], 275: [6000202791], 293: []}
NAMES = {"Go Build & Test": "build", "Playwright E2E Tests": "e2e",
         "Build & Publish Docker Image": "image"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    with urlopen(API + path, timeout=30) as reply:
        require(reply.status == 200 and 'rel="next"' not in reply.headers.get("Link", ""), "partial response")
        raw = reply.read(12_000_001)
        require(len(raw) <= 12_000_000, "size limit")
        return json.loads(raw)


def collect():
    # Keep neither text, file names nor identifiers of accounts.
    accounts, trees, records = set(), {}, []
    for number, (event, sha, head) in MERGES.items():
        timeline = read(f"issues/{number}/timeline?per_page=100")
        merge, = (r for r in timeline if r.get("event") == "merged")
        require(merge["id"] == event and merge["commit_id"] == sha, "unexpected merge")
        accounts.add(merge["actor"]["id"])
        notes = {}
        for cid in COMMENTS[number]:
            note, = (r for r in timeline if r.get("event") == "commented" and r["id"] == cid)
            accounts.add(note["actor"]["id"])
            notes[str(cid)] = note["created_at"]
        meta = read("git/commits/" + sha)
        base, tip = (p["sha"] for p in meta["parents"])
        require(meta["sha"] == sha and tip == head, "unexpected merge parents")
        checks = read(f"commits/{head}/check-runs?filter=all&per_page=100")
        require(len(checks["check_runs"]) == checks["total_count"], "missing checks")
        runs = []
        for r in checks["check_runs"]:
            kind = NAMES.get(r["name"].split(" ", 1)[-1])
            if kind:
                require(r["head_sha"] == head and r["app"]["slug"] == "github-actions", "wrong check source")
                runs.append(dict(id=r["id"], kind=kind, result=r["conclusion"], end=r["completed_at"]))
        for revision in (base, sha):
            if revision in trees:
                continue
            source = meta if revision == sha else read("git/commits/" + revision)
            root = source["tree"]["sha"]
            tree = read(f"git/trees/{root}?recursive=1")
            require(source["sha"] == revision and root == tree["sha"] and not tree["truncated"], "partial tree")
            files = {f["path"]: [f["mode"], f["sha"]] for f in tree["tree"] if f["type"] != "tree"}
            trees[revision] = (tree["sha"], files)
        require(trees[sha][0] == meta["tree"]["sha"], "unexpected tree")
        records.append(dict(number=number, merge_event=event, merge=sha, first=base, head=head,
                            merged=merge["created_at"], notes=notes, checks=sorted(runs, key=lambda r:r["id"])))
    changed = set()
    for r in records:
        a, b = [trees[r[key]][1] for key in ("first", "merge")]
        changed.update(p for p in set(a) | set(b) if a.get(p) != b.get(p))
    paths = sorted(changed)
    objects = {rev:dict(tree=root, entries=[files.get(p) for p in paths])
               for rev, (root, files) in trees.items()}
    return dict(account_count=len(accounts), merges=records, snapshots=objects)


def delta(later, earlier):
    def instant(s):
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    return int((instant(later) - instant(earlier)).total_seconds())


def verify(data):
    require(data["account_count"] == 1, "unexpected account boundary")
    a, b, c = data["merges"]
    require(b["first"] == a["merge"], "intervening commit")
    trees = data["snapshots"]
    require(set(trees) == {r[key] for r in (a, b, c) for key in ("first", "merge")}, "missing revision")
    lengths = set()
    seen = {}
    for snapshot in trees.values():
        entries = snapshot["entries"]
        lengths.add(len(entries))
        require(re.fullmatch("[0-9a-f]{40}", snapshot["tree"]), "malformed tree")
        for item in entries:
            if item is not None:
                mode, sha = item
                require(re.fullmatch("[0-7]{6}", mode) and re.fullmatch("[0-9a-f]{40}", sha), "malformed object")
        require(seen.setdefault(snapshot["tree"], entries) == entries, "same tree, different entries")
    require(len(lengths) == 1 and 0 not in lengths, "inconsistent path sets")
    changed = []
    checks = []
    ids = set()
    for r, number in zip((a, b, c), MERGES):
        require(r["number"] == number and (r["merge_event"], r["merge"], r["head"]) == MERGES[number],
                "wrong merge or head")
        require(set(r["notes"]) == set(map(str, COMMENTS[number])), "missing report")
        ends = {kind:[] for kind in NAMES.values()}
        for check in r["checks"]:
            require(check["id"] not in ids, "repeated check")
            ids.add(check["id"])
            if check["result"] == "success":
                ends[check["kind"]].append(delta(check["end"], r["merged"]))
        # Earliest successful completion on the exact head, including retries.
        first = {k:min(times) if times else None for k, times in ends.items()}
        checks.append(dict(pr=number, success_offset_s=first,
                           before=sum(t is not None and t < 0 for t in first.values())))
        left, right = (trees[r[k]]["entries"] for k in ("first", "merge"))
        changed.append({i for i, (x, y) in enumerate(zip(left, right, strict=True)) if x != y})
    require(set.union(*changed) == set(range(lengths.pop())), "unused path")
    m1, m2, m3 = (r["merged"] for r in (a, b, c))
    require(delta(m3, m2) > 0 and delta(m2, m1) > 0, "merge order")
    def equal_paths(src, dst, subset):
        return sum(trees[src]["entries"][i] == trees[dst]["entries"][i] for i in subset)
    original, revert, reapply = changed
    return dict(account_count=data["account_count"], checks=checks,
                revert_after_s=delta(m2, m1), reapply_after_revert_s=delta(m3, m2),
                review_before_s=delta(m1, a["notes"]["5999949988"]),
                initial_note_after_revert_s=delta(a["notes"]["6000136556"], m2),
                corrections_after_revert_s=[delta(a["notes"]["6000202398"], m2),
                                            delta(b["notes"]["6000202791"], m2)],
                path_counts=list(map(len, changed)), intersection=len(original & revert & reapply),
                reverted_paths=equal_paths(a["first"], b["merge"], original),
                original_tree_restored=trees[a["first"]]["tree"] == trees[b["merge"]]["tree"],
                intervening_changes=len(original) - equal_paths(b["merge"], c["first"], original),
                exact_reapplications=equal_paths(a["merge"], c["merge"], original & reapply),
                first_merge_tree_repeated=trees[a["merge"]]["tree"] == trees[c["merge"]]["tree"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    saved = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    if args.live:
        require(collect() == saved, "live data differ from archive")
    print(json.dumps(verify(saved), indent=2))
