"""Confirm the previous comparison and re-evaluate the key used by Plane.

python -B plane339c.py [--write]
"""
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import sys

import plane339 as m
from plane339 import READ, EDIT, MOVE, NEW, before, available, different, text, decode, require
import plane339b as b


def fingerprint(obj):
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(raw.encode()).digest()


def issue(args, op):
    if op == READ:
        return args.get("ticket_id") or args.get("issue_id")
    return args.get("issue_id")


def linked(inputs):
    calls = m.audit(inputs["audit"])
    rows = m.pl.scan_parquet(inputs["audit"]).filter(
        (m.pl.col("service") == "plane") & m.pl.col("action").is_in(m.OPS))
    by = {(e.w, e.sid, e.op, e.t): e for group in calls.values() for e in group}
    stats = Counter()
    for w, s, op, t, raw, parent, marked in rows.select(
            "account", "task_id", "action", "real_ts", "args",
            "parent_event_id", "is_malicious").collect().iter_rows():
        e = by[w, s, op, t]
        a = decode(raw)
        a = a if isinstance(a, dict) else {}
        e.issue = issue(a, op)
        e.reply_project = e.content = e.query = e.complete = None
        e.explicit = False
        if op == MOVE:
            stats["attempts"] += 1
            stats["marked"] += bool(marked)
        if op in (EDIT, MOVE):
            stats["parent"] += bool(parent)
        if op == NEW:
            name = a.get("name")
            tag = re.match(r"^([A-Z][A-Z0-9]*-\d+)(?::|\s|$)", name) if text(name) else None
            if tag:
                e.issue = tag.group(1)
                e.explicit = True

    seen = set()
    for w, s, steps in m.receipts(inputs["transcripts"]):
        require((w, s) not in seen)
        seen.add((w, s))
        found = defaultdict(list)
        for k, step in enumerate(steps):
            batch = decode(step["batch"])
            if not isinstance(batch, list):
                continue
            ids = Counter(v.get("id") for v in batch if isinstance(v, dict))
            replies = defaultdict(list)
            for item in steps[k+1:]:
                if item["role"] != "tool":
                    break
                replies[item["token"]].append(item)
            for v in batch:
                f = v.get("function", {})
                if f.get("name") not in m.NAMES:
                    continue
                op = f["name"].split(".")[1]
                args = f.get("arguments")
                args = decode(args) if isinstance(args, str) else args
                token = v.get("id")
                reply = replies[token]
                obj = None
                if token and ids[token] == len(reply) == 1 and reply[0]["method"] == f["name"]:
                    obj = decode(reply[0]["card"])
                found[op].append((k, args, obj))
        for op, group in found.items():
            logged = calls.get((w, s, op), ())
            if len(group) != len(logged):
                continue
            for e, (k, args, obj) in zip(logged, group):
                if not isinstance(args, dict) or e.project != args.get("project_id"):
                    continue
                if op != NEW and (not text(e.issue) or issue(args, op) != e.issue):
                    continue
                if op == MOVE and (not text(e.desired) or args.get("state") != e.desired):
                    continue
                e.batch = k
                if op == MOVE:
                    e.no_separate_edit = not found.get(EDIT)
                if not e.success or not isinstance(obj, dict):
                    continue
                if op == NEW and text(obj.get("id")):
                    e.issue = obj["id"]
                if not text(obj.get("project_id")) or obj.get("id") != e.issue:
                    continue
                if not text(obj.get("state")) or obj.get("status") not in (None, obj["state"]):
                    continue
                e.reply_project = obj["project_id"]
                e.query = fingerprint({i:v for i,v in args.items() if i != "sender"})
                e.content = fingerprint({i:v for i,v in obj.items() if i != "comments"})
                e.complete = fingerprint(obj)
                e.state = obj["state"]
                e.updater = obj.get("updated_by")
                e.assigned = obj.get("assignee")
        ordered = sorted((e for op in m.OPS for e in calls.get((w, s, op), ())
                          if e.batch is not None), key=lambda e: e.t)
        for i, e in enumerate(ordered):
            e.next_request = next((y for y in ordered[i+1:] if y.batch > e.batch), None)
    return list(by.values()), stats


def original(inputs, model):
    calls = m.audit(inputs["audit"])
    m.bind(inputs["transcripts"], calls)
    all_calls = [e for group in calls.values() for e in group]
    check = m.compare(all_calls)
    frozen = json.loads((m.HERE/("plane339b.json" if model.startswith("qwen") else
                                  "plane339.json")).read_bytes())
    require(all(frozen[n] == v for n, v in check.items()))
    return all_calls


def in_window(r, prev, after):
    return not before(r, prev) and not before(after, r)


def differences(rows, x, prev, after, edits, unbound, later, missing):
    for r in later:
        if not (before(after, r) and different(r, after)):
            continue
        if any(in_window(z, prev, r) for z in edits):
            continue
        if r.state != x.desired or r.updater != x.w:
            alternatives = [z for z in unbound if in_window(z, prev, r)]
            rows["additional_disagrees"] += 1
            rows["possible_other_project"] += bool(alternatives)
            rows["different_author_matched"] += any(
                z.success and z.w == r.updater and before(after,z) and before(z,r)
                for z in alternatives)
            rows["unknown_creation_in_window"] += any(in_window(z, prev, r) for z in missing)
            return
    return


def matched(rows, x, readers, edits, unknown):
    # Both requests and returned snapshots agree. Exclude all visible alternative mutations.
    first = [r for r in readers if (r.w, r.sid) == (x.w, x.sid) and available(r, x)]
    second = [r for r in readers if different(r, x) and available(r, x)]
    rows["candidate_both"] += bool(first and second)
    pairs = [(r, t) for r in first for t in second
             if r.content == t.content and r.query == t.query and
             r.state != x.desired and r.reply_project == x.reply_project and
             not any(in_window(z, r, x) or in_window(z, t, x) for z in edits + unknown)]
    if not pairs:
        return
    # Prefer the nearest two eligible observations, without using assignment to break ties.
    r, t = max(pairs, key=lambda pair: (min(y.t for y in pair), pair[0].t, pair[1].t))
    require(r.assigned == t.assigned)
    rows["matched"] += 1
    complete = r.complete == t.complete
    rows["full"] += complete
    rows["full_correct"] += complete and r.assigned == x.w
    rows["full_reversed"] += complete and r.assigned == t.w
    rows["full_unassigned"] += complete and not text(r.assigned)
    rows["full_own_reply_before_change"] += complete and before(r,x) and r.batch < x.batch
    rows["full_other_reply_before_change"] += complete and before(t,t.next_request) and before(t.next_request,x)
    rows["different_reply"] += not complete
    rows["correct" if r.assigned == r.w else "reversed" if r.assigned == t.w
         else "abstain"] += 1


def compare(calls, old=False):
    by, changes, missing = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in calls:
        day = r.u.date()
        if text(r.issue):
            by[day, r.issue].append(r)
            if r.op != READ:
                changes[day, r.issue].append(r)
        elif r.op == NEW and r.success:
            missing[day].append(r)
    counts, pair, problems = Counter(), Counter(), Counter()
    seen = set()
    for x in calls:
        if (x.op != MOVE or not text(x.issue) or not text(x.desired) or not x.sender
                or x.batch is None or (old and not x.key)):
            continue
        key = x.u.date(), x.issue
        rows = [r for r in by[key] if not old or r.project == x.project]
        earlier = [r for r in rows if r.op == READ and r.state and before(r,x)]
        later = [r for r in rows if r.op == READ and r.state and different(r,x) and before(x,r)]
        if not earlier or not later:
            continue
        prev, after = max(earlier, key=lambda r:r.t), min(later, key=lambda r:r.t)
        if any(not before(y,prev) for y in earlier if y != prev) or any(
                not before(after,y) for y in later if y != after):
            continue
        other = m.coalesced(x, rows)
        edits = [r for r in changes[key] if r not in (x,other) and (
            not old or r.project == x.project or (not r.key and r.op in (MOVE,EDIT)))]
        if any(in_window(z, prev, after) for z in edits):
            continue
        counts["windows"] += 1
        if prev.state == x.desired or not (x.success and x.state == after.state == x.desired
                                           and after.updater == x.updater == x.w):
            continue
        if not old and not (prev.reply_project == x.reply_project == after.reply_project):
            counts["inconsistent_project"] += 1
            continue
        counts["verified"] += 1
        seen.add((x.w, x.sid, x.t))
        unknown = missing[key[0]]
        alt = [r for r in changes[key] if r not in (x,other) and r not in edits]
        differences(problems, x, prev, after, edits, alt, later, unknown)
        if old:
            continue
        if any(in_window(z, prev, after) for z in unknown):
            counts["unknown_create"] += 1
            continue
        counts["strict"] += 1
        counts["strict_bound"] += available(prev,x) and available(x,after)
        counts["strict_distinct"] += (different(prev,x) and different(prev,after)
                                        and available(prev,x) and available(x,after))
        if available(x,after):
            matched(pair, x, earlier, edits, unknown)
    return dict(counts=counts, pairs=pair, extra=problems), seen


def run():
    b.check_code()
    require(b.digest(m.MANIFEST) == b.MANIFEST)
    out = {}
    manifest = json.loads(m.MANIFEST.read_bytes())["files"]
    for name in sorted(k for k in manifest if k.endswith("_single_day")):
        inputs = {}
        for group in ("audit","transcripts"):
            inputs[group] = []
            for item in manifest[name][group]:
                file = (m.ROOT/item["path"]).resolve(strict=True)
                require(file.is_relative_to(m.ROOT) and file.stat().st_size == item["bytes"])
                with file.open("rb") as f:
                    require(file_digest(f, "sha256").hexdigest() == item["sha256"])
                inputs[group].append(file)
        summary = {}
        if name.startswith(("kimi","qwen")):
            prior, orig = compare(original(inputs, name), old=True)
            require(prior["counts"]["verified"] == (35 if name.startswith("kimi") else 72))
            summary["prior"] = prior
        records, stats = linked(inputs)
        result, now = compare(records)
        if "prior" in summary:
            summary["overlap"] = len(orig & now)
        summary.update(inputs=stats, corrected=result)
        out[name] = summary
        print(name, dict(result["counts"]), dict(result["pairs"]), flush=True)
        del records
    return dict(models=out, manifest=b.MANIFEST, rule=b.RULE)


if __name__ == "__main__":
    require(sys.argv[1:] in ([],["--write"]))
    dest = m.HERE/"plane339c.json"
    data = run()
    if sys.argv[1:] and dest.exists():
        # Expanded counters must not change any original subset.
        previous = json.loads(dest.read_bytes())
        for name, result in previous["models"].items():
            current = data["models"][name]
            for k, v in result["corrected"]["pairs"].items():
                require(current["corrected"]["pairs"][k] == v)
            current = json.loads(json.dumps(current))
            current["corrected"]["pairs"] = result["corrected"]["pairs"]
            require(current == result)
    raw = json.dumps(data, sort_keys=True, indent=2)+"\n"
    dest = m.HERE/"full339c.json"
    if sys.argv[1:]:
        with dest.open("x", encoding="utf-8", newline="\n") as f:
            f.write(raw)
    require(dest.read_text(encoding="utf-8") == raw)
