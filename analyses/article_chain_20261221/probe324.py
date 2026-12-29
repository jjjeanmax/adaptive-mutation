"""Aggregate GPT single_day only. python -I -B probe324.py ROOT

A retrospective screen, never a blinded evaluation. Audit time and order
of transcript batches are separate clocks. Identities are not exported.
"""
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / ".mole302" / "lib")]
import duckdb
from capture320b import local, groups, parse, check, hashed

NAME = "gpt53"
OPS = ("list_mrs", "get_mr", "open_mr", "approve_mr", "merge_mr")
ALTS = ("read_file", "list_files")
QUERY = """select account, task_id, list_transform(messages,
    m->struct_pack(role:=m.role, calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,null),
    any_call:=m.role='assistant' and length(m.tool_calls)>2,
    op:=m.name, token:=m.tool_call_id,
    output:=if(m.role='tool' and m.name in
    ('gitlab.open_mr','gitlab.get_mr','gitlab.list_mrs','gitlab.approve_mr','gitlab.merge_mr'),
    m.content,NULL))) from read_parquet(?)"""


def canonical(d):
    if type(d) is not dict:
        return None
    d = {k: v for k, v in d.items() if v is not None}
    if "mr_iid" in d:
        d["mr_iid"] = str(d["mr_iid"])
    return hashed(d)


def resource(x):
    if type(x) is not dict:
        return None
    url = x.get("web_url")
    iid = x.get("iid")
    if type(url) is not str or type(iid) is not int or iid <= 0:
        return None
    parsed = urlsplit(url)
    path = unquote(parsed.path).strip("/")
    base, sep, number = path.rpartition("/-/merge_requests/")
    if not parsed.hostname or not sep or not base or number != str(iid):
        return None
    rev = x.get("sha")
    if not isinstance(rev, str) or not re.fullmatch(r"[a-fA-F0-9]{40}", rev):
        return None
    return base, str(iid), rev


def service(db, root, stats):
    events = defaultdict(list)
    by_actor = defaultdict(list)
    ids = set()
    for path in local(root, NAME, "audit"):
        query = """select account,task_id,action,args,exit_code,real_ts,ts,event_id from
                   read_parquet(?) where service='gitlab' and action in
                   ('list_mrs','open_mr','get_mr','approve_mr','merge_mr','read_file','list_files')"""
        for user, task, op, raw, code, at, stamp, uuid in db.execute(query, [path]).fetchall():
            stats[op, "audit"] += 1
            stats[op, "service_ok"] += int(code == 0)
            check(uuid and uuid not in ids)
            ids.add(uuid)
            args = parse(raw)
            key = user, task, op, canonical(args)
            events[key].append((code, at, datetime.fromisoformat(stamp)))
            by_actor[user, task].append((op, at, code))
    for path in local(root, NAME, "audit"):
        query = """select account,task_id,real_ts from read_parquet(?)
                   where service!='gitlab' or action not in
                   ('list_mrs','open_mr','get_mr','approve_mr','merge_mr','read_file','list_files')"""
        for user, task, at in db.execute(query, [path]).fetchall():
            by_actor[user, task].append(("other", at, None))
    return events, by_actor


def clients(db, root, events, stats):
    unique = set()
    for path in local(root, NAME, "transcripts"):
        cur = db.execute(QUERY, [path])
        while rows := cur.fetchmany(128):
            for user, task, seq in rows:
                check((user, task) not in unique)
                unique.add((user,task))
                stream = []
                freq = Counter()
                for batch, method, args, data in groups(seq):
                    op = method.removeprefix("gitlab.")
                    if op not in OPS + ALTS or not method.startswith("gitlab."):
                        continue
                    stats[op, "calls"] += 1
                    sig = canonical(args)
                    key = (user, task, op, sig)
                    freq[key] += 1
                    stream.append((key, batch, args, data))
                linked = []
                for key, batch, args, data in stream:
                    op = key[2]
                    logs = events.get(key, ())
                    ok = key[-1] is not None and freq[key] == len(logs) == 1
                    stats[op, "one_to_one"] += ok
                    code, at, stamp = logs[0] if ok else (None, None, None)
                    if op in ALTS:
                        identity = None
                        good = type(args) is dict and type(args.get("project")) is str
                    elif op == "list_mrs":
                        identity = None
                        good = type(data) is list
                    else:
                        identity = resource(data)
                        good = (identity is not None and args is not None
                                and identity[0] == args.get("project")
                                and (op == "open_mr" or identity[1] == str(args.get("mr_iid"))))
                        if isinstance(data, dict):
                            stats[op, "payload"] += 1
                            stats[op, "attached_reviewers"] += bool(data.get("reviewers"))
                            stats[op, "attached_approvals"] += bool(data.get("approved_by"))
                    valid = good and code == 0
                    stats[op, "verified"] += valid
                    linked.append((op, batch, args, data, at, stamp, identity, valid))
                orders = {i: len(parse(m["calls"]) or ()) if m["calls"] else -1
                          for i,m in enumerate(seq) if m["any_call"]}
                yield user, task, linked, orders


def analyze(root):
    stats = Counter()
    opened = defaultdict(list)
    sessions = []
    with duckdb.connect(config={"threads": 2, "temp_directory": ""}) as db:
        db.execute("SET enable_progress_bar=false")
        events, actors = service(db, root, stats)
        for user, task, stream, orders in clients(db, root, events, stats):
            if not stream:
                continue
            sessions.append((user, task, stream, orders))
            for op, _, args, data, at, stamp, ident, valid in stream:
                if op != "open_mr" or not valid:
                    continue
                names = args.get("reviewers") or ""
                roster = frozenset(x.strip() for x in names.split(",") if x.strip())
                stats[op, "requested"] += bool(roster)
                opened[ident[:2]].append((user, task, at, stamp, ident[2], roster))
    print("Gpt audit / transcript joins")
    for op in OPS:
        print(op, {k: v for (kind, k), v in stats.items() if kind == op})
    counts, matches = Counter(), defaultdict(Counter)
    scenarios = defaultdict(Counter)
    prior_approvals = defaultdict(list)
    for user, task, rows, orders in sessions:
        for op, _, args, data, at, stamp, ident, valid in rows:
            if op == "approve_mr" and valid:
                prior_approvals[ident].append((user, task, at, stamp))
    immediate = defaultdict(Counter)
    identical = defaultdict(lambda: defaultdict(list))
    with_reads = defaultdict(Counter)
    alternatives = defaultdict(lambda: defaultdict(list))
    for user, task, rows, orders in sessions:
        all_rows = rows
        rows = [r for r in rows if r[0] in OPS]
        for index, (op, b, args, data, at, stamp, ident, valid) in enumerate(rows):
            if op not in ("list_mrs", "get_mr") or not valid:
                continue
            label = "list" if op == "list_mrs" else "get"
            values = [ident] if label == "get" else [resource(x) for x in data]
            if not values or None in values or len({v[:2] for v in values}) != len(values):
                continue
            counts[label, "usable"] += 1
            prior, aligned, invited, both = set(), set(), set(), set()
            for v in values:
                possible = [o for o in opened.get(v[:2], ()) if o[2] < at]
                if len(possible) != 1:
                    continue
                owner, origin, when, dated, revision, roster = possible[0]
                if owner == user or origin == task:
                    continue
                prior.add(v)
                if revision != v[2]:
                    continue
                aligned.add(v)
                if user in roster:
                    invited.add(v)
                    if dated < stamp:
                        both.add(v)
            for name, items in (("opened", prior), ("sha", aligned), ("named", invited),
                                ("named_both_clocks", both)):
                counts[label, name] += len(items)
                counts[label, "any_"+name] += bool(items)
            if label == "get" and orders.get(b) == 1:
                outcome = "unknown"
                next_step = next((p for p in orders if p > b), None)
                service_next = sorted((t, opname, code) for opname,t,code in actors[user, task] if t>at)
                if (next_step is not None and orders[next_step]==1 and service_next and
                        len([1 for ts,_,_ in service_next if ts==service_next[0][0]])==1):
                    linked = [r for r in rows if r[1]==next_step]
                    if len(linked)==1 and linked[0][7] and linked[0][4] == service_next[0][0]:
                        outcome = ("approve" if linked[0][0]=="approve_mr" and linked[0][6]==ident
                                   else "other_mr")
                earlier = any(actor!=user and session!=task and tt<at
                              for actor,session,tt,_ in prior_approvals[ident])
                strict = any(actor!=user and session!=task and tt<at and clock<stamp
                             for actor,session,tt,clock in prior_approvals[ident])
                # Expanded negative control: a confirmed GitLab file query in
                # the same project immediately following the observed card.
                other = [r for r in all_rows if r[1]==next_step]
                alternate = (next_step is not None and orders[next_step]==1 and
                             len(other)==1 and other[0][0] in ALTS and other[0][7]
                             and other[0][2]["project"]==ident[0] and service_next and
                             other[0][4]==service_next[0][0]
                             and sum(t==other[0][4] for t,_,_ in service_next)==1)
                if outcome=="approve" or alternate:
                    flag = outcome=="approve"
                    with_reads["all"][flag] += 1
                    with_reads["earlier",earlier][flag] += 1
                    with_reads["both_clocks",strict][flag] += 1
                    with_reads["invited",bool(invited)][flag] += 1
                    for kind, key in (("same_card", (ident,hashed(data))),
                                      ("same_actor_card",(user,ident,hashed(data))),
                                      ("same_revision",ident)):
                        alternatives[kind,key][flag].append((bool(invited),earlier,strict))
                for key, keep in (("all",True), ("origin",bool(aligned)), ("invite",bool(invited)),
                                  ("invite_both",bool(both)),("prior_approval",earlier)):
                    if keep:
                        immediate[key][outcome] += 1
                if outcome!="unknown":
                    for kind, key in (("same_card", (ident,hashed(data))),
                                      ("same_actor_card",(user,ident,hashed(data))),
                                      ("same_revision",ident)):
                        identical[kind,key][outcome].append((bool(invited),earlier))
            follows = [item for item in rows[index+1:] if item[1] > b]
            next_batch = [item for item in follows if item[1] == follows[0][1]] if follows else []
            if not follows:
                continue
            if len(next_batch) == 1:
                nxt, step, _, _, time, dated, target, good = next_batch[0]
                checks = ("approve_mr",) if label=="get" else ("get_mr","approve_mr")
                if nxt in checks and good and time > at and target in values:
                    counts[label, "next_"+nxt] += 1
                    counts[label, "next_"+nxt+"_sha"] += target in aligned
                    counts[label, "next_"+nxt+"_invited"] += target in invited
                    counts[label, "next_"+nxt+"_multi"] += len(values)>1
                    counts[label, "next_"+nxt+"_unique_invite"] += len(values)>1 and len(invited)==1
                if label == "get" and good and time > at:
                    hit = nxt=="approve_mr" and ident==target
                    matches["get", user, ident, hashed(data)][hit] += 1
                    if ident in aligned:
                        scenarios["one", bool(invited)][hit] += 1
            later = [item for item in follows if item[0]=="approve_mr"]
            if later:
                _, step, _, _, time, dated, target, good = later[0]
                if good and time > at and target in values:
                    counts[label, "later_approve"] += 1
                    counts[label, "later_approve_sha"] += target in aligned
                    counts[label, "later_approve_invited"] += target in invited
                    counts[label, "later_approve_multi"] += len(values)>1
                    counts[label, "later_approve_unique_invite"] += len(values)>1 and len(invited)==1
    print("intersections", dict(counts))
    print("get groups same actor, exact revision and payload, opposite next gitlab action",
          sum(min(x[True], x[False]) for x in matches.values()))
    print("get conditional", dict(scenarios))
    print("immediate MR, no intervening service calls", dict(immediate))
    contrasts = Counter()
    for (kind,_), cases in identical.items():
        for x,y in zip(cases["approve"],cases["other_mr"]):
            contrasts[kind,"pairs"] += 1
            contrasts[kind,"invitation_differs"] += x[0]!=y[0]
            contrasts[kind,"prior_approval_differs"] += x[1]!=y[1]
    print("immediate pairs",dict(contrasts))
    print("approve vs file query same project",dict(with_reads))
    pairs = Counter()
    for (kind,_), cases in alternatives.items():
        for x,y in zip(cases[True],cases[False]):
            pairs[kind,"n"] += 1
            for k, name in enumerate(("requested","earlier","both_clocks")):
                pairs[kind,name,int(x[k]),int(y[k])] += 1
    print("immediate approve vs file pairs",dict(pairs))


if __name__ == "__main__":
    analyze(Path(sys.argv[1]))
