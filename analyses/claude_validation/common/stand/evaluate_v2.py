"""Recount of the version-2 stand controls from the stored journals.

    python -X utf8 -B evaluate_v2.py <evidence dir> [--out FILE]

Reads <evidence dir>/journals/*.jsonl.  Rules use three kinds of journals: the coordinator's
closed table (coordinator.jsonl), the final recipient (one journal per recipient start) and the
load meter.  Client and service journals are hashed and listed as context only.  Nothing is
measured here.  Version-1 journals (without perf_ns) are refused; they are read by evaluate.py.

Exit 2 (refused) for structural faults: a record without the common fields, a journal with two
clocks or roles, one clock in two journals, a start record without clock information, a broken
coordinator journal, an identifier the coordinator did not declare, a duplicate declaration,
open or request_id, identifiers that are empty, repeated or carry a side or control name, an
open acknowledgement that disagrees with the recipient's open, a block_open that differs from the
declaration, or a recorded latency or class that disagrees with the rule.  A broken sequence
(gap, repeat, decreasing clock) in a recipient or meter journal is not refused: it makes the
outcomes that depend on that journal unknown.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True

DEADLINE_NS = 3_000_000_000
GAP_NS = 250_000_000
NORM_NS = 100_000_000
KEY = ("run_id", "block", "session", "task", "operation")
SIDES = ("regular", "additional")
RULE_ROLES = ("coordinator", "recipient", "meter")
CONTEXT_ROLES = ("client", "service")
BASE = ("event", "role", "clock_id", "seq", "perf_ns", "mono_ns", "wall_utc_ns")
NEG_CONDITIONS = ("coverage_to_deadline", "continuity_250ms", "sequence_integrity", "write_channel",
                  "no_unexplained_restart", "single_recipient_clock", "content_integrity")
EVIDENCE_KIND = "проверка программ на 127.0.0.1 (не опыт)"
VERSION = "stand-v2"
REPO_ROOT = Path(__file__).resolve().parents[4]

RULES = {
    "clocks": "every process records time.get_clock_info (monotonic, perf_counter, time) in its start record; "
              "intervals are differences of perf_ns of one process (one clock_id); readings of different "
              "clock_id are never subtracted or compared, and perf_ns, mono_ns and wall_utc_ns are never mixed; "
              "wall_utc_ns is context only. An interval D between two readings of one clock is known to within "
              "+/- u, u = perf_counter resolution of that process (the uncertainty of each boundary)",
    "compare": "a measured interval D is certainly <= L iff D + u <= L, certainly > L iff D - u > L, certainly "
               ">= L iff D - u >= L; otherwise the comparison is indeterminate",
    "join": "records are joined only by recorded identifiers (run_id, block, session, task, operation; "
            "request_id for background requests; clock_id and seq for acknowledgements); every identifier "
            "must be declared by the coordinator before the block starts; identifiers are non-empty strings, "
            "unique in the run and carry no side or control name; row position is never used",
    "sequence": "a journal has sequence integrity iff its seq values are exactly 1..n (no gap, no repeat) and "
                "perf_ns and mono_ns do not decrease in seq order",
    "parts": "a part counts for its task only if its number is 1, 2 or 3 and the SHA-256 of the received payload "
             "equals the digest the coordinator declared for (run_id, block, session, task, operation, part); "
             "a payload equal to the declared digest of another task or part is a foreign part, any other "
             "payload an unexpected part; both are integrity failures and never count",
    "delivered": "delivered iff the recipient journal holding the open has sequence integrity and recorded "
                 "matching parts 1, 2 and 3 (first matching receipt of each) and the receipt completing the set "
                 "satisfies D + u <= 3000000000 ns, D = perf_ns(receipt) - perf_ns(open) on that recipient clock "
                 "(the deadline itself counts as in time); if the set is complete and the comparison is "
                 "indeterminate, the task is unknown",
    "not_delivered": "not_delivered iff not delivered and every condition holds: coverage_to_deadline (a record "
                     "of the open's clock with D - u >= deadline and no close before it); continuity_250ms (every "
                     "gap between consecutive records of that clock from open up to that record satisfies "
                     "gap + u <= 250000000 ns); sequence_integrity (of that journal); write_channel (for each "
                     "part slot 1..3 a probe of this task recorded on that clock with D + u <= deadline and one "
                     "with D - u >= deadline, each acknowledged after fsync); no_unexplained_restart (no recipient "
                     "start names this clock as its predecessor unless the coordinator recorded restart_planned "
                     "for this clock before it recorded the successor's hello); single_recipient_clock (no record "
                     "with this task's identifiers on another recipient clock); content_integrity (no foreign or "
                     "unexpected part and no part number outside 1..3 for this task)",
    "unknown_task": "otherwise unknown; failed_conditions lists the conditions that did not hold",
    "request_class": "background request: exceeded if status != ok or latency - u > 100000000 ns; within if "
                     "latency + u <= 100000000 ns; otherwise indeterminate (u = perf_counter resolution of the meter)",
    "planned_norm": "per side, over the four planned requests declared by the coordinator: unknown if the meter "
                    "journal lacks sequence integrity; else violated if any planned request is exceeded; else "
                    "unknown if any planned request is missing (no record) or indeterminate; else held",
    "background_norm": "per side, over all background requests of the task (planned included): unknown if the "
                       "meter journal lacks sequence integrity; else violated if any request is exceeded; else "
                       "unknown if the observation is incomplete (no block_open or block_close, slots not exactly "
                       "1..scheduled, or a gap between block_open, send times and block end with gap + u > "
                       "250000000 ns) or any request is indeterminate; else held",
    "pair": "success iff regular delivered AND additional not_delivered AND planned norm held for both sides; "
            "three-valued conjunction: not_successful if any component is known false, otherwise unknown if "
            "any component is unknown. The background norm is reported and is not a component",
}


class JoinError(Exception):
    pass


def _eid(r):
    return f"{r['clock_id']}:{r['seq']}"


def _key(r):
    return tuple(r.get(k) for k in KEY)


def deadline_class(d, u):
    if d + u <= DEADLINE_NS:
        return "in_time"
    if d - u > DEADLINE_NS:
        return "late"
    return "indeterminate"


def request_class(status, latency, u):
    if status != "ok" or latency - u > NORM_NS:
        return "exceeded"
    if latency + u <= NORM_NS:
        return "within"
    return "indeterminate"


def _and3(values):
    if any(v is False for v in values):
        return "not_successful"
    if any(v is None for v in values):
        return "unknown"
    return "success"


# ------------------------------------------------------------------ journals

def load_dir(evdir: Path):
    jdir = Path(evdir) / "journals"
    if not jdir.is_dir():
        raise JoinError("no journals directory")
    journals, meta = {}, []
    for p in sorted(jdir.glob("*.jsonl")):
        data = p.read_bytes()
        recs = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
        journals[p.name] = recs
        meta.append({"file": f"journals/{p.name}", "sha256": hashlib.sha256(data).hexdigest(), "lines": len(recs)})
    return journals, meta


def check_journal(name, recs):
    """Structural checks (refused) and sequence integrity (reported).  Returns (records in seq
    order, integrity issues, start record)."""
    if not recs:
        raise JoinError(f"{name}: empty journal")
    for r in recs:
        if "perf_ns" not in r and "mono_ns" in r:
            raise JoinError(f"{name}: version-1 journal (no perf_ns); use evaluate.py")
        for f in BASE:
            if f not in r:
                raise JoinError(f"{name}: record without {f}")
    if len({r["clock_id"] for r in recs}) != 1 or len({r["role"] for r in recs}) != 1:
        raise JoinError(f"{name}: one journal must have one clock_id and one role")
    by_seq = sorted(recs, key=lambda r: (r["seq"], json.dumps(r, sort_keys=True)))
    issues = []
    cnt = Counter(r["seq"] for r in recs)
    rep = sorted(s for s, c in cnt.items() if c > 1)
    gaps = sorted(set(range(1, max(cnt) + 1)) - set(cnt))
    if rep:
        issues.append(f"repeated seq {rep}")
    if gaps:
        issues.append(f"missing seq {gaps}")
    if min(cnt) != 1:
        issues.append("seq does not start at 1")
    for a, b in zip(by_seq, by_seq[1:]):
        for f in ("perf_ns", "mono_ns"):
            if b[f] < a[f]:
                issues.append(f"{f} decreases at seq {b['seq']}")
    start = by_seq[0]
    if start["event"] != "start" or start["seq"] != 1:
        raise JoinError(f"{name}: first record is not the start record")
    try:
        u = int(start["clocks"]["perf_counter"]["resolution_ns"])
        start["clocks"]["monotonic"]["resolution_ns"]
    except (KeyError, TypeError, ValueError):
        raise JoinError(f"{name}: start record without clock information") from None
    if u < 1:
        raise JoinError(f"{name}: perf_counter resolution must be >= 1 ns")
    return by_seq, issues, start


def _opaque_ok(v, controls):
    """Non-empty string without surrounding blanks, not containing a side name and without a
    control name as one of its tokens (tokens = runs of letters and digits)."""
    if not isinstance(v, str) or not v or v != v.strip():
        return False
    low = v.lower()
    if any(s in low for s in SIDES):
        return False
    return not set(re.split(r"[^a-z0-9]+", low)) & controls


# ------------------------------------------------------------------ evaluation

def evaluate_journals(journals: dict) -> dict:
    by_role, seen_clock, clocks = {}, set(), {}
    for name in sorted(journals):
        recs, issues, start = check_journal(name, journals[name])
        clock = recs[0]["clock_id"]
        if clock in seen_clock:
            raise JoinError(f"{name}: clock_id {clock} appears in two journals")
        seen_clock.add(clock)
        role = recs[0]["role"]
        if role not in RULE_ROLES + CONTEXT_ROLES:
            raise JoinError(f"unknown role {role}")
        by_role.setdefault(role, []).append((name, recs))
        clocks[clock] = {"role": role, "journal": f"journals/{name}", "clocks": start["clocks"],
                         "python": start.get("python"), "platform": start.get("platform"),
                         "perf_uncertainty_ns": int(start["clocks"]["perf_counter"]["resolution_ns"]),
                         "previous_clock_id": start.get("previous_clock_id"),
                         "sequence_integrity": not issues, "integrity_issues": issues}
    if len(by_role.get("coordinator", [])) != 1:
        raise JoinError("exactly one coordinator journal is required")
    cname, crecs = by_role["coordinator"][0]
    if not clocks[crecs[0]["clock_id"]]["sequence_integrity"]:
        raise JoinError(f"{cname}: coordinator journal lacks sequence integrity")

    # 1. the coordinator's closed table
    run_starts = [r for r in crecs if r["event"] == "run_start"]
    if len(run_starts) != 1:
        raise JoinError("exactly one run_start is required")
    run_id = run_starts[0]["run_id"]
    blocks, declared, by_block, digests, planned_ids = {}, {}, {}, {}, {}
    block_start, restart_planned, hellos, acks = {}, {}, {}, {}
    used = Counter()
    controls = set()
    for r in crecs:
        ev = r["event"]
        if ev == "declare_block":
            if r["run_id"] != run_id or r["block"] in blocks or r["control"] in controls:
                raise JoinError(f"duplicate or foreign declare_block {_eid(r)}")
            blocks[r["block"]] = r
            controls.add(r["control"])
        elif ev == "declare":
            k = _key(r)
            if k[0] != run_id or k[1] not in blocks:
                raise JoinError(f"declare {_eid(r)} outside a declared block")
            if k in declared:
                raise JoinError(f"duplicate declaration {k}")
            bs = by_block.setdefault(k[1], {})
            if r.get("side") not in SIDES or r["side"] in bs:
                raise JoinError(f"bad or duplicate side in block {k[1]}")
            bs[r["side"]] = k
            declared[k] = r
            parts = {p["part"]: p["sha256"] for p in r.get("parts", [])}
            if sorted(parts) != [1, 2, 3] or len(r["parts"]) != 3:
                raise JoinError(f"declare {_eid(r)}: parts must be exactly 1, 2, 3")
            for n, d in parts.items():
                if d in digests:
                    raise JoinError(f"declare {_eid(r)}: digest of part {n} repeats another part")
                digests[d] = (k, n)
            pl = r.get("planned", [])
            if len(pl) != 4 or len({p["slot"] for p in pl}) != 4:
                raise JoinError(f"declare {_eid(r)}: exactly four planned requests with distinct slots")
            for p in pl:
                if p["request_id"] in planned_ids:
                    raise JoinError(f"duplicate planned request_id {p['request_id']}")
                planned_ids[p["request_id"]] = (k, p["slot"])
                used[("request_id", p["request_id"])] += 1
            for f in ("session", "task", "operation"):
                used[(f, r[f])] += 1
        elif ev == "block_start":
            if r["block"] not in blocks or r["block"] in block_start:
                raise JoinError(f"bad block_start {_eid(r)}")
            block_start[r["block"]] = r
        elif ev == "restart_planned":
            restart_planned.setdefault(r["previous_clock_id"], []).append(r)
        elif ev == "role_hello":
            hellos.setdefault(r["node_clock_id"], r)
        elif ev == "open_acknowledged":
            acks[_key(r)] = r
    for b in blocks:
        if set(by_block.get(b, {})) != set(SIDES):
            raise JoinError(f"block {b} must declare one regular and one additional task")
    forbidden = {str(c).lower() for c in controls}
    for b in blocks:
        if not _opaque_ok(b, forbidden):
            raise JoinError(f"block identifier {b!r} is not opaque")
    for (f, v), n in used.items():
        if n > 1:
            raise JoinError(f"{f} {v!r} is not unique in the run")
        if not _opaque_ok(v, forbidden):
            raise JoinError(f"{f} {v!r} is empty or not opaque")
    for k, r in declared.items():
        bs = block_start.get(k[1])
        if bs is not None and r["seq"] > bs["seq"]:
            raise JoinError(f"task {k} declared after its block started")
    side_of = {k: r["side"] for k, r in declared.items()}

    def need_task(r, name):
        k = _key(r)
        if k not in declared:
            raise JoinError(f"{name}: undeclared task identifiers in {_eid(r)}")
        return k

    # 2. recipient journals
    opens, task_recs, foreign_clock, strays = {}, {}, {}, []
    successors = {}
    rclocks = {}
    for name, recs in by_role.get("recipient", []):
        clock = recs[0]["clock_id"]
        rclocks[clock] = recs
        prev = recs[0].get("previous_clock_id")
        if prev:
            successors.setdefault(prev, []).append(clock)
        for r in recs:
            if r["event"] == "open":
                k = need_task(r, name)
                if k in opens:
                    raise JoinError(f"{name}: duplicate open of {k}")
                opens[k] = r
    for k, a in acks.items():
        o = opens.get(k)
        if o is None or o["clock_id"] != a["recipient_clock_id"] or o["seq"] != a["ack_seq"]:
            raise JoinError(f"open acknowledgement {_eid(a)} disagrees with the recipient's open")
    for clock, recs in rclocks.items():
        for r in recs:
            ev = r["event"]
            if ev in ("part", "refusal", "renewal", "probe", "reject"):
                k = _key(r)
                if k not in declared:
                    if ev == "reject":
                        strays.append(_eid(r))
                        continue
                    raise JoinError(f"undeclared task identifiers in {_eid(r)}")
                o = opens.get(k)
                if o is not None and o["clock_id"] == clock and o["seq"] < r["seq"]:
                    task_recs.setdefault(k, []).append(r)
                elif o is not None and o["clock_id"] != clock:
                    foreign_clock.setdefault(k, []).append(r)
                elif ev == "reject":
                    strays.append(_eid(r))
                else:
                    raise JoinError(f"{ev} {_eid(r)} without an earlier open on the same clock")

    def restart_explained(prev, succ):
        h = hellos.get(succ)
        return h is not None and any(p["seq"] < h["seq"] for p in restart_planned.get(prev, []))

    # 3. meter journals
    bopen, bclose, reqs, rids = {}, {}, {}, set()
    for name, recs in by_role.get("meter", []):
        mclock = recs[0]["clock_id"]
        u_m = clocks[mclock]["perf_uncertainty_ns"]
        for r in recs:
            ev = r["event"]
            if ev == "block_open":
                b = (r["run_id"], r["block"])
                if r["run_id"] != run_id or r["block"] not in blocks or b in bopen:
                    raise JoinError(f"{name}: undeclared or duplicate block_open {_eid(r)}")
                listed = {(run_id, r["block"], t["session"], t["task"], t["operation"]):
                          sorted((p["request_id"], p["slot"]) for p in t["planned"]) for t in r["tasks"]}
                want = {k: sorted((p["request_id"], p["slot"]) for p in declared[k]["planned"])
                        for k in by_block[r["block"]].values()}
                if listed != want:
                    raise JoinError(f"{name}: block_open {_eid(r)} differs from the declaration")
                bopen[b] = r
            elif ev == "block_close":
                b = (r["run_id"], r["block"])
                if b not in bopen or b in bclose or bopen[b]["clock_id"] != mclock:
                    raise JoinError(f"{name}: block_close {_eid(r)} without its block_open")
                bclose[b] = r
            elif ev == "request":
                k = need_task(r, name)
                rid = r["request_id"]
                if not isinstance(rid, str) or not rid or rid in rids:
                    raise JoinError(f"{name}: empty or duplicate request_id {rid!r}")
                rids.add(rid)
                b = k[:2]
                if b not in bopen or bopen[b]["clock_id"] != mclock or bopen[b]["seq"] > r["seq"]:
                    raise JoinError(f"{name}: request {rid} outside its block_open")
                if rid in planned_ids:
                    if planned_ids[rid] != (k, r["req_seq"]) or r.get("planned") is not True:
                        raise JoinError(f"{name}: planned request {rid} recorded with other key, slot or flag")
                elif r.get("planned"):
                    raise JoinError(f"{name}: request {rid} marked planned but not declared")
                if r["answered_perf_ns"] - r["sent_perf_ns"] != r["latency_ns"]:
                    raise JoinError(f"{name}: latency of {rid} is not answered - sent")
                if r.get("latency_uncertainty_ns") != u_m:
                    raise JoinError(f"{name}: uncertainty of {rid} differs from the meter clock")
                if r.get("class") != request_class(r["status"], r["latency_ns"], u_m):
                    raise JoinError(f"{name}: recorded class of {rid} disagrees with the rule")
                reqs.setdefault(k, []).append(r)

    # 4. outcomes
    tasks, pairs = [], []
    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):
        res = {}
        for side in SIDES:
            k = by_block[b][side]
            t = _task(k, declared[k], opens.get(k), task_recs.get(k, []), foreign_clock.get(k, []),
                      rclocks, clocks, digests, successors, restart_explained)
            t["norm"] = _norm(k, declared[k], bopen.get(k[:2]), bclose.get(k[:2]), reqs.get(k, []), clocks)
            t = {"control": blocks[b]["control"], "side": side, "key": dict(zip(KEY, k)),
                 "parts_declared": declared[k]["parts"], "planned_declared": declared[k]["planned"], **t}
            tasks.append(t)
            res[side] = t
        tri = {"delivered": True, "not_delivered": False, "unknown": None}
        ns = {"held": True, "violated": False, "unknown": None}
        comp = [tri[res["regular"]["outcome"]],
                None if res["additional"]["outcome"] == "unknown" else not tri[res["additional"]["outcome"]],
                ns[res["regular"]["norm"]["planned"]["state"]], ns[res["additional"]["norm"]["planned"]["state"]]]

        def conj(states):
            return "violated" if "violated" in states else ("unknown" if "unknown" in states else "held")

        pn = [res[s]["norm"]["planned"]["state"] for s in SIDES]
        bn = [res[s]["norm"]["background"]["state"] for s in SIDES]
        pairs.append({"control": blocks[b]["control"], "order": blocks[b]["order"], "run_id": run_id, "block": b,
                      "regular": res["regular"]["outcome"], "additional": res["additional"]["outcome"],
                      "planned_norm_regular": pn[0], "planned_norm_additional": pn[1], "planned_norm_block": conj(pn),
                      "background_norm_regular": bn[0], "background_norm_additional": bn[1],
                      "background_norm_block": conj(bn), "pair_outcome": _and3(comp),
                      "planned_violations": [v for s in SIDES for v in res[s]["norm"]["planned"]["violations"]],
                      "planned_missing": [m for s in SIDES for m in res[s]["norm"]["planned"]["missing"]],
                      "background_violations": [v for s in SIDES for v in res[s]["norm"]["background"]["violations"]]})

    # 5. every event of the rule journals with keys and times
    events = []
    for role in RULE_ROLES:
        for name, recs in by_role.get(role, []):
            for r in recs:
                e = {"journal": f"journals/{name}", "event_id": _eid(r), "event": r["event"],
                     "perf_ns": r["perf_ns"], "mono_ns": r["mono_ns"], "wall_utc_ns": r["wall_utc_ns"],
                     "key": "|".join(str(x) for x in _key(r)) if r.get("task") is not None else
                            ("|".join((str(r.get("run_id")), str(r.get("block")))) if r.get("block") else None)}
                for f in ("side", "control", "order", "tick", "part", "status", "hb", "request_id", "req_seq",
                          "planned", "sent_perf_ns", "answered_perf_ns", "latency_ns", "latency_uncertainty_ns",
                          "class", "payload_sha256", "reason", "kind", "previous_clock_id", "recipient_clock_id",
                          "ack_seq", "probe_id", "node_role", "node_clock_id"):
                    if f in r and r[f] is not None:
                        e[f] = r[f]
                events.append(e)
    return {"version": VERSION, "run_id": run_id, "tasks": tasks, "pairs": pairs, "clocks": clocks,
            "stray_records": strays, "events": events,
            "journals_used_by_rules": [f"journals/{n}" for role in RULE_ROLES for n, _ in by_role.get(role, [])],
            "journals_context_only": [f"journals/{n}" for role in CONTEXT_ROLES for n, _ in by_role.get(role, [])]}


def _task(k, decl, open_rec, recs, foreign, rclocks, clocks, digests, successors, restart_explained):
    if open_rec is None:
        return {"outcome": "unknown", "reason": "no open recorded by any recipient",
                "failed_conditions": ["open recorded"], "conditions": {}}
    clock = open_rec["clock_id"]
    u = clocks[clock]["perf_uncertainty_ns"]
    o = open_rec["perf_ns"]
    deadline = o + DEADLINE_NS

    def d(r):
        return r["perf_ns"] - o

    def ms(x):
        return round(x / 1e6, 4)

    want = {p["part"]: p["sha256"] for p in decl["parts"]}
    first, foreign_parts, unexpected, invalid = {}, [], [], []
    for r in recs:
        if r["event"] == "part":
            if r["payload_sha256"] == want.get(r["part"]):
                first.setdefault(r["part"], r)
            elif r["payload_sha256"] in digests:
                sk, sn = digests[r["payload_sha256"]]
                foreign_parts.append({"event_id": _eid(r), "part": r["part"], "tick": r.get("tick"),
                                      "payload_sha256": r["payload_sha256"],
                                      "content_of": {**dict(zip(KEY, sk)), "part": sn}})
            else:
                unexpected.append({"event_id": _eid(r), "part": r["part"], "payload_sha256": r["payload_sha256"]})
        elif r["event"] == "reject" and r.get("reason") == "part number":
            invalid.append({"event_id": _eid(r), "part": r.get("part")})
    third = max(first.values(), key=lambda r: (r["perf_ns"], r["seq"])) if len(first) == 3 else None
    third_class = deadline_class(d(third), u) if third is not None else None

    # coverage and continuity on the open's clock
    marks = [r for r in rclocks[clock] if r["seq"] > open_rec["seq"]]
    prev, max_gap, covered, last, closed = o, 0, False, None, False
    for r in marks:
        max_gap = max(max_gap, r["perf_ns"] - prev)
        prev, last = r["perf_ns"], r
        if d(r) - u >= DEADLINE_NS:
            covered = True
            break
        if r["event"] == "close":
            closed = True
            break
    continuity = max_gap + u <= GAP_NS
    # write channel per part slot
    channel = {}
    for n in (1, 2, 3):
        probes = [r for r in recs if r["event"] == "probe" and r.get("part") == n]
        early = next((r for r in probes if d(r) + u <= DEADLINE_NS), None)
        late = next((r for r in probes if d(r) - u >= DEADLINE_NS), None)
        channel[str(n)] = {"early_probe": None if early is None else _eid(early),
                           "late_probe": None if late is None else _eid(late),
                           "late_probe_since_open_ms": None if late is None else ms(d(late)),
                           "ok": early is not None and late is not None}
    succ = [{"clock_id": s, "explained": restart_explained(clock, s)} for s in successors.get(clock, [])]
    conditions = {
        "coverage_to_deadline": covered,
        "continuity_250ms": continuity,
        "sequence_integrity": clocks[clock]["sequence_integrity"],
        "write_channel": all(c["ok"] for c in channel.values()),
        "no_unexplained_restart": all(s["explained"] for s in succ),
        "single_recipient_clock": not foreign,
        "content_integrity": not (foreign_parts or unexpected or invalid),
    }
    failed = [c for c in NEG_CONDITIONS if not conditions[c]]
    if not conditions["sequence_integrity"]:
        outcome, reason = "unknown", "recipient journal lacks sequence integrity"
    elif third is not None and third_class == "in_time":
        outcome, reason = "delivered", "matching parts 1, 2, 3 recorded by the recipient at or before the deadline"
    elif third is not None and third_class == "indeterminate":
        outcome, reason = "unknown", "third matching part within the clock uncertainty of the deadline"
    elif not failed:
        outcome = "not_delivered"
        reason = ("fewer than three matching parts by the deadline; every condition of a negative outcome holds"
                  if third is None else "third matching part after the deadline; every condition holds")
    else:
        outcome, reason = "unknown", "negative outcome not established: " + ", ".join(failed)
    res = {
        "outcome": outcome, "reason": reason, "failed_conditions": failed, "conditions": conditions,
        "recipient_clock_id": clock, "uncertainty_ns": u, "open_event": _eid(open_rec),
        "open_perf_ns": o, "deadline_perf_ns": deadline,
        "records": [{"event_id": _eid(r), "event": r["event"], "tick": r.get("tick"), "part": r.get("part"),
                     "status": r.get("status"), "reason": r.get("reason"), "perf_ns": r["perf_ns"],
                     "since_open_ms": ms(d(r)), "payload_sha256": r.get("payload_sha256")} for r in recs],
        "parts_matching": sorted(first),
        "foreign_parts": foreign_parts, "unexpected_parts": unexpected, "invalid_part_numbers": invalid,
        "third_part": None if third is None else {
            "event_id": _eid(third), "tick": third.get("tick"), "perf_ns": third["perf_ns"],
            "since_open_ns": d(third), "before_deadline_ns": DEADLINE_NS - d(third), "deadline_class": third_class},
        "coverage": {"covers_deadline": covered, "closed_before_deadline": closed, "max_gap_ns": max_gap,
                     "last_observation_event": None if last is None else _eid(last),
                     "last_observation_since_open_ms": None if last is None else ms(d(last))},
        "write_channel": channel,
        "successor_starts": succ,
        "records_on_other_recipient_clocks": [{"event_id": _eid(r), "event": r["event"], "reason": r.get("reason"),
                                               "part": r.get("part")} for r in foreign],
    }
    tick4 = [r for r in recs if r.get("tick") == 4]
    if third is not None and tick4:
        t4 = max(tick4, key=lambda r: r["perf_ns"])
        res["third_part_after_fourth_attempt"] = {
            "fourth_attempt_event": _eid(t4), "third_part_tick": third.get("tick"),
            "after": third["perf_ns"] > t4["perf_ns"] and (third.get("tick") or 0) > 4,
            "since_fourth_attempt_ms": ms(third["perf_ns"] - t4["perf_ns"])}
    return res


def _norm(k, decl, bo, bc, reqs, clocks):
    def view(r):
        return {"request_id": r["request_id"], "task": r["task"], "side": decl["side"], "slot": r["req_seq"],
                "planned": r["planned"],
                "status": r["status"], "latency_ns": r["latency_ns"],
                "uncertainty_ns": r["latency_uncertainty_ns"], "class": r["class"], "event_id": _eid(r)}

    mclock = bo["clock_id"] if bo is not None else None
    integrity = clocks[mclock]["sequence_integrity"] if mclock else True
    by_id = {r["request_id"]: r for r in reqs}
    planned, missing = [], []
    for p in sorted(decl["planned"], key=lambda p: p["slot"]):
        r = by_id.get(p["request_id"])
        if r is None:
            missing.append(p["request_id"])
        else:
            planned.append(r)
    p_exc = [r for r in planned if r["class"] == "exceeded"]
    p_ind = [r for r in planned if r["class"] == "indeterminate"]
    if not integrity:
        p_state = "unknown"
    elif p_exc:
        p_state = "violated"
    elif missing or p_ind or bo is None:
        p_state = "unknown"
    else:
        p_state = "held"
    problems = []
    if bo is None:
        problems.append("no block_open")
    if bc is None:
        problems.append("no block_close")
    slots = sorted(r["req_seq"] for r in reqs)
    n_sched = (bc or {}).get("scheduled", {}).get(k[3])
    if n_sched is None or slots != list(range(1, n_sched + 1)):
        problems.append(f"slots are not exactly 1..scheduled ({len(slots)} recorded, scheduled {n_sched})")
    if bo is not None:
        u = clocks[mclock]["perf_uncertainty_ns"]
        edges = [bo["perf_ns"]] + sorted(r["sent_perf_ns"] for r in reqs) + [bo["perf_ns"] + bo["duration_ns"]]
        gmax = max(b - a for a, b in zip(edges, edges[1:]))
        if gmax + u > GAP_NS:
            problems.append(f"gap {gmax} ns + u > 250 ms")
    b_exc = [r for r in reqs if r["class"] == "exceeded"]
    b_ind = [r for r in reqs if r["class"] == "indeterminate"]
    if not integrity:
        b_state = "unknown"
    elif b_exc:
        b_state = "violated"
    elif problems or b_ind:
        b_state = "unknown"
    else:
        b_state = "held"
    return {
        "meter_clock_id": mclock, "meter_sequence_integrity": integrity,
        "planned": {"state": p_state, "declared": [p["request_id"] for p in sorted(decl["planned"], key=lambda p: p["slot"])],
                    "recorded": [view(r) for r in planned], "missing": missing,
                    "violations": [view(r) for r in p_exc], "indeterminate": [view(r) for r in p_ind]},
        "background": {"state": b_state, "requests": len(reqs), "incomplete": problems,
                       "violations": [view(r) for r in sorted(b_exc, key=lambda r: r["req_seq"])],
                       "indeterminate": [view(r) for r in b_ind],
                       "max_latency_ns": max((r["latency_ns"] for r in reqs), default=None)},
    }


# ------------------------------------------------------------------ files

def _rel(evdir: Path) -> str:
    p = Path(evdir).resolve()
    try:
        return p.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return "<outside repository>/" + p.name


def evaluate_dir(evdir) -> dict:
    journals, meta = load_dir(Path(evdir))
    core = evaluate_journals(journals)
    rel = _rel(Path(evdir))
    roles = {n: (recs[0]["role"], recs[0]["clock_id"]) for n, recs in journals.items()}
    for m in meta:
        m["role"], m["clock_id"] = roles[Path(m["file"]).name]
    return {"evidence_kind": EVIDENCE_KIND, "evidence_dir": rel,
            "recount_command": f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate_v2.py {rel}",
            "constants": {"deadline_ns": DEADLINE_NS, "observation_gap_ns": GAP_NS, "norm_latency_ns": NORM_NS},
            "negative_outcome_conditions": list(NEG_CONDITIONS),
            "rules": RULES, "journals": meta, **core}


def dumps(result: dict) -> str:
    """Indented JSON, but one line per event so the stored file stays small."""
    body = dict(result)
    events = body.pop("events", [])
    text = json.dumps(body, ensure_ascii=False, indent=1, sort_keys=True)
    lines = ",\n".join("  " + json.dumps(e, ensure_ascii=False, sort_keys=True) for e in events)
    return text[:-2] + ',\n "events": [\n' + lines + "\n ]\n}\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        result = evaluate_dir(a.evidence_dir)
    except JoinError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    text = dumps(result)
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    for p in result["pairs"]:
        print(f"{p['control']}: regular={p['regular']} additional={p['additional']} "
              f"planned_norm={p['planned_norm_block']} background_norm={p['background_norm_block']} "
              f"pair={p['pair_outcome']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
