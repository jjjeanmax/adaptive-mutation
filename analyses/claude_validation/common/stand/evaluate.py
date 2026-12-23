"""Recount of the stand controls from the stored journals.

    python -X utf8 -B evaluate.py <evidence dir> [--out FILE]

Reads <evidence dir>/journals/*.jsonl.  Rules use three journals: the coordinator's declaration
(coordinator.jsonl), the final recipient (recipient-*.jsonl, one per recipient start) and the
load meter (meter.jsonl).  Client and service journals are hashed and listed as context only.
Records are joined only by recorded identifiers (run_id, block, session, task, operation, and
request_id for the meter), never by row position; duplicates and identifiers that the
coordinator did not declare are refused (exit 2).  Nothing is measured here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

DEADLINE_NS = 3_000_000_000
GAP_NS = 250_000_000
NORM_NS = 100_000_000
KEY = ("run_id", "block", "session", "task", "operation")
SIDES = ("regular", "additional")
RULE_ROLES = ("coordinator", "recipient", "meter")
CONTEXT_ROLES = ("client", "service")
EVIDENCE_KIND = "проверка программ на 127.0.0.1 (не опыт)"
REPO_ROOT = Path(__file__).resolve().parents[4]

RULES = {
    "join": "records are joined only by recorded identifiers (run_id, block, session, task, operation; "
            "request_id for background requests); every identifier must be declared by the coordinator; "
            "a duplicate declaration, open, part (same task, part, tick), request_id, block_open or "
            "(clock_id, seq) is refused; row position is never used",
    "clock": "all times of one task come from the recipient clock (clock_id) that recorded its open; "
             "mono_ns is time.monotonic_ns of that process taken when the line was recorded",
    "delivered": "delivered iff the recipient recorded parts 1, 2 and 3 (distinct; first receipt of each) "
                 "and mono_ns of the receipt completing the set <= mono_ns(open) + 3000000000 ns "
                 "(the deadline itself counts as in time)",
    "not_delivered": "not_delivered iff not delivered and the recipient's observation provably covers "
                     "[open, open + 3 s]: heartbeat/close events of the same clock with every gap "
                     "<= 250000000 ns from open until the first heartbeat or close with mono_ns >= deadline",
    "unknown_task": "otherwise unknown (observation lost or ended before the deadline, or no open recorded)",
    "norm": "per side: violated if any background request of that task in the block has status != ok or "
            "latency_ns > 100000000; else unknown if the meter's observation of the block is incomplete "
            "(no block_open/block_close, req_seq not 1..n, issued count differs, or a gap between "
            "block_open, request send times and block_open + duration > 250000000 ns); else held. "
            "Norm of the block = conjunction of both sides",
    "pair": "success iff regular delivered AND additional not_delivered AND norm held for both sides; "
            "three-valued conjunction: not_successful if any of these components is known false, "
            "otherwise unknown if any component is unknown",
}


class JoinError(Exception):
    pass


def _eid(r):
    return f"{r['clock_id']}:{r['seq']}"


def _key(r):
    return tuple(str(r.get(k)) for k in KEY)


def check_journal(name, recs):
    if not recs:
        raise JoinError(f"{name}: empty journal")
    for r in recs:
        for f in ("event", "role", "clock_id", "seq", "mono_ns", "wall_utc_ns"):
            if f not in r:
                raise JoinError(f"{name}: record without {f}")
    clocks = {r["clock_id"] for r in recs}
    roles = {r["role"] for r in recs}
    if len(clocks) != 1 or len(roles) != 1:
        raise JoinError(f"{name}: one journal must have one clock_id and one role")
    seqs = sorted(r["seq"] for r in recs)
    if seqs != list(range(1, len(recs) + 1)):
        raise JoinError(f"{name}: seq is not 1..n without repeats")
    by_seq = sorted(recs, key=lambda r: r["seq"])
    for a, b in zip(by_seq, by_seq[1:]):
        if b["mono_ns"] < a["mono_ns"]:
            raise JoinError(f"{name}: mono_ns decreases at seq {b['seq']}")
    return by_seq


def load_dir(evdir: Path):
    jdir = Path(evdir) / "journals"
    if not jdir.is_dir():
        raise JoinError("no journals directory")
    journals, meta = {}, []
    for p in sorted(jdir.glob("*.jsonl")):
        data = p.read_bytes()
        recs = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
        journals[p.name] = recs
        meta.append({"file": f"journals/{p.name}", "sha256": hashlib.sha256(data).hexdigest(),
                     "lines": len(recs)})
    return journals, meta


def _outcome_of_task(open_rec, events, observation):
    """open_rec: recipient open record; events: refusal/renewal/part records of this task on the
    same clock; observation: heartbeat/close records of that clock."""
    o = open_rec["mono_ns"]
    deadline = o + DEADLINE_NS
    first = {}
    for r in sorted(events, key=lambda r: r["seq"]):
        if r["event"] == "part" and r["part"] not in first:
            first[r["part"]] = r
    parts = [first[p] for p in sorted(first)]
    third = max(parts, key=lambda r: (r["mono_ns"], r["seq"])) if len(first) == 3 else None
    # observation coverage from open up to the deadline
    prev, max_gap, covered, last = o, 0, False, None
    for r in sorted((r for r in observation if r["seq"] > open_rec["seq"]), key=lambda r: r["seq"]):
        gap = r["mono_ns"] - prev
        if gap > GAP_NS:
            max_gap = max(max_gap, gap)
            break
        max_gap = max(max_gap, gap)
        prev, last = r["mono_ns"], r
        if r["mono_ns"] >= deadline:
            covered = True
            break
        if r["event"] == "close":
            break
    if third is not None and third["mono_ns"] <= deadline:
        outcome, reason = "delivered", "three distinct parts recorded by the recipient at or before the deadline"
    elif covered:
        outcome = "not_delivered"
        reason = ("observation covers the whole interval to the deadline and fewer than three parts arrived by it"
                  if third is None else "third part recorded after the deadline; observation covers the interval")
    else:
        outcome = "unknown"
        reason = "recipient observation ended or has a gap > 250 ms before the deadline"
    tick4 = [r for r in events if r.get("tick") == 4]
    res = {
        "outcome": outcome, "reason": reason,
        "recipient_clock_id": open_rec["clock_id"], "open_event": _eid(open_rec),
        "open_mono_ns": o, "deadline_mono_ns": deadline,
        "attempts": [{"event_id": _eid(r), "event": r["event"], "tick": r.get("tick"), "part": r.get("part"),
                      "status": r.get("status"), "mono_ns": r["mono_ns"],
                      "since_open_ms": round((r["mono_ns"] - o) / 1e6, 3)}
                     for r in sorted(events, key=lambda r: r["seq"])],
        "parts_distinct": sorted(first),
        "third_part": None if third is None else {
            "event_id": _eid(third), "tick": third.get("tick"), "mono_ns": third["mono_ns"],
            "since_open_ms": round((third["mono_ns"] - o) / 1e6, 3),
            "before_deadline_ms": round((deadline - third["mono_ns"]) / 1e6, 3)},
        "coverage": {"covers_deadline": covered, "max_gap_ns": max_gap,
                     "last_observation_event": None if last is None else _eid(last),
                     "last_observation_mono_ns": None if last is None else last["mono_ns"],
                     "last_observation_since_open_ms": None if last is None else round((last["mono_ns"] - o) / 1e6, 3)},
    }
    if third is not None and tick4:
        t4 = max(tick4, key=lambda r: r["mono_ns"])
        res["third_part_after_fourth_attempt"] = {
            "fourth_attempt_event": _eid(t4), "fourth_attempt_mono_ns": t4["mono_ns"],
            "third_part_tick": third.get("tick"),
            "after": third["mono_ns"] > t4["mono_ns"] and (third.get("tick") or 0) > 4,
            "before_or_at_deadline": third["mono_ns"] <= deadline}
    return res


def _norm_of(task_key, bo, bc, reqs):
    violations = []
    for r in reqs:
        v = r["status"] != "ok" or r["latency_ns"] > NORM_NS
        if bool(r.get("violation")) != v:
            raise JoinError(f"{r['request_id']}: recorded violation disagrees with the rule")
        if v:
            violations.append({"request_id": r["request_id"], "task": r["task"], "side": r["side"],
                               "status": r["status"], "latency_ns": r["latency_ns"], "event_id": _eid(r)})
    problems = []
    if bo is None:
        problems.append("no block_open")
    if bc is None:
        problems.append("no block_close")
    seqs = sorted(r["req_seq"] for r in reqs)
    if seqs != list(range(1, len(reqs) + 1)):
        problems.append("req_seq not 1..n")
    if bc is not None and bc.get("issued", {}).get(task_key[3]) != len(reqs):
        problems.append("issued count differs from recorded requests")
    if bo is not None and reqs:
        sent = sorted(r["sent_mono_ns"] for r in reqs)
        edges = [bo["mono_ns"]] + sent + [bo["mono_ns"] + bo["duration_ns"]]
        gmax = max(b - a for a, b in zip(edges, edges[1:]))
        if gmax > GAP_NS:
            problems.append(f"gap {gmax} ns > 250 ms")
    elif bo is not None:
        problems.append("no requests")
    if violations:
        state = "violated"
    elif problems:
        state = "unknown"
    else:
        state = "held"
    return {"state": state, "requests": len(reqs), "violations": violations, "incomplete": problems,
            "max_latency_ns": max((r["latency_ns"] for r in reqs), default=None)}


def _and3(values):
    if any(v is False for v in values):
        return "not_successful"
    if any(v is None for v in values):
        return "unknown"
    return "success"


def evaluate_journals(journals: dict) -> dict:
    by_role = {}
    seen_clock = set()
    for name in sorted(journals):
        recs = check_journal(name, journals[name])
        clock = recs[0]["clock_id"]
        if clock in seen_clock:
            raise JoinError(f"{name}: clock_id {clock} appears in two journals")
        seen_clock.add(clock)
        by_role.setdefault(recs[0]["role"], []).append((name, recs))
    for role in by_role:
        if role not in RULE_ROLES + CONTEXT_ROLES:
            raise JoinError(f"unknown role {role}")
    if len(by_role.get("coordinator", [])) != 1:
        raise JoinError("exactly one coordinator journal is required")

    # 1. declarations
    declared, block_sides = {}, {}
    for r in by_role["coordinator"][0][1]:
        if r["event"] != "declare":
            continue
        k = _key(r)
        if k in declared:
            raise JoinError(f"duplicate declaration {k}")
        bs = block_sides.setdefault(k[:2], {})
        if r["side"] not in SIDES or r["side"] in bs:
            raise JoinError(f"bad or duplicate side {r['side']} in {k[:2]}")
        bs[r["side"]] = k
        declared[k] = r
    for b, bs in block_sides.items():
        if set(bs) != set(SIDES):
            raise JoinError(f"block {b} must declare one regular and one additional task")

    def need_block(r, name):
        if (str(r.get("run_id")), str(r.get("block"))) not in block_sides:
            raise JoinError(f"{name}: undeclared run/block in {_eid(r)}")

    def need_task(r, name):
        k = _key(r)
        if k not in declared:
            raise JoinError(f"{name}: undeclared task identifiers in {_eid(r)}")
        if r.get("side") is not None and r["side"] != declared[k]["side"]:
            raise JoinError(f"{name}: side differs from declaration in {_eid(r)}")
        return k

    # 2. recipient journals
    opens, task_events, observation, part_keys = {}, {}, {}, set()
    for name, recs in by_role.get("recipient", []):
        clock = recs[0]["clock_id"]
        observation[clock] = []
        for r in recs:
            need_block(r, name)
            ev = r["event"]
            if ev in ("heartbeat", "close"):
                observation[clock].append(r)
            elif ev == "open":
                k = need_task(r, name)
                if k in opens:
                    raise JoinError(f"{name}: duplicate open of {k}")
                opens[k] = r
                task_events[k] = []
            elif ev in ("part", "refusal", "renewal"):
                k = need_task(r, name)
                if k not in opens or opens[k]["clock_id"] != clock or opens[k]["seq"] > r["seq"]:
                    raise JoinError(f"{name}: {ev} {_eid(r)} without an earlier open on the same clock")
                if ev == "part":
                    pk = (k, r["part"], r["tick"])
                    if pk in part_keys:
                        raise JoinError(f"{name}: duplicate part {pk}")
                    part_keys.add(pk)
                task_events[k].append(r)

    # 3. meter journals
    bopen, bclose, reqs, rids = {}, {}, {}, set()
    for name, recs in by_role.get("meter", []):
        for r in recs:
            ev = r["event"]
            if ev == "block_open":
                need_block(r, name)
                b = (r["run_id"], r["block"])
                if b in bopen:
                    raise JoinError(f"{name}: duplicate block_open {b}")
                listed = {(r["run_id"], r["block"], t["session"], t["task"], t["operation"]) for t in r["tasks"]}
                if listed != set(block_sides[b].values()):
                    raise JoinError(f"{name}: block_open {b} tasks differ from declaration")
                bopen[b] = r
            elif ev == "block_close":
                need_block(r, name)
                b = (r["run_id"], r["block"])
                if b not in bopen or b in bclose or bopen[b]["clock_id"] != r["clock_id"]:
                    raise JoinError(f"{name}: block_close {b} without its block_open")
                bclose[b] = r
            elif ev == "request":
                k = need_task(r, name)
                if r["request_id"] in rids:
                    raise JoinError(f"{name}: duplicate request_id {r['request_id']}")
                rids.add(r["request_id"])
                b = k[:2]
                if b not in bopen or bopen[b]["clock_id"] != r["clock_id"] or bopen[b]["seq"] > r["seq"]:
                    raise JoinError(f"{name}: request {r['request_id']} outside a block_open")
                reqs.setdefault(k, []).append(r)

    # 4. outcomes
    tasks, pairs = [], []
    for b in sorted(block_sides):
        res = {}
        for side in SIDES:
            k = block_sides[b][side]
            if k in opens:
                clock = opens[k]["clock_id"]
                t = _outcome_of_task(opens[k], task_events[k], observation[clock])
            else:
                t = {"outcome": "unknown", "reason": "no open recorded by any recipient"}
            norm = _norm_of(k, bopen.get(b), bclose.get(b), reqs.get(k, []))
            t = {"key": dict(zip(KEY, k)), "side": side, **t, "norm": norm}
            tasks.append(t)
            res[side] = t
        tri = {"delivered": True, "not_delivered": False, "unknown": None}
        ns = {"held": True, "violated": False, "unknown": None}
        comp = [tri[res["regular"]["outcome"]],
                None if res["additional"]["outcome"] == "unknown" else not tri[res["additional"]["outcome"]],
                ns[res["regular"]["norm"]["state"]], ns[res["additional"]["norm"]["state"]]]
        nb = [res[s]["norm"]["state"] for s in SIDES]
        pairs.append({"run_id": b[0], "block": b[1],
                      "regular": res["regular"]["outcome"], "additional": res["additional"]["outcome"],
                      "norm_regular": nb[0], "norm_additional": nb[1],
                      "norm_block": "violated" if "violated" in nb else ("unknown" if "unknown" in nb else "held"),
                      "pair_outcome": _and3(comp),
                      "violations": res["regular"]["norm"]["violations"] + res["additional"]["norm"]["violations"]})

    # 5. all events of the rule journals with keys and times
    events = []
    for role in RULE_ROLES:
        for name, recs in by_role.get(role, []):
            for r in recs:
                e = {"journal": f"journals/{name}", "event_id": _eid(r), "event": r["event"],
                     "mono_ns": r["mono_ns"], "wall_utc_ns": r["wall_utc_ns"],
                     "key": "|".join(_key(r)) if r.get("task") is not None else
                            ("|".join((str(r.get("run_id")), str(r.get("block")))) if r.get("run_id") else None)}
                for f in ("side", "tick", "part", "status", "hb", "request_id", "req_seq",
                          "sent_mono_ns", "answered_mono_ns", "latency_ns", "violation", "payload_sha256"):
                    if f in r and r[f] is not None:
                        e[f] = r[f]
                events.append(e)
    return {"tasks": tasks, "pairs": pairs, "events": events,
            "journals_used_by_rules": [f"journals/{n}" for role in RULE_ROLES for n, _ in by_role.get(role, [])],
            "journals_context_only": [f"journals/{n}" for role in CONTEXT_ROLES for n, _ in by_role.get(role, [])]}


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
            "recount_command": f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate.py {rel}",
            "constants": {"deadline_ns": DEADLINE_NS, "observation_gap_ns": GAP_NS, "norm_latency_ns": NORM_NS},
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
        print(f"{p['block']}: regular={p['regular']} additional={p['additional']} "
              f"norm={p['norm_block']} pair={p['pair_outcome']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
