"""Recount of the version-3 stand from the stored journals.

    python -X utf8 -B evaluate_v3.py <evidence dir> [--out FILE]

Reads <evidence dir>/journals/*.jsonl of ONE mode.  Rules use the coordinator's closed table
(coordinator.jsonl), the final recipient (one journal per recipient start) and the load meter;
client and service journals are schema-checked and listed as context.  Nothing is measured here.

Three levels of findings:
* REFUSED (exit 2, no output): no journals; a journal without records, with two clocks or roles,
  without a start record, of another version or of another mode than the coordinator declared;
  one clock in two journals; any fault in the coordinator journal (schema, sequence, closed
  table: undeclared or repeated identifiers, identifiers that are not opaque, a task declared
  after its block started, a window that differs from the mode).
* INTEGRITY FAILURE (exit 3, the evaluation is written with integrity.accepted = false): a record
  of another journal refused by the schema check (unknown event type, missing or additional
  field, wrong type), a recorded latency, class or violation flag that disagrees with the
  recomputation from the raw marks, a recorded in_window that disagrees with the readings, a reply
  recorded by the coordinator (readiness, open confirmation, coverage confirmation, session check,
  session end) that disagrees with the record it names, a deadline_covered record the recount does
  not confirm, a meter block_open that differs from the declaration, a record with undeclared or
  repeated identifiers.  Every journal with such a failure loses journal_integrity: no task on
  that recipient clock is 'delivered' or 'not_delivered', and a norm measured by that meter is
  never 'held' (an exceedance recomputed from the raw marks stays 'violated').  A pair is never
  'success' while integrity is not accepted.
* Outcomes (exit 0 when integrity is accepted).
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
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import stand_common_v3 as sc  # noqa: E402

DEADLINE_NS = sc.DEADLINE_MS * 1_000_000
GAP_NS = sc.GAP_MS * 1_000_000
NORM_NS = sc.NORM_MS * 1_000_000
KEY = ("run_id", "block", "session", "task", "operation")
SIDES = ("regular", "additional")
RULE_ROLES = ("coordinator", "recipient", "meter")
CONTEXT_ROLES = ("client", "service")
NEG_CONDITIONS = ("journal_integrity", "open_confirmation", "coverage_to_deadline", "marks_bound",
                  "continuity_250ms", "write_channel", "no_unexplained_restart", "single_recipient_clock",
                  "content_integrity")
EVIDENCE_KIND = "проверка программ на 127.0.0.1 (не опыт)"
VERSION = "stand-v3"
REPO_ROOT = Path(__file__).resolve().parents[4]
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")

RULES = {
    "modes": "one evaluation covers one mode; every record carries 'mode'; the coordinator's declare_mode fixes "
             "window_ns (controls-3500: 3500 ms, wire56-3300: 3300 ms), deadline_ns 3000 ms, period_ns 100 ms and the "
             "planned slot map before any block; every block_open must use that window",
    "schema": "every record of every journal is checked against SCHEMA (common fields, event type known for its "
              "role, exact field set, field types); a refused record is never used by any rule and is an "
              "integrity failure (in the coordinator journal: the recount is refused)",
    "clocks": "intervals are differences of two readings of one clock of one process (one clock_id); readings of "
              "different processes are never subtracted or compared. Task time: monotonic readings of the "
              "recipient (mono_ns; origin open_mono_ns), u = monotonic resolution of that recipient process. "
              "Latency and load window: perf_counter readings of the meter, u = perf_counter resolution of the meter",
    "compare": "a measured interval D is certainly <= L iff D + u <= L, certainly > L iff D - u > L, certainly "
               ">= L iff D - u >= L; otherwise the comparison is indeterminate",
    "recompute": "latency = answered_perf_ns - sent_perf_ns; class = exceeded if status != ok or latency - u > "
                 "100 ms, within if latency + u <= 100 ms, else indeterminate; violation = true/false/null for these "
                 "classes. The recount always uses the recomputed values; a recorded latency_ns, class, violation or "
                 "latency_uncertainty_ns that differs is an integrity failure",
    "window": "a background send belongs to the load window of its block iff block_open.perf_ns <= sent_perf_ns < "
              "block_open.perf_ns + duration_ns (meter readings; the window is defined on them). Records of the "
              "slot after the window (request_outside_window) and any send outside the interval are kept as "
              "additional records and never enter the window totals; a planned request sent outside the window "
              "makes the planned norm unknown",
    "readiness": "the coordinator records the meter's readiness reply (meter_ready: status, run_id, block, clock_id, "
                 "ready_ns) before it records open_sent of either task; ready_ns must equal block_open.perf_ns of "
                 "that meter clock",
    "open_confirmation": "the coordinator's open_confirmed (status 200, five coordinates, clock_id, open_mono_ns) "
                         "must name the recipient's open record of the same five coordinates on that clock_id with "
                         "mono_ns = open_mono_ns, and the open record's message_sha256 must equal the declared "
                         "SHA-256 of the open line",
    "binding": "continuity marks of a task are records on its open's clock after the open that are bound to its "
               "run and block: heartbeats whose scope lists [run_id, block], and part, refusal, renewal, probe, "
               "open and deadline_covered records of that run and block. marks_bound fails if a heartbeat between "
               "the open and the covering mark does not list the task's [run_id, block]",
    "delivered": "delivered iff journal_integrity and open_confirmation hold, and matching parts 1, 2 and 3 are "
                 "recorded with D + u <= 3000 ms for the receipt completing the set (D on the recipient's monotonic "
                 "clock from the open); a complete set with an indeterminate comparison is unknown",
    "not_delivered": "not_delivered iff not delivered and every condition of NEG_CONDITIONS holds: journal_integrity; "
                     "open_confirmation; coverage_to_deadline (a bound mark with D - u >= deadline and no close "
                     "before it: supervision to the deadline inclusive); marks_bound; continuity_250ms (gap + u <= "
                     "250 ms between consecutive bound marks from the open to the covering mark); write_channel (per "
                     "part slot a probe with D + u <= deadline and one with D - u >= deadline); "
                     "no_unexplained_restart; single_recipient_clock; content_integrity",
    "deadline_covered": "the recipient's own deadline_covered record must name a heartbeat bound to the block with "
                        "since_open_mono_ns = its mono_ns - open mono_ns and since_open_mono_ns - u >= deadline; "
                        "otherwise integrity failure",
    "overlap": "per task, the load window overlapped the task up to its deadline (state confirmed) iff: meter_ready "
               "before open_sent; coverage_confirmed recorded by the coordinator, matching a deadline_covered record "
               "that the recount confirms; coverage_confirmed of BOTH tasks recorded before session_check_sent; the "
               "meter's session_check record named in the reply lies inside [block_open.perf_ns, + duration_ns) "
               "and before block_close. Only this causal chain of messages is used. Otherwise the state is gap "
               "(the measurement session may have ended before the deadline was covered)",
    "planned_norm": "per side, over the four planned requests in planned order: violated if any recomputed planned "
                    "class is exceeded; else unknown if the meter journal lacks journal_integrity, its block_open "
                    "is invalid, any planned request is missing, sent outside the window or indeterminate; else held",
    "background_norm": "per side, over the window records of the task (planned included): violated if any "
                       "recomputed class is exceeded; else unknown if journal_integrity fails, the block_open is "
                       "invalid, the observation is incomplete (no block_open or block_close, window slots not "
                       "exactly 1..window_slots, a slot scheduled inside the window but sent outside, a gap between "
                       "block_open, sends and window end with gap + u > 250 ms) or any request is indeterminate; "
                       "else held",
    "pair": "success iff regular delivered AND additional not_delivered AND planned norm held for both sides AND "
            "overlap confirmed for the block AND integrity accepted; three-valued conjunction: not_successful if "
            "any component is known false, otherwise unknown. The background norm is reported, not a component",
}

# ------------------------------------------------------------------ schema

ID, HEX, INT, NAT, STR, BOOL, LIST, DICT, ANY = "id", "hex64", "int", "nat", "str", "bool", "list", "dict", "any"
NULL = None


def _type_ok(v, t) -> bool:
    if isinstance(t, tuple):
        return any(_type_ok(v, x) for x in t)
    if t is NULL:
        return v is None
    if t == ID:
        return type(v) is str and HEX32.fullmatch(v) is not None
    if t == HEX:
        return type(v) is str and HEX64.fullmatch(v) is not None
    if t == INT:
        return type(v) is int
    if t == NAT:
        return type(v) is int and v >= 0
    if t == STR:
        return type(v) is str and v != ""
    if t == BOOL:
        return type(v) is bool
    if t == LIST:
        return type(v) is list
    if t == DICT:
        return type(v) is dict
    return t == ANY


COMMON_TYPES = {"event": STR, "role": STR, "clock_id": STR, "seq": INT, "perf_ns": INT, "mono_ns": INT,
                "wall_utc_ns": INT, "mode": STR}
IDS5 = {k: ID for k in KEY}
START = {"clocks": DICT, "python": STR, "implementation": STR, "platform": STR, "machine": STR, "journal_format": STR}
CLOSE = ({}, {"reason": STR})
REQ = {"request_id": STR, "planned": BOOL, "planned_order": (INT, NULL), **IDS5, "req_seq": INT,
       "sent_perf_ns": INT, "answered_perf_ns": INT, "latency_ns": INT, "latency_uncertainty_ns": INT,
       "status": STR, "class": STR, "violation": (BOOL, NULL)}
SCHEMA = {
    "recipient": {
        "start": ({**START, "previous_clock_id": (STR, NULL), "heartbeat_ns": INT, "deadline_ns": INT}, {}),
        "open": ({**IDS5, "operation_type": STR, "message_sha256": HEX}, {}),
        "refusal": ({**IDS5, "tick": INT, "part": ANY, "status": INT}, {}),
        "renewal": ({**IDS5, "tick": INT}, {}),
        "part": ({**IDS5, "tick": INT, "part": INT, "payload_sha256": HEX, "payload_bytes": NAT}, {}),
        "probe": ({**IDS5, "part": INT, "probe_id": STR}, {}),
        "reject": ({"kind": STR, "reason": STR},
                   {"run_id": STR, "block": STR, "session": STR, "task": STR, "operation": STR, "part": ANY,
                    "tick": ANY, "payload_sha256": HEX}),
        "heartbeat": ({"hb": INT, "scope": LIST}, {}),
        "deadline_covered": ({**IDS5, "open_seq": INT, "covering_seq": INT, "since_open_mono_ns": INT}, {}),
        "close": CLOSE,
    },
    "meter": {
        "start": ({**START, "window_ns": INT, "period_ns": INT, "norm_ns": INT, "planned_slots": LIST}, {}),
        "block_open": ({"run_id": ID, "block": ID, "tasks": LIST, "duration_ns": INT, "period_ns": INT,
                        "window_slots": INT, "outside_slots": LIST, "planned_slots": LIST, "norm_ns": INT,
                        "latency_uncertainty_ns": INT, "message_sha256": HEX}, {}),
        "request": (REQ, {}),
        "request_outside_window": (REQ, {}),
        "session_check": ({"run_id": ID, "block": ID, "in_window": BOOL}, {}),
        "block_close": ({"run_id": ID, "block": ID, "scheduled": DICT, "outside_scheduled": DICT}, {}),
        "reject": ({"kind": STR, "reason": STR}, {"message_sha256": HEX}),
        "close": CLOSE,
    },
    "service": {
        "start": (START, {}),
        "delay_set": ({"request_id": STR, "delay_ms": INT}, {}),
        "answer": ({"request_id": STR, "delay_ms": INT, "held_ns": INT}, {}),
        "close": CLOSE,
    },
    "client": {
        "start": (START, {}),
        "ready": ({**IDS5, "spec_sha256": HEX}, {}),
        "go": (IDS5, {}),
        "abort": (IDS5, {}),
        "send": ({**IDS5, "tick": INT, "action": STR, "part": (INT, NULL), "payload_sha256": (HEX, NULL)}, {}),
        "answer": ({**IDS5, "tick": INT, "action": STR, "part": (INT, NULL), "status": (INT, STR),
                    "ack_seq": (INT, NULL), "recipient_clock_id": (STR, NULL), "send_seq": INT}, {}),
        "done": (IDS5, {}),
    },
    "coordinator": {
        "start": (START, {}),
        "run_start": ({"run_id": ID, "scenario_id": STR, "scenario_sha256": HEX, "deployment": STR,
                       "only": (LIST, NULL), "wire56_sha256": (HEX, NULL)}, {}),
        "declare_mode": ({"window_ns": INT, "deadline_ns": INT, "period_ns": INT, "window_slots": INT,
                          "planned_slots": LIST, "norm_ns": INT, "gap_ns": INT}, {}),
        "declare_block": ({"run_id": ID, "block": ID, "control": STR, "order": INT, "tasks_order": LIST,
                           "open_order": LIST, "block_message_sha256": HEX}, {}),
        "declare": ({**IDS5, "side": STR, "operation_type": STR, "parts": LIST, "request_ids": LIST,
                     "open_message_sha256": HEX}, {}),
        "role_hello": ({"node_role": STR, "node_clock_id": STR, "python": STR, "node_mode": STR,
                        "perf_resolution_ns": INT, "monotonic_resolution_ns": INT}, {}),
        "block_start": ({"run_id": ID, "block": ID}, {}),
        "restart_planned": ({"run_id": ID, "block": ID, "previous_clock_id": STR, "graceful": BOOL}, {}),
        "fault_injected": ({"run_id": ID, "block": ID, "kind": STR},
                           {"request_id": STR, "delay_ms": INT, "previous_clock_id": STR, "successor_delay_ms": INT}),
        "block_sent": ({"run_id": ID, "block": ID, "message_sha256": HEX}, {}),
        "meter_ready": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                         "ready_ns": (INT, NULL)}, {}),
        "open_sent": ({**IDS5, "message_sha256": HEX}, {}),
        "open_confirmed": ({"reply_status": ANY, **{k: (STR, NULL) for k in KEY}, "recipient_clock_id": (STR, NULL),
                            "open_mono_ns": (INT, NULL)}, {}),
        "clients_go": ({"run_id": ID, "block": ID}, {}),
        "coverage_confirmed": ({**{k: (STR, NULL) for k in KEY}, "recipient_clock_id": (STR, NULL),
                                "covered_seq": (INT, NULL), "covering_seq": (INT, NULL),
                                "since_open_mono_ns": (INT, NULL)}, {}),
        "coverage_unconfirmed": ({**IDS5, "reason": STR}, {}),
        "session_check_sent": ({"run_id": ID, "block": ID}, {}),
        "session_check_reply": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                                 "check_seq": (INT, NULL), "in_window": (BOOL, NULL)}, {}),
        "meter_session_end": ({"reply_status": ANY, "run_id": ID, "block": ID, "meter_clock_id": (STR, NULL),
                               "close_seq": (INT, NULL)}, {}),
        "block_end": ({"run_id": ID, "block": ID}, {}),
        "journals_received": ({"node_role": STR, "files": LIST}, {}),
        "run_end": ({"run_id": ID, "completed": BOOL}, {}),
    },
}


def schema_problem(r) -> str | None:
    """None if the record satisfies the schema, else the reason."""
    if type(r) is not dict:
        return "not an object"
    for f, t in COMMON_TYPES.items():
        if f not in r:
            return f"missing common field {f}"
        if not _type_ok(r[f], t):
            return f"common field {f} has a wrong type"
    role_schema = SCHEMA.get(r["role"])
    if role_schema is None:
        return f"unknown role {r['role']}"
    spec = role_schema.get(r["event"])
    if spec is None:
        return f"unknown event type {r['event']!r} for role {r['role']}"
    req, opt = spec
    for f, t in req.items():
        if f not in r:
            return f"missing field {f}"
        if not _type_ok(r[f], t):
            return f"field {f} has a wrong type"
    for f in r:
        if f in COMMON_TYPES or f in req:
            continue
        if f not in opt:
            return f"additional field {f}"
        if not _type_ok(r[f], opt[f]):
            return f"field {f} has a wrong type"
    return None


# ------------------------------------------------------------------ helpers

class JoinError(Exception):
    pass


def _eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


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


VIOLATION = {"exceeded": True, "within": False, "indeterminate": None}


def _and3(values):
    if any(v is False for v in values):
        return "not_successful"
    if any(v is None for v in values):
        return "unknown"
    return "success"


def _ms(x):
    return None if x is None else round(x / 1e6, 4)


# ------------------------------------------------------------------ journals

def load_dir(evdir: Path):
    jdir = Path(evdir) / "journals"
    if not jdir.is_dir():
        raise JoinError("no journals directory")
    journals, meta = {}, []
    for p in sorted(jdir.glob("*.jsonl")):
        data = p.read_bytes()
        recs = []
        for n, line in enumerate(data.decode("utf-8").split("\n"), 1):
            if not line.strip():
                continue
            try:
                recs.append(json.loads(line))
            except ValueError:
                recs.append({"_unparsable_line": n})
        journals[p.name] = recs
        meta.append({"file": f"journals/{p.name}", "sha256": hashlib.sha256(data).hexdigest(), "lines": len(recs)})
    if not journals:
        raise JoinError("no journals")
    return journals, meta


class Findings:
    def __init__(self):
        self.items = []
        self.tainted = set()       # clock_ids whose journal lost journal_integrity

    def add(self, clock, kind, detail, event_id=None, **extra):
        self.items.append({"clock_id": clock, "event_id": event_id, "kind": kind, "detail": detail, **extra})
        if clock is not None:
            self.tainted.add(clock)


def check_journal(name, recs, fnd: Findings):
    """Structural checks (refused), schema and sequence integrity (findings).  Returns
    (valid records in seq order, start record, sequence issues, refused records)."""
    if not recs:
        raise JoinError(f"{name}: empty journal")
    clocks_ = {r.get("clock_id") for r in recs if isinstance(r, dict) and "clock_id" in r}
    roles_ = {r.get("role") for r in recs if isinstance(r, dict) and "role" in r}
    if len(clocks_) != 1 or len(roles_) != 1:
        raise JoinError(f"{name}: one journal must have one clock_id and one role")
    clock, role = clocks_.pop(), roles_.pop()
    first = min((r for r in recs if isinstance(r.get("seq"), int)), key=lambda r: r["seq"], default=None)
    if first is None or first.get("event") != "start" or first.get("seq") != 1:
        raise JoinError(f"{name}: first record is not the start record")
    if first.get("journal_format") != sc.FORMAT:
        raise JoinError(f"{name}: journal format {first.get('journal_format')!r} is not {sc.FORMAT} "
                        "(version 1: evaluate.py, version 2: evaluate_v2.py)")
    valid, refused = [], []
    for r in recs:
        why = schema_problem(r)
        if why:
            refused.append({"event_id": _eid(r), "event": r.get("event"), "reason": why})
            if role == "coordinator":
                raise JoinError(f"{name}: coordinator record {_eid(r)} refused by the schema: {why}")
            fnd.add(clock, "schema", why, _eid(r), journal=f"journals/{name}", event=r.get("event"))
        else:
            valid.append(r)
    seqs = [r["seq"] for r in recs if isinstance(r.get("seq"), int)]
    issues = []
    cnt = Counter(seqs)
    rep = sorted(s for s, c in cnt.items() if c > 1)
    gaps = sorted(set(range(1, max(cnt) + 1)) - set(cnt))
    if len(seqs) != len(recs):
        issues.append("record without an integer seq")
    if rep:
        issues.append(f"repeated seq {rep}")
    if gaps:
        issues.append(f"missing seq {gaps}")
    ordered = sorted((r for r in recs if isinstance(r.get("seq"), int)),
                     key=lambda r: (r["seq"], json.dumps(r, sort_keys=True)))
    for a, b in zip(ordered, ordered[1:]):
        for f in ("perf_ns", "mono_ns"):
            if isinstance(a.get(f), int) and isinstance(b.get(f), int) and b[f] < a[f]:
                issues.append(f"{f} decreases at seq {b['seq']}")
    if issues:
        if role == "coordinator":
            raise JoinError(f"{name}: coordinator journal lacks sequence integrity: {issues}")
        fnd.add(clock, "sequence", "; ".join(issues), None, journal=f"journals/{name}")
    start = first
    if schema_problem(start):
        raise JoinError(f"{name}: start record refused by the schema")
    try:
        for c in ("perf_counter", "monotonic"):
            if int(start["clocks"][c]["resolution_ns"]) < 1:
                raise ValueError
    except (KeyError, TypeError, ValueError):
        raise JoinError(f"{name}: start record without clock information") from None
    valid.sort(key=lambda r: (r["seq"], json.dumps(r, sort_keys=True)))
    return valid, start, issues, refused


# ------------------------------------------------------------------ evaluation

def evaluate_journals(journals: dict) -> dict:
    fnd = Findings()
    by_role, seen_clock, clocks = {}, set(), {}
    refused_all = []
    for name in sorted(journals):
        recs, start, issues, refused = check_journal(name, journals[name], fnd)
        clock, role = start["clock_id"], start["role"]
        if clock in seen_clock:
            raise JoinError(f"{name}: clock_id {clock} appears in two journals")
        seen_clock.add(clock)
        if role not in RULE_ROLES + CONTEXT_ROLES:
            raise JoinError(f"unknown role {role}")
        by_role.setdefault(role, []).append((name, recs))
        refused_all += [{"journal": f"journals/{name}", **x} for x in refused]
        clocks[clock] = {"role": role, "journal": f"journals/{name}", "clocks": start["clocks"],
                         "python": start.get("python"), "platform": start.get("platform"),
                         "perf_uncertainty_ns": int(start["clocks"]["perf_counter"]["resolution_ns"]),
                         "mono_uncertainty_ns": int(start["clocks"]["monotonic"]["resolution_ns"]),
                         "previous_clock_id": start.get("previous_clock_id"),
                         "sequence_integrity": not issues, "sequence_issues": issues,
                         "refused_records": len(refused)}
    if len(by_role.get("coordinator", [])) != 1:
        raise JoinError("exactly one coordinator journal is required")
    cname, crecs = by_role["coordinator"][0]
    mode = crecs[0]["mode"]
    if mode not in sc.MODES:
        raise JoinError(f"unknown mode {mode!r}")
    for name, recs in [x for role in by_role for x in by_role[role]]:
        if any(r["mode"] != mode for r in recs):
            raise JoinError(f"{name}: records of another mode than {mode}")

    # 1. the coordinator's closed table (faults refuse the recount)
    def one(ev):
        rows = [r for r in crecs if r["event"] == ev]
        if len(rows) != 1:
            raise JoinError(f"exactly one {ev} is required")
        return rows[0]

    run_start, dmode = one("run_start"), one("declare_mode")
    run_id = run_start["run_id"]
    window_ns = sc.MODES[mode] * 1_000_000
    want_mode = {"window_ns": window_ns, "deadline_ns": DEADLINE_NS, "period_ns": sc.PERIOD_MS * 1_000_000,
                 "window_slots": -(-sc.MODES[mode] // sc.PERIOD_MS), "planned_slots": list(sc.PLANNED_SLOTS),
                 "norm_ns": NORM_NS, "gap_ns": GAP_NS}
    if any(dmode[k] != v for k, v in want_mode.items()):
        raise JoinError(f"declare_mode {_eid(dmode)} differs from mode {mode}")
    period_ns, w_slots = want_mode["period_ns"], want_mode["window_slots"]
    blocks, declared, by_block, digests = {}, {}, {}, {}
    planned_of = {}          # request_id -> (key, order)
    block_start, restart_planned, hellos = {}, {}, {}
    used = Counter()
    coord = {}               # (event, key or block) -> record
    for r in crecs:
        ev = r["event"]
        if ev in ("declare_block", "declare") and r["seq"] < dmode["seq"]:
            raise JoinError(f"{ev} {_eid(r)} before declare_mode")
        if ev == "declare_block":
            if r["run_id"] != run_id or r["block"] in blocks:
                raise JoinError(f"duplicate or foreign declare_block {_eid(r)}")
            if sorted(r["tasks_order"]) != sorted(SIDES) or sorted(r["open_order"]) != sorted(SIDES):
                raise JoinError(f"declare_block {_eid(r)}: tasks_order and open_order must list both sides")
            blocks[r["block"]] = r
            used[("block", r["block"])] += 1
        elif ev == "declare":
            k = _key(r)
            if k[0] != run_id or k[1] not in blocks:
                raise JoinError(f"declare {_eid(r)} outside a declared block")
            if k in declared:
                raise JoinError(f"duplicate declaration {k}")
            bs = by_block.setdefault(k[1], {})
            if r["side"] not in SIDES or r["side"] in bs:
                raise JoinError(f"bad or duplicate side in block {k[1]}")
            bs[r["side"]] = k
            declared[k] = r
            parts = {}
            for p in r["parts"]:
                if type(p) is not dict or set(p) != {"part", "sha256"} or not _type_ok(p["sha256"], HEX):
                    raise JoinError(f"declare {_eid(r)}: malformed part declaration")
                parts[p["part"]] = p["sha256"]
            if sorted(parts) != [1, 2, 3] or len(r["parts"]) != 3:
                raise JoinError(f"declare {_eid(r)}: parts must be exactly 1, 2, 3")
            for n, d in parts.items():
                if d in digests:
                    raise JoinError(f"declare {_eid(r)}: digest of part {n} repeats another part")
                digests[d] = (k, n)
            rq = r["request_ids"]
            if len(rq) != 4 or not all(_type_ok(x, ID) for x in rq):
                raise JoinError(f"declare {_eid(r)}: exactly four planned request_ids (32 hex)")
            for n, rid in enumerate(rq, 1):
                planned_of[rid] = (k, n)
                used[("request_id", rid)] += 1
            for f in ("session", "task", "operation"):
                used[(f, r[f])] += 1
        elif ev == "block_start":
            if r["block"] not in blocks or r["block"] in block_start:
                raise JoinError(f"bad block_start {_eid(r)}")
            block_start[r["block"]] = r
        elif ev == "restart_planned":
            restart_planned.setdefault(r["previous_clock_id"], []).append(r)
        elif ev == "role_hello":
            if r["node_mode"] != mode:
                raise JoinError(f"role_hello {_eid(r)}: node of another mode")
            hellos.setdefault(r["node_clock_id"], r)
        elif ev in ("block_sent", "meter_ready", "session_check_sent", "session_check_reply", "meter_session_end",
                    "clients_go", "block_end"):
            if r["block"] not in blocks or r["run_id"] != run_id:
                raise JoinError(f"{ev} {_eid(r)} names an undeclared block")
            if (ev, r["block"]) in coord:
                raise JoinError(f"repeated {ev} for block {r['block']}")
            coord[(ev, r["block"])] = r
        elif ev in ("open_sent", "open_confirmed", "coverage_confirmed", "coverage_unconfirmed"):
            k = _key(r)
            if k not in declared:
                raise JoinError(f"{ev} {_eid(r)} names an undeclared task")
            if (ev, k) in coord:
                raise JoinError(f"repeated {ev} for {k}")
            coord[(ev, k)] = r
    for b in blocks:
        if set(by_block.get(b, {})) != set(SIDES):
            raise JoinError(f"block {b} must declare one regular and one additional task")
    for (f, v), n in used.items():
        if n > 1 or v == run_id:
            raise JoinError(f"{f} {v!r} is not unique in the run")
    all_ids = [run_id] + [v for (f, v) in used]
    if not all(_type_ok(v, ID) for v in all_ids):
        raise JoinError("identifiers must be 32 lowercase hex")
    for k, r in declared.items():
        bs = block_start.get(k[1])
        if bs is not None and r["seq"] > bs["seq"]:
            raise JoinError(f"task {k} declared after its block started")
    side_of = {k: r["side"] for k, r in declared.items()}

    # 2. recipient journals
    opens, task_recs, foreign_clock, strays = {}, {}, {}, []
    successors, rclocks = {}, {}
    for name, recs in by_role.get("recipient", []):
        clock = recs[0]["clock_id"]
        rclocks[clock] = recs
        prev = recs[0].get("previous_clock_id")
        if prev:
            successors.setdefault(prev, []).append(clock)
        if recs[0]["deadline_ns"] != DEADLINE_NS:
            fnd.add(clock, "declaration", "recipient deadline differs from the declared deadline", _eid(recs[0]))
        for r in recs:
            if r["event"] == "open":
                k = _key(r)
                if k not in declared:
                    fnd.add(clock, "join", "open of an undeclared task", _eid(r))
                    continue
                if k in opens:
                    fnd.add(clock, "join", f"repeated open of {k}", _eid(r))
                    continue
                opens[k] = r
                if r["message_sha256"] != declared[k]["open_message_sha256"]:
                    fnd.add(clock, "wire", "open line differs from the declared open line", _eid(r))
            elif r["event"] == "heartbeat":
                for s in r["scope"]:
                    if type(s) is not list or len(s) != 2 or s[0] != run_id or s[1] not in blocks:
                        fnd.add(clock, "binding", f"heartbeat scope entry {s!r} is not a declared [run_id, block]", _eid(r))
    for clock, recs in rclocks.items():
        for r in recs:
            ev = r["event"]
            if ev in ("part", "refusal", "renewal", "probe", "reject", "deadline_covered"):
                k = _key(r)
                if k not in declared:
                    if ev == "reject":
                        strays.append(_eid(r))
                        continue
                    fnd.add(clock, "join", f"{ev} of an undeclared task", _eid(r))
                    continue
                o = opens.get(k)
                if o is not None and o["clock_id"] == clock and o["seq"] < r["seq"]:
                    task_recs.setdefault(k, []).append(r)
                elif o is not None and o["clock_id"] != clock:
                    foreign_clock.setdefault(k, []).append(r)
                elif ev == "reject":
                    strays.append(_eid(r))
                else:
                    fnd.add(clock, "join", f"{ev} without an earlier open on the same clock", _eid(r))

    def restart_explained(prev, succ):
        h = hellos.get(succ)
        return h is not None and any(p["seq"] < h["seq"] for p in restart_planned.get(prev, []))

    # 2a. open confirmations
    open_ok = {}
    for k in declared:
        o, sent, conf = opens.get(k), coord.get(("open_sent", k)), coord.get(("open_confirmed", k))
        problems = []
        if sent is None or conf is None:
            problems.append("open_sent or open_confirmed missing")
        else:
            if sent["seq"] > conf["seq"]:
                problems.append("open_confirmed before open_sent")
            if sent["message_sha256"] != declared[k]["open_message_sha256"]:
                problems.append("open line sent differs from the declared open line")
            if o is None:
                problems.append("no recipient open record")
            elif not (conf["reply_status"] == 200 and conf["recipient_clock_id"] == o["clock_id"]
                      and conf["open_mono_ns"] == o["mono_ns"] and _key(conf) == _key(o)):
                problems.append("open confirmation differs from the recipient's open record "
                                f"(confirmed clock {conf['recipient_clock_id']}, open_mono_ns {conf['open_mono_ns']}; "
                                f"record {o['clock_id']}, mono_ns {o['mono_ns']})")
        if problems and (o is not None or conf is not None):
            fnd.add(o["clock_id"] if o is not None else None, "open_confirmation", "; ".join(problems),
                    _eid(conf) if conf is not None else None)
        open_ok[k] = not problems

    # 3. meter journals
    bopen, bclose, window, outside, rids, mchecks = {}, {}, {}, {}, set(), {}
    bopen_ok = {}
    for name, recs in by_role.get("meter", []):
        mclock = recs[0]["clock_id"]
        u_m = clocks[mclock]["perf_uncertainty_ns"]
        if recs[0]["window_ns"] != window_ns or recs[0]["planned_slots"] != list(sc.PLANNED_SLOTS):
            fnd.add(mclock, "declaration", "meter window or planned slot map differs from declare_mode", _eid(recs[0]))
        for r in recs:
            ev = r["event"]
            if ev == "block_open":
                b = (r["run_id"], r["block"])
                if r["run_id"] != run_id or r["block"] not in blocks or b in bopen:
                    fnd.add(mclock, "join", "undeclared or repeated block_open", _eid(r))
                    continue
                listed = {}
                ok = type(r["tasks"]) is list
                for t in r["tasks"] if ok else []:
                    if type(t) is not dict or set(t) != {"session", "task", "operation", "operation_type", "request_ids"}:
                        ok = False
                        break
                    listed[(run_id, r["block"], t["session"], t["task"], t["operation"])] = list(t["request_ids"])
                want = {k: list(declared[k]["request_ids"]) for k in by_block[r["block"]].values()}
                problems = []
                if not ok or listed != want:
                    problems.append("tasks or request_ids differ from the declaration")
                if r["message_sha256"] != blocks[r["block"]]["block_message_sha256"]:
                    problems.append("block line differs from the declared block line")
                if (r["duration_ns"], r["period_ns"], r["window_slots"], r["outside_slots"], r["planned_slots"],
                        r["norm_ns"], r["latency_uncertainty_ns"]) != (window_ns, period_ns, w_slots, [w_slots + 1],
                                                                       list(sc.PLANNED_SLOTS), NORM_NS, u_m):
                    problems.append("window, schedule or uncertainty differs from the declaration")
                if problems:
                    fnd.add(mclock, "declaration", "; ".join(problems), _eid(r))
                bopen[b] = r
                bopen_ok[b] = not problems
            elif ev == "block_close":
                b = (r["run_id"], r["block"])
                if b not in bopen or b in bclose or bopen[b]["clock_id"] != mclock or bopen[b]["seq"] > r["seq"]:
                    fnd.add(mclock, "join", "block_close without its block_open", _eid(r))
                    continue
                bclose[b] = r
            elif ev == "session_check":
                mchecks[(mclock, r["seq"])] = r
            elif ev in ("request", "request_outside_window"):
                k = _key(r)
                rid = r["request_id"]
                if k not in declared:
                    fnd.add(mclock, "join", f"request {rid} of an undeclared task", _eid(r))
                    continue
                if rid in rids:
                    fnd.add(mclock, "join", f"repeated request_id {rid}", _eid(r))
                    continue
                rids.add(rid)
                b = k[:2]
                if b not in bopen or bopen[b]["clock_id"] != mclock or bopen[b]["seq"] > r["seq"]:
                    fnd.add(mclock, "join", f"request {rid} outside its block_open", _eid(r))
                    continue
                # meaning of the key: planned order and slot, or the unplanned key of (task, slot)
                if rid in planned_of:
                    pk, order = planned_of[rid]
                    meaning_ok = (pk == k and r["planned"] is True and r["planned_order"] == order
                                  and r["req_seq"] == sc.PLANNED_SLOTS[order - 1])
                else:
                    meaning_ok = (r["planned"] is False and r["planned_order"] is None
                                  and rid == f"{k[3]}:{r['req_seq']:03d}" and r["req_seq"] not in sc.PLANNED_SLOTS)
                if not meaning_ok:
                    fnd.add(mclock, "join", f"request {rid}: key, planned order or slot inconsistent", _eid(r))
                    continue
                # recomputation from the raw marks
                lat = r["answered_perf_ns"] - r["sent_perf_ns"]
                cls = request_class(r["status"], lat, u_m)
                tampered = {}
                if lat < 0:
                    tampered["answered_perf_ns"] = {"recorded": r["answered_perf_ns"], "recomputed": "not before sent"}
                if r["latency_ns"] != lat:
                    tampered["latency_ns"] = {"recorded": r["latency_ns"], "recomputed": lat}
                if r["latency_uncertainty_ns"] != u_m:
                    tampered["latency_uncertainty_ns"] = {"recorded": r["latency_uncertainty_ns"], "recomputed": u_m}
                if r["class"] != cls:
                    tampered["class"] = {"recorded": r["class"], "recomputed": cls}
                if r["violation"] is not VIOLATION[cls]:
                    tampered["violation"] = {"recorded": r["violation"], "recomputed": VIOLATION[cls]}
                if tampered:
                    fnd.add(mclock, "recomputation", f"request {rid}: recorded fields differ from the raw marks",
                            _eid(r), fields=tampered)
                t0 = bopen[b]["perf_ns"]
                inside = t0 <= r["sent_perf_ns"] < t0 + bopen[b]["duration_ns"]
                view = {"request_id": rid, "task": k[3], "side": side_of[k], "slot": r["req_seq"],
                        "planned": r["planned"], "planned_order": r["planned_order"], "status": r["status"],
                        "latency_ns": lat, "uncertainty_ns": u_m, "class": cls, "event_id": _eid(r),
                        "event": ev, "sent_since_window_start_ns": r["sent_perf_ns"] - t0,
                        "sent_after_window_end_ns": r["sent_perf_ns"] - (t0 + bopen[b]["duration_ns"]),
                        "recorded_fields_match": not tampered}
                if ev == "request_outside_window":
                    if r["req_seq"] != w_slots + 1:
                        fnd.add(mclock, "join", f"request {rid}: additional record of a slot inside the window", _eid(r))
                    if inside:
                        fnd.add(mclock, "window", f"request {rid}: scheduled after the window but sent inside it", _eid(r))
                    outside.setdefault(k, []).append({**view, "scheduled_inside": False})
                elif inside:
                    window.setdefault(k, []).append(view)
                else:
                    outside.setdefault(k, []).append({**view, "scheduled_inside": True})

    # 3a. recipient deadline_covered records against the recount
    def bound(r, k):
        if r["event"] == "heartbeat":
            return [k[0], k[1]] in r["scope"]
        if r["event"] in ("part", "refusal", "renewal", "probe", "open", "deadline_covered"):
            return (r.get("run_id"), r.get("block")) == (k[0], k[1])
        return False

    covered_rec = {}
    for k, recs in task_recs.items():
        for r in recs:
            if r["event"] != "deadline_covered":
                continue
            o = opens[k]
            u = clocks[o["clock_id"]]["mono_uncertainty_ns"]
            cov = next((x for x in rclocks[o["clock_id"]] if x["seq"] == r["covering_seq"]), None)
            ok = (cov is not None and cov["event"] == "heartbeat" and bound(cov, k) and r["open_seq"] == o["seq"]
                  and cov["seq"] > o["seq"] and r["since_open_mono_ns"] == cov["mono_ns"] - o["mono_ns"]
                  and r["since_open_mono_ns"] - u >= DEADLINE_NS and cov["seq"] < r["seq"])
            if not ok:
                fnd.add(o["clock_id"], "coverage", "deadline_covered record not confirmed by the recount", _eid(r))
            elif k in covered_rec:
                fnd.add(o["clock_id"], "coverage", "repeated deadline_covered", _eid(r))
            else:
                covered_rec[k] = r

    # 4. outcomes
    tasks, pairs = [], []
    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):
        res = {}
        for side in SIDES:
            k = by_block[b][side]
            t = _task(k, declared[k], opens.get(k), task_recs.get(k, []), foreign_clock.get(k, []),
                      rclocks, clocks, digests, successors, restart_explained, fnd, open_ok[k], bound)
            t["norm"] = _norm(k, declared[k], bopen.get(k[:2]), bclose.get(k[:2]), bopen_ok.get(k[:2], False),
                              window.get(k, []), outside.get(k, []), clocks, fnd, w_slots)
            t = {"control": blocks[b]["control"], "side": side, "key": dict(zip(KEY, k)),
                 "parts_declared": declared[k]["parts"], "request_ids_declared": declared[k]["request_ids"], **t}
            tasks.append(t)
            res[side] = t
        ov = _overlap(b, run_id, by_block[b], coord, bopen.get((run_id, b)), bclose.get((run_id, b)), mchecks,
                      opens, covered_rec, fnd)
        tri = {"delivered": True, "not_delivered": False, "unknown": None}
        ns = {"held": True, "violated": False, "unknown": None}
        comp = [tri[res["regular"]["outcome"]],
                None if res["additional"]["outcome"] == "unknown" else not tri[res["additional"]["outcome"]],
                ns[res["regular"]["norm"]["planned"]["state"]], ns[res["additional"]["norm"]["planned"]["state"]],
                True if ov["state"] == "confirmed" else None]

        def conj(states):
            return "violated" if "violated" in states else ("unknown" if "unknown" in states else "held")

        pn = [res[s]["norm"]["planned"]["state"] for s in SIDES]
        bn = [res[s]["norm"]["background"]["state"] for s in SIDES]
        pairs.append({"control": blocks[b]["control"], "order": blocks[b]["order"], "run_id": run_id, "block": b,
                      "tasks_order": blocks[b]["tasks_order"], "open_order": blocks[b]["open_order"],
                      "regular": res["regular"]["outcome"], "additional": res["additional"]["outcome"],
                      "planned_norm_regular": pn[0], "planned_norm_additional": pn[1], "planned_norm_block": conj(pn),
                      "background_norm_regular": bn[0], "background_norm_additional": bn[1],
                      "background_norm_block": conj(bn), "overlap": ov, "components": comp,
                      "pair_outcome_before_integrity": _and3(comp),
                      "planned_violations": [v for s in SIDES for v in res[s]["norm"]["planned"]["violations"]],
                      "planned_missing": [m for s in SIDES for m in res[s]["norm"]["planned"]["missing"]],
                      "background_violations": [v for s in SIDES for v in res[s]["norm"]["background"]["violations"]],
                      "outside_window_records": sorted((v for s in SIDES for v in res[s]["norm"]["outside_window"]),
                                                       key=lambda v: v["event_id"])})
    accepted = not fnd.items
    for p in pairs:
        p["pair_outcome"] = p["pair_outcome_before_integrity"]
        if not accepted and p["pair_outcome"] == "success":
            p["pair_outcome"] = "unknown"

    # 5. context: service answers against meter request ids
    answers = [r["request_id"] for _, recs in by_role.get("service", []) for r in recs if r["event"] == "answer"]
    context = {"service_answers": len(answers), "meter_request_ids": len(rids),
               "service_answers_matching_meter_ids": len(set(answers) & rids),
               "meter_ids_without_service_answer": len(rids - set(answers))}

    # 6. every event of the rule journals with keys and times
    events = []
    for role in RULE_ROLES:
        for name, recs in by_role.get(role, []):
            for r in recs:
                e = {"journal": f"journals/{name}", "event_id": _eid(r), "event": r["event"], "mode": r["mode"],
                     "perf_ns": r["perf_ns"], "mono_ns": r["mono_ns"], "wall_utc_ns": r["wall_utc_ns"],
                     "key": "|".join(str(x) for x in _key(r)) if r.get("task") is not None else
                            ("|".join((str(r.get("run_id")), str(r.get("block")))) if r.get("block") else None)}
                for f in ("side", "control", "order", "tick", "part", "status", "hb", "scope", "request_id", "req_seq",
                          "planned", "planned_order", "sent_perf_ns", "answered_perf_ns", "latency_ns",
                          "latency_uncertainty_ns", "class", "violation", "payload_sha256", "reason", "kind",
                          "previous_clock_id", "recipient_clock_id", "meter_clock_id", "open_mono_ns", "ready_ns",
                          "covered_seq", "covering_seq", "since_open_mono_ns", "open_seq", "check_seq", "in_window",
                          "close_seq", "reply_status", "probe_id", "node_role", "node_clock_id", "open_order",
                          "tasks_order", "message_sha256"):
                    if f in r and r[f] is not None:
                        e[f] = r[f]
                events.append(e)
    return {"version": VERSION, "mode": mode, "run_id": run_id,
            "declared_mode": {k: dmode[k] for k in want_mode},
            "integrity": {"accepted": accepted, "failures": fnd.items, "refused_records": refused_all,
                          "journals_without_integrity": sorted(fnd.tainted)},
            "tasks": tasks, "pairs": pairs, "clocks": clocks, "context": context,
            "stray_records": strays, "events": events,
            "journals_used_by_rules": [f"journals/{n}" for role in RULE_ROLES for n, _ in by_role.get(role, [])],
            "journals_context_only": [f"journals/{n}" for role in CONTEXT_ROLES for n, _ in by_role.get(role, [])]}


def _task(k, decl, open_rec, recs, foreign, rclocks, clocks, digests, successors, restart_explained, fnd,
          open_ok, bound):
    if open_rec is None:
        return {"outcome": "unknown", "reason": "no open recorded by any recipient",
                "failed_conditions": ["open recorded"], "conditions": {}}
    clock = open_rec["clock_id"]
    u = clocks[clock]["mono_uncertainty_ns"]
    o, o_perf = open_rec["mono_ns"], open_rec["perf_ns"]

    def d(r):
        return r["mono_ns"] - o

    want = {p["part"]: p["sha256"] for p in decl["parts"]}
    first, foreign_parts, unexpected, invalid = {}, [], [], []
    for r in recs:
        if r["event"] == "part":
            if r["part"] in want and r["payload_sha256"] == want[r["part"]]:
                first.setdefault(r["part"], r)
            elif r["payload_sha256"] in digests:
                sk, sn = digests[r["payload_sha256"]]
                foreign_parts.append({"event_id": _eid(r), "part": r["part"], "tick": r["tick"],
                                      "payload_sha256": r["payload_sha256"],
                                      "content_of": {**dict(zip(KEY, sk)), "part": sn}})
            else:
                unexpected.append({"event_id": _eid(r), "part": r["part"], "payload_sha256": r["payload_sha256"]})
        elif r["event"] == "reject" and r.get("reason") == "part number":
            invalid.append({"event_id": _eid(r), "part": r.get("part")})
    third = max(first.values(), key=lambda r: (r["mono_ns"], r["seq"])) if len(first) == 3 else None
    third_class = deadline_class(d(third), u) if third is not None else None

    # supervision: bound marks on the open's clock up to the deadline inclusive
    after = [r for r in rclocks[clock] if r["seq"] > open_rec["seq"]]
    prev, max_gap, covered, last, closed, unbound = o, 0, False, None, False, []
    for r in after:
        if r["event"] == "close":
            closed = True
            break
        if not bound(r, k):
            if r["event"] == "heartbeat" and d(r) - u < DEADLINE_NS:
                unbound.append(_eid(r))
            continue
        max_gap = max(max_gap, r["mono_ns"] - prev)
        prev, last = r["mono_ns"], r
        if d(r) - u >= DEADLINE_NS:
            covered = True
            break
    continuity = max_gap + u <= GAP_NS
    channel = {}
    for n in (1, 2, 3):
        probes = [r for r in recs if r["event"] == "probe" and r["part"] == n]
        early = next((r for r in probes if d(r) + u <= DEADLINE_NS), None)
        late = next((r for r in probes if d(r) - u >= DEADLINE_NS), None)
        channel[str(n)] = {"early_probe": None if early is None else _eid(early),
                           "late_probe": None if late is None else _eid(late),
                           "late_probe_since_open_ms": None if late is None else _ms(d(late)),
                           "ok": early is not None and late is not None}
    succ = [{"clock_id": s, "explained": restart_explained(clock, s)} for s in successors.get(clock, [])]
    integrity = clock not in fnd.tainted
    conditions = {
        "journal_integrity": integrity,
        "open_confirmation": open_ok,
        "coverage_to_deadline": covered,
        "marks_bound": not unbound,
        "continuity_250ms": continuity,
        "write_channel": all(c["ok"] for c in channel.values()),
        "no_unexplained_restart": all(s["explained"] for s in succ),
        "single_recipient_clock": not foreign,
        "content_integrity": not (foreign_parts or unexpected or invalid),
    }
    failed = [c for c in NEG_CONDITIONS if not conditions[c]]
    if not integrity:
        outcome, reason = "unknown", "recipient journal lacks journal_integrity (sequence, schema or recount agreement)"
    elif not open_ok:
        outcome, reason = "unknown", "open confirmation does not match the recipient's open record"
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
        "recipient_clock_id": clock, "task_clock": "monotonic", "uncertainty_ns": u, "open_event": _eid(open_rec),
        "open_mono_ns": o, "deadline_mono_ns": o + DEADLINE_NS,
        "records": [{"event_id": _eid(r), "event": r["event"], "tick": r.get("tick"), "part": r.get("part"),
                     "status": r.get("status"), "reason": r.get("reason"), "mono_ns": r["mono_ns"],
                     "since_open_ms": _ms(d(r)), "since_open_perf_ms_reference": _ms(r["perf_ns"] - o_perf),
                     "payload_sha256": r.get("payload_sha256")} for r in recs],
        "parts_matching": sorted(first),
        "foreign_parts": foreign_parts, "unexpected_parts": unexpected, "invalid_part_numbers": invalid,
        "third_part": None if third is None else {
            "event_id": _eid(third), "tick": third.get("tick"), "mono_ns": third["mono_ns"],
            "since_open_ns": d(third), "before_deadline_ns": DEADLINE_NS - d(third), "deadline_class": third_class,
            "since_open_perf_ns_reference": third["perf_ns"] - o_perf},
        "coverage": {"covers_deadline": covered, "closed_before_deadline": closed, "max_gap_ns": max_gap,
                     "covering_event": _eid(last) if covered else None,
                     "last_bound_mark": None if last is None else _eid(last),
                     "last_bound_mark_since_open_ms": None if last is None else _ms(d(last)),
                     "unbound_heartbeats_before_coverage": unbound},
        "write_channel": channel,
        "successor_starts": succ,
        "records_on_other_recipient_clocks": [{"event_id": _eid(r), "event": r["event"], "reason": r.get("reason"),
                                               "part": r.get("part")} for r in foreign],
    }
    tick4 = [r for r in recs if r.get("tick") == 4]
    if third is not None and tick4:
        t4 = max(tick4, key=lambda r: r["mono_ns"])
        res["third_part_after_fourth_attempt"] = {
            "fourth_attempt_event": _eid(t4), "third_part_tick": third.get("tick"),
            "after": third["seq"] > t4["seq"] and (third.get("tick") or 0) > 4,
            "since_fourth_attempt_ms": _ms(third["mono_ns"] - t4["mono_ns"])}
    return res


def _norm(k, decl, bo, bc, bo_ok, reqs, outside, clocks, fnd, w_slots):
    mclock = bo["clock_id"] if bo is not None else None
    integrity = (mclock not in fnd.tainted) if mclock else True
    by_id = {r["request_id"]: r for r in reqs}
    out_ids = {r["request_id"]: r for r in outside}
    planned, missing, late_sent = [], [], []
    for rid in decl["request_ids"]:
        if rid in by_id:
            planned.append(by_id[rid])
        elif rid in out_ids:
            late_sent.append(rid)
        else:
            missing.append(rid)
    p_exc = [r for r in planned if r["class"] == "exceeded"]
    p_ind = [r for r in planned if r["class"] == "indeterminate"]
    if p_exc:
        p_state = "violated"
    elif not integrity or not bo_ok or missing or late_sent or p_ind or bo is None:
        p_state = "unknown"
    else:
        p_state = "held"
    problems = []
    if bo is None:
        problems.append("no block_open")
    if bc is None:
        problems.append("no block_close")
    slots = sorted(r["slot"] for r in reqs)
    if bc is not None and bc["scheduled"].get(k[3]) != w_slots:
        problems.append("block_close: scheduled differs from window_slots")
    if slots != list(range(1, w_slots + 1)):
        problems.append(f"window slots are not exactly 1..{w_slots} ({len(slots)} recorded)")
    if any(r["scheduled_inside"] for r in outside):
        problems.append("a slot scheduled inside the window was sent outside it")
    if bo is not None:
        u = clocks[mclock]["perf_uncertainty_ns"]
        edges = [0] + sorted(r["sent_since_window_start_ns"] for r in reqs) + [bo["duration_ns"]]
        gmax = max(b - a for a, b in zip(edges, edges[1:]))
        if gmax + u > GAP_NS:
            problems.append(f"gap {gmax} ns + u > 250 ms")
    b_exc = [r for r in reqs if r["class"] == "exceeded"]
    b_ind = [r for r in reqs if r["class"] == "indeterminate"]
    if b_exc:
        b_state = "violated"
    elif not integrity or not bo_ok or problems or b_ind:
        b_state = "unknown"
    else:
        b_state = "held"
    return {
        "meter_clock_id": mclock, "meter_journal_integrity": integrity, "block_open_valid": bo_ok,
        "planned": {"state": p_state, "declared_in_order": list(decl["request_ids"]),
                    "slots_of_order": list(sc.PLANNED_SLOTS),
                    "recorded": planned, "missing": missing, "sent_outside_window": late_sent,
                    "violations": p_exc, "indeterminate": p_ind},
        "background": {"state": b_state, "window_requests": len(reqs), "incomplete": problems,
                       "violations": sorted(b_exc, key=lambda r: r["slot"]), "indeterminate": b_ind,
                       "max_latency_ns": max((r["latency_ns"] for r in reqs), default=None)},
        "outside_window": sorted(outside, key=lambda r: r["slot"]),
    }


def _overlap(b, run_id, sides, coord, bo, bc, mchecks, opens, covered_rec, fnd):
    """Causal order of messages only: readiness before the opens, both coverage confirmations before
    the session check, the session check inside the meter's window."""
    failed = []
    ready = coord.get(("meter_ready", b))
    ready_ok = False
    if ready is None or bo is None:
        failed.append("no readiness reply or no block_open")
    elif not (ready["reply_status"] == "ready" and ready["meter_clock_id"] == bo["clock_id"]
              and ready["ready_ns"] == bo["perf_ns"] and ready["run_id"] == bo["run_id"]):
        fnd.add(bo["clock_id"], "readiness", "readiness reply differs from the meter's block_open", _eid(ready))
        failed.append("readiness reply differs from block_open")
    else:
        ready_ok = True
    sent = {s: coord.get(("open_sent", k)) for s, k in sides.items()}
    before = ready is not None and all(x is not None and ready["seq"] < x["seq"] for x in sent.values())
    if not before:
        failed.append("readiness not recorded before both opens")
    check_sent = coord.get(("session_check_sent", b))
    reply = coord.get(("session_check_reply", b))
    per_task = {}
    for s, k in sides.items():
        conf = coord.get(("coverage_confirmed", k))
        rec = covered_rec.get(k)
        st = {"coverage_confirmed": None if conf is None else _eid(conf),
              "deadline_covered": None if rec is None else _eid(rec), "ok": False}
        if conf is None:
            unc = coord.get(("coverage_unconfirmed", k))
            st["unconfirmed_reason"] = None if unc is None else unc["reason"]
            failed.append(f"{s}: coverage not confirmed by the recipient")
        elif rec is None or not (conf["recipient_clock_id"] == rec["clock_id"] and conf["covered_seq"] == rec["seq"]
                                 and conf["covering_seq"] == rec["covering_seq"]
                                 and conf["since_open_mono_ns"] == rec["since_open_mono_ns"]):
            o = opens.get(k)
            fnd.add(o["clock_id"] if o is not None else None, "coverage",
                    "coverage confirmation differs from the recipient's deadline_covered record", _eid(conf))
            failed.append(f"{s}: coverage confirmation not matched")
        elif check_sent is None or conf["seq"] > check_sent["seq"]:
            failed.append(f"{s}: coverage confirmed after the session check was sent")
        else:
            st["ok"] = True
            st["since_open_mono_ns"] = rec["since_open_mono_ns"]
        per_task[s] = st
    in_window = None
    if reply is None or check_sent is None or bo is None:
        failed.append("no session check")
    else:
        m = mchecks.get((reply["meter_clock_id"], reply["check_seq"]))
        if m is None or m["run_id"] != run_id or m["block"] != b or reply["reply_status"] != "ok":
            failed.append("session check reply names no session_check record of this block")
        else:
            t0 = bo["perf_ns"]
            in_window = (t0 <= m["perf_ns"] < t0 + bo["duration_ns"] and m["seq"] > bo["seq"]
                         and (bc is None or m["seq"] < bc["seq"]))
            if m["in_window"] is not in_window or reply["in_window"] is not m["in_window"]:
                fnd.add(m["clock_id"], "recomputation", "recorded in_window differs from the readings", _eid(m))
            if not in_window:
                failed.append("session check outside the meter's window (measurement ended first)")
            per_check = {"event_id": _eid(m), "since_window_start_ns": m["perf_ns"] - t0,
                         "before_window_end_ns": t0 + bo["duration_ns"] - m["perf_ns"]}
    end = coord.get(("meter_session_end", b))
    if end is not None and bc is not None and not (end["meter_clock_id"] == bc["clock_id"]
                                                   and end["close_seq"] == bc["seq"]):
        fnd.add(bc["clock_id"], "session_end", "session end reply differs from block_close", _eid(end))
    ready_to_open = None
    if ready is not None and all(x is not None for x in sent.values()):
        ready_to_open = min(x["perf_ns"] for x in sent.values()) - ready["perf_ns"]
    state = "confirmed" if (not failed and ready_ok and before and all(v["ok"] for v in per_task.values())
                            and in_window) else "gap"
    out = {"state": state, "failed": failed, "ready_reply": None if ready is None else _eid(ready),
           "ready_before_opens": before, "ready_to_first_open_coordinator_ns": ready_to_open,
           "tasks": per_task, "session_check_sent": None if check_sent is None else _eid(check_sent),
           "session_check_in_window": in_window,
           "session_end_reply": None if end is None else _eid(end)}
    if in_window is not None:
        out["session_check"] = per_check
    return out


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
    for m in meta:
        recs = journals[Path(m["file"]).name]
        m["role"], m["clock_id"] = recs[0].get("role"), recs[0].get("clock_id")
    return {"evidence_kind": EVIDENCE_KIND, "evidence_dir": rel,
            "recount_command": f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate_v3.py {rel}",
            "constants": {"deadline_ns": DEADLINE_NS, "observation_gap_ns": GAP_NS, "norm_latency_ns": NORM_NS,
                          "modes_window_ms": sc.MODES, "planned_slots_of_order_1_4": list(sc.PLANNED_SLOTS)},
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
              f"overlap={p['overlap']['state']} pair={p['pair_outcome']}")
    integ = result["integrity"]
    if not integ["accepted"]:
        print(f"INTEGRITY FAILURES: {len(integ['failures'])} (refused records: {len(integ['refused_records'])})")
        for f in integ["failures"]:
            print(f"  {f['kind']}: {f['event_id']}: {f['detail']}" + (f" {f['fields']}" if f.get("fields") else ""))
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
