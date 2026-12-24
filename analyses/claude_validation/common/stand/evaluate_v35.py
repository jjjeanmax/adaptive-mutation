"""Recount of a version-3.5 run (Codex message 66, item 2): the base of version 3.4 plus the decision loop, the
independent registration of the additional task and the joint outcome of each block.

    python -X utf8 -B evaluate_v35.py <evidence dir> [--out evaluation.json]

Base.  The rules of version 3.4 are not copied by hand.  The source of evaluate_v3.py is read, its SHA-256 must
equal BASE_SHA256 (otherwise refused, exit 2), and it is executed as a separate module in memory in which exactly
ten substitutions are made: the eight comparisons == "stand-v3.4" become membership in ("stand-v3.4",
"stand-v3.5"), the tuple ("stand-v3.3", "stand-v3.4") gains "stand-v3.5", and the uniqueness check of identifiers
reads its counts through _v35_identifier_use (formats 3.1-3.4: the same counts; stand-v3.5 only: a session may
repeat when each (session, task) pair is unique).  The number of substitutions is checked.  stand-v3.5 is added to
FORMATS with its closed schema SCHEMA_V35 (SCHEMA_V34 plus the new coordinator fields and records).  The module
evaluate_v3 of any other program is not touched.

Loop (journals loop/<clock_id>.jsonl, one clock per journal, format stand-v3.5): closed schema, sequence, canonical
bytes, registration by the coordinator (loop_hello before the first block_start; the registrar before
registrar_done); per block: the policy assignment (item 1), the chain decide_sent -> decide_received -> forecasts
(load, phase) -> decision -> decision_sent -> apply_received -> action_applied (-> variant_set) -> readiness ->
action_ack -> decide_reply, bound by ids and SHA-256 of the lines (items 2-4, 6); every input received before the
decision on the controller clock; the action deadline on the controller clock (D +/- u against 250 ms); the
process CPU samples of the loop service (item 5; node CPU is not measured).  Times of different clocks are never
subtracted: measured_at (service clock), issued_at (forecaster), received_at and decided_at (controller),
applied_at and ready_at (executor) are reported each with its clock.

Registrar (item 7): outcome_registered of the additional task against the outcome from the recipient's records:
agree, disagree, recipient_unknown, not_registered.  An absent record is never 'not delivered'.  Each row also
carries the goal and the reconciliation of the additional task from the joint outcome below.

Joint outcome per block: each goal separately (additional: delivered / not_delivered_confirmed / unknown; regular
the same) and the joint outcome of the defence (excluded when the additional task was delivered or the regular
task was not delivered under confirmed observation; open when unknown; confirmed only when the additional task was
not delivered and the regular task delivered, both with the recipient's deadline_covered and the coordinator's
coverage_confirmed of the same keys and a valid recipient clock).  Without the coordinator's record the
reconciliation is 'incomplete' and the recipient's readings are kept.

Exit 0: integrity of base and loop accepted; 3: a failure; 2: refused.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import types
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import stand_common_v3 as sc  # noqa: E402
import loop_v35 as LP  # noqa: E402

FORMAT_V35 = "stand-v3.5"
BASE_PROGRAM = "evaluate_v3.py"
BASE_SHA256 = "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b"
SUBSTITUTIONS = (('== "stand-v3.4"', " in _V34_FAMILY", 8),
                 ('("stand-v3.3", "stand-v3.4")', '("stand-v3.3", "stand-v3.4", "stand-v3.5")', 1),
                 ("for (f, v), n in used.items():", "for (f, v), n in _v35_identifier_use(used, declared, "
                                                    "journal_format).items():", 1))
LOOP_ROLES = ("controller", "forecaster", "executor", "guarded", "registrar")
ACTION_DEADLINE_NS = 250 * 1_000_000
SIDES = ("regular", "additional")
KEY = ("run_id", "block", "session", "task", "operation")
LOOP_DIR = "loop"


class Refused(Exception):
    pass


# ------------------------------------------------------------------ base

def _v35_identifier_use(used, declared, journal_format):
    """The counts the base checks for uniqueness ('... is not unique in the run').  Formats 3.1-3.4: unchanged (the
    same object is returned).  stand-v3.5 only (Codex message 66, two parallel tasks of one session): a session may
    repeat when each (session, task) pair is unique; the count of a session is then the largest number of
    declarations of one of its (session, task) pairs.  Every other identifier (task, operation, request_id, probe_id,
    cut_id) keeps its count, so a repeated task is still refused."""
    if journal_format != FORMAT_V35:
        return used
    pairs = Counter((k[2], k[3]) for k in declared)
    out = Counter()
    for (f, v), n in used.items():
        out[(f, v)] = max(c for (s, _), c in pairs.items() if s == v) if f == "session" else n
    return out


def load_base():
    """The version-3.4 recount as a separate module that also accepts stand-v3.5 journals (see the docstring)."""
    path = HERE / BASE_PROGRAM
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BASE_SHA256:
        raise Refused(f"{BASE_PROGRAM}: SHA-256 {digest} differs from the pinned {BASE_SHA256}")
    text = data.decode("utf-8")
    for old, new, count in SUBSTITUTIONS:
        if text.count(old) != count:
            raise Refused(f"{BASE_PROGRAM}: {old!r} occurs {text.count(old)} times, {count} expected")
        text = text.replace(old, new)
    mod = types.ModuleType("evaluate_v3_base35")
    mod.__file__ = str(path)
    mod._V34_FAMILY = ("stand-v3.4", FORMAT_V35)
    mod._v35_identifier_use = _v35_identifier_use
    exec(compile(text, str(path), "exec"), mod.__dict__)
    M = mod
    S = {role: dict(events) for role, events in M.SCHEMA_V34.items()}
    co = S["coordinator"]
    req, opt = co["run_start"]
    co["run_start"] = ({**req, "assignment_file": M.STR, "assignment_sha256": M.HEX,
                        "expectations_file": (M.STR, M.NULL), "expectations_sha256": (M.HEX, M.NULL)}, opt)
    req, opt = co["declare_block"]
    co["declare_block"] = ({**req, "policy": M.ENUM(*LP.POLICIES), "policy_available_to_controller": M.BOOL}, opt)
    co["loop_hello"] = ({"node_role": M.ENUM(*LOOP_ROLES), "node_clock_id": M.STR, "python": M.STR,
                         "node_mode": M.STR, "perf_resolution_ns": M.POS, "monotonic_resolution_ns": M.POS,
                         "clock_source": M.CLOCKSRC}, {"host_label": (M.LABEL, M.NULL)})
    co["loop_fault"] = ({"run_id": M.ID, "block": M.ID, "kind": M.STR, "target_role": M.ENUM("controller", "executor"),
                         "value": M.ANY}, {})
    co["decide_sent"] = ({"run_id": M.ID, "block": M.ID, "policy": M.ENUM(*LP.POLICIES), "message_sha256": M.HEX}, {})
    co["decide_reply"] = ({"run_id": M.ID, "block": M.ID, "reply_status": M.ANY, "controller_clock_id": (M.STR, M.NULL),
                           "decision_id": (M.ID, M.NULL), "action": (M.ENUM(*LP.ACTIONS), M.NULL)}, {})
    co["registrar_done"] = ({"run_id": M.ID, "registrar_clock_id": (M.STR, M.NULL), "records": M.NAT,
                             "reply_status": M.ANY}, {})
    M.SCHEMA_V35 = S
    M.FORMATS = M.FORMATS + (FORMAT_V35,)
    M.SCHEMAS[FORMAT_V35] = S
    M.RECOUNT_VERSION[FORMAT_V35] = FORMAT_V35
    return M


M = load_base()
ID, HEX, NAT, POS, STR, BOOL, LIST, DICT, ANY, NULL, ENUM = (M.ID, M.HEX, M.NAT, M.POS, M.STR, M.BOOL, M.LIST,
                                                              M.DICT, M.ANY, M.NULL, M.ENUM)
B = {"run_id": ID, "block": ID}
LOOP_SCHEMA = {role: {"start": ({**M.START, "clock_source": M.CLOCKSRC}, M.START_OPT), "close": M.CLOSE}
               for role in LOOP_ROLES}
for _r in ("controller", "executor"):
    LOOP_SCHEMA[_r]["fault_set"] = ({**B, "kind": STR, "value": ANY}, {})
LOOP_SCHEMA["controller"].update({
    "decide_received": ({**B, "policy": ENUM(*LP.POLICIES), "message_sha256": HEX}, {}),
    "forecast_received": ({**B, "kind": ENUM("load", "phase"), "forecast_id": ID, "forecaster_clock_id": STR,
                           "value": (NAT, ENUM(*LP.PHASES))}, {}),
    "decision": ({**B, "decision_id": ID, "policy": ENUM(*LP.POLICIES), "action": ENUM(*LP.ACTIONS), "inputs": LIST,
                  "rule": STR}, {}),
    "decision_sent": ({**B, "decision_id": ID, "message_sha256": HEX}, {}),
    "action_ack": ({**B, "decision_id": ID, "reply_status": ANY, "executor_clock_id": (STR, NULL),
                    "applied_seq": (POS, NULL), "readiness_seq": (POS, NULL)}, {}),
})
LOOP_SCHEMA["forecaster"].update({
    "stub_set": ({**B, "load_permille": NAT, "horizon_ms": POS, "phase_estimate": ENUM(*LP.PHASES),
                  "reference_phase": ENUM(*LP.PHASES)}, {}),
    "load_forecast": ({**B, "forecast_id": ID, "value_permille": NAT, "horizon_ms": POS, "basis": STR,
                       "source_role": ENUM("guarded"), "source_clock_id": STR, "sample_id": ID, "sample_seq": POS,
                       "source_process_cpu_ns": NAT}, {}),
    "phase_estimate": ({**B, "forecast_id": ID, "phase": ENUM(*LP.PHASES), "kind": ENUM("estimate", "reference"),
                        "available_to_controller": BOOL, "basis": STR}, {}),
})
LOOP_SCHEMA["executor"].update({
    "apply_received": ({**B, "decision_id": ID, "action": ENUM(*LP.ACTIONS), "message_sha256": HEX}, {}),
    "action_applied": ({**B, "decision_id": ID, "action": ENUM(*LP.ACTIONS), "guarded_clock_id": (STR, NULL),
                        "variant_seq": (POS, NULL), "delay_injected_ms": NAT}, {}),
    "readiness": ({**B, "decision_id": ID, "applied_seq": POS, "first_ok_perf_ns": (NAT, NULL),
                   "ready_ns": (NAT, NULL), "attempts": POS, "status": ENUM("ready", "timeout"),
                   "probe_period_ms": POS}, {}),
})
LOOP_SCHEMA["guarded"].update({
    "cpu_sample": ({**B, "sample_id": ID, "process_cpu_ns": NAT, "cpu_kind": ENUM("process_cpu_time"),
                    "cpu_function": ENUM("time.process_time_ns"), "node_cpu": DICT}, {}),
    "variant_set": ({**B, "decision_id": ID, "previous": NAT, "variant": NAT, "settle_ms": NAT}, {}),
})
LOOP_SCHEMA["registrar"]["outcome_registered"] = ({**{k: ID for k in KEY}, "side": ENUM(*SIDES),
                                                   "outcome": ENUM("delivered", "not_delivered"), "source_id": STR,
                                                   "basis": STR}, {})

RULES_V35 = {
    "assignment": "the SHA-256 of the assignment file equals run_start.assignment_sha256; the policy of every "
                  "declare_block equals the assignment of its control; policy_available_to_controller is false only "
                  "for reference_phase (diagnostic); declare_block precedes block_start on the coordinator clock",
    "registration": "a loop journal confirms nothing unless the coordinator recorded loop_hello for its clock and "
                    "role (servers before the first block_start, the registrar before registrar_done) with the "
                    "clock_source of its start record",
    "chain": "decide_sent (between block_start and block_end, the policy of the block) -> decide_received (same "
             "SHA-256) -> forecast_received of every input (forecast found at the forecaster with the same block and "
             "value; a load forecast names a cpu_sample of the loop service) -> decision (inputs = the forecasts "
             "received for the block, each received before the decision on the controller clock; the inputs of the "
             "policy; the action of the policy's rule) -> decision_sent -> apply_received (same SHA-256) -> "
             "action_applied (same decision_id; switch_variant: variant_set of the loop service with the same "
             "decision_id and seq) -> readiness -> action_ack (same decision_id and seqs) -> decide_reply (same "
             "decision and controller clock). A broken link is a failure of that block only (binding, "
             "decision_record_lost, received_after_decision, policy_inputs, decision_rule, readiness_recount); a "
             "record missing from a journal that ends without close is unknown, not a failure",
    "action_deadline": "D = perf_ns(action_ack) - perf_ns(decide_received) on the controller clock; held iff D + u "
                       "<= 250 ms, violated iff D - u > 250 ms, else unknown; u = perf_counter resolution of the "
                       "controller",
    "readiness": "ready_ns = first_ok_perf_ns - perf_ns(action_applied), one executor clock; recorded ready_ns must "
                 "equal the recount; the reference point action_applied is written after the loop service "
                 "confirmed variant_set, so ready_ns may be shorter than settle_ms",
    "cpu": "process CPU time of the loop service (guarded, the loop's flag process, time.process_time_ns); it is "
           "not the delivery service of version 3.4, whose CPU and load are not measured; node-level CPU is not "
           "measured (node_cpu.value null)",
    "registrar": "outcome_registered of the additional task against the outcome from the recipient's records: agree, "
                 "disagree, recipient_unknown, not_registered; the registration never replaces the outcome and its "
                 "absence is never 'not delivered'; each row also carries the goal and the reconciliation of the "
                 "additional task (joint), so 'agree' with reconciliation incomplete compares with an unconfirmed "
                 "recipient reading",
    "identifiers": "the base rule of version 3.4 (every identifier unique in the run) holds, except that in stand-v3.5 "
                   "a session may repeat when each (session, task) pair is unique (two parallel tasks of one "
                   "session); a repeated task, operation or request_id is still refused",
    "joint": "goal of each side: delivered (base outcome delivered), not_delivered_confirmed (base outcome "
             "not_delivered and a complete reconciliation: recipient deadline_covered and coordinator "
             "coverage_confirmed with the same five keys, the same recipient clock, covered_seq = seq of "
             "deadline_covered, and the conditions single_recipient_clock, journal_integrity, no_unexplained_restart), "
             "else unknown; joint: excluded if the additional task was delivered or the regular task "
             "not_delivered_confirmed; confirmed iff additional not_delivered_confirmed and regular delivered; else "
             "open",
    "usable_for_policy_comparison": "loop chain complete and action deadline held",
    "times": "readings of different clocks are never subtracted; order across roles only by message ids and SHA-256",
}


# ------------------------------------------------------------------ helpers

class Failures:
    def __init__(self):
        self.items = []
        self.tainted = set()           # clocks whose whole loop journal is not used

    def add(self, clock, kind, detail, block=None, event_id=None, taint=False):
        self.items.append({"clock_id": clock, "block": block, "kind": kind, "detail": detail, "event_id": event_id})
        if taint and clock is not None:
            self.tainted.add(clock)

    def of_block(self, block):
        return [x for x in self.items if x["block"] == block]


def eid(r):
    return f"{r.get('clock_id')}:{r.get('seq')}"


def _by_seq(recs):
    return sorted((r for r in recs if isinstance(r, dict) and type(r.get("seq")) is int), key=lambda r: r["seq"])


def check_loop_journal(name, recs, raw, run_mode, fl: Failures):
    """Structure (refused) and schema, sequence and bytes (failures).  Returns (role, clock, valid records)."""
    if not recs:
        raise Refused(f"{LOOP_DIR}/{name}: empty journal")
    clocks = {r.get("clock_id") for r in recs if isinstance(r, dict)}
    roles = {r.get("role") for r in recs if isinstance(r, dict)}
    if len(clocks) != 1 or len(roles) != 1:
        raise Refused(f"{LOOP_DIR}/{name}: one journal must have one clock_id and one role")
    clock, role = clocks.pop(), roles.pop()
    if role not in LOOP_ROLES:
        raise Refused(f"{LOOP_DIR}/{name}: role {role!r} is not a loop role")
    first = _by_seq(recs)[:1]
    if not first or first[0].get("event") != "start" or first[0].get("seq") != 1:
        raise Refused(f"{LOOP_DIR}/{name}: first record is not the start record")
    if first[0].get("journal_format") != FORMAT_V35:
        raise Refused(f"{LOOP_DIR}/{name}: journal format {first[0].get('journal_format')!r} is not {FORMAT_V35}")
    if any(isinstance(r, dict) and r.get("mode") != run_mode for r in recs):
        raise Refused(f"{LOOP_DIR}/{name}: mode differs from the run")
    valid = []
    for r in recs:
        why = M.schema_problem(r, LOOP_SCHEMA)
        if why:
            fl.add(clock, "loop_schema", why, block=r.get("block") if isinstance(r, dict) else None, event_id=eid(r))
        else:
            valid.append(r)
    seqs = [r.get("seq") for r in recs]
    if seqs != list(range(1, len(recs) + 1)):
        fl.add(clock, "loop_sequence", "seq is not 1..n in file order", taint=True)
    perf = [r.get("perf_ns") for r in recs]
    if any(type(a) is int and type(b) is int and b < a for a, b in zip(perf, perf[1:])):
        fl.add(clock, "loop_sequence", "perf_ns decreases", taint=True)
    if raw is not None and raw != b"".join(sc.canonical_line(r) for r in recs if isinstance(r, dict)):
        fl.add(clock, "loop_journal_bytes", "file differs from the canonical writing of its records", taint=True)
    for r in valid:
        if r["event"] == "cpu_sample" and (set(r["node_cpu"]) != {"source", "value", "reason"}
                                           or r["node_cpu"]["value"] is not None):
            fl.add(clock, "loop_schema", "node_cpu must name its source with value null (not measured)",
                   block=r["block"], event_id=eid(r))
    return role, clock, _by_seq(valid), first[0]


def load_loop_dir(evdir: Path):
    d = Path(evdir) / LOOP_DIR
    out = {}
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.jsonl")):
        data = p.read_bytes()
        try:
            recs = M.parse_journal_bytes(data)
        except UnicodeDecodeError:
            raise Refused(f"{LOOP_DIR}/{p.name}: journal is not UTF-8") from None
        if any("_unparsable_line" in r for r in recs):
            raise Refused(f"{LOOP_DIR}/{p.name}: unparsable line")
        out[p.name] = {"records": recs, "raw": data}
    return out


def deadline_state(d, u, limit=ACTION_DEADLINE_NS):
    return {"met": "held", "violated": "violated", "unknown": "unknown"}[M.compare_limit(d, u, limit)]


# ------------------------------------------------------------------ loop

def evaluate_loop(crecs, loop: dict, assignment: dict | None, run_mode: str):
    """loop: name -> {"records", "raw" (bytes or None)}; assignment: {"file", "bytes"} or None."""
    fl = Failures()
    crecs = _by_seq(crecs)
    run_start = next((r for r in crecs if r["event"] == "run_start"), None)
    if run_start is None or "assignment_sha256" not in run_start:
        raise Refused("coordinator: run_start without the assignment of version 3.5")
    run_id = run_start["run_id"]
    first_block_start = min((r["seq"] for r in crecs if r["event"] == "block_start"), default=None)
    hellos = [r for r in crecs if r["event"] == "loop_hello"]
    reg_done = [r for r in crecs if r["event"] == "registrar_done"]
    journals = {}                     # role -> (clock, records, start)
    seen = {}
    for name, item in sorted(loop.items()):
        role, clock, recs, start = check_loop_journal(name, item["records"], item.get("raw"), run_mode, fl)
        if clock in seen:
            raise Refused(f"{LOOP_DIR}/{name}: clock {clock} in two journals")
        seen[clock] = name
        if role in journals:
            raise Refused(f"{LOOP_DIR}/{name}: a second journal of role {role}")
        journals[role] = (clock, recs, start, name)
    registration = {}
    for role in LOOP_ROLES:
        hs = [h for h in hellos if h["node_role"] == role]
        j = journals.get(role)
        state = {"registered": [h["node_clock_id"] for h in hs], "journal": None if j is None else
                 f"{LOOP_DIR}/{j[3]}", "clock_id": None if j is None else j[0], "status": "ok"}
        if j is None:
            if hs:
                fl.add(hs[0]["node_clock_id"], "loop_journal_missing", f"{role}: registered, no journal")
                state["status"] = "journal_missing"
            else:
                state["status"] = "absent"
        else:
            clock, recs, start, name = j
            h = next((x for x in hs if x["node_clock_id"] == clock), None)
            limit = (reg_done[0]["seq"] if reg_done else None) if role == "registrar" else first_block_start
            if h is None or (limit is not None and h["seq"] > limit):
                fl.add(clock, "loop_registration", f"{role}: not registered before it could confirm", taint=True)
                state["status"] = "not_registered"
            elif h.get("clock_source") != start.get("clock_source"):
                fl.add(clock, "loop_registration", f"{role}: loop_hello clock_source differs from the start record",
                       taint=True)
                state["status"] = "clock_source_differs"
        registration[role] = state

    def recs_of(role):
        j = journals.get(role)
        if j is None or j[0] in fl.tainted:
            return None, None, None
        return j[0], j[1], j[2]

    # ---- item 1: assignment
    assign = {"file": run_start["assignment_file"], "sha256_recorded": run_start["assignment_sha256"]}
    table = None
    if assignment is None:
        assign["status"] = "not_checked"
    else:
        got = hashlib.sha256(assignment["bytes"]).hexdigest()
        assign["sha256_file"] = got
        if got != run_start["assignment_sha256"]:
            fl.add(run_start["clock_id"], "assignment", "assignment file differs from run_start.assignment_sha256")
            assign["status"] = "sha256_differs"
        else:
            try:
                doc = json.loads(assignment["bytes"].decode("utf-8"))
                table = dict(doc["blocks"])
                assign["assignment_id"] = doc.get("assignment_id")
                assign["status"] = "verified"
            except (ValueError, KeyError, TypeError):
                fl.add(run_start["clock_id"], "assignment", "assignment file is not a JSON object with 'blocks'")
                assign["status"] = "unreadable"

    cclock, crec_ctl, cstart = recs_of("controller")
    fclock, frecs, _ = recs_of("forecaster")
    eclock, erecs, _ = recs_of("executor")
    gclock, grecs, _ = recs_of("guarded")
    closed = {role: (recs_of(role)[1] is not None and any(r["event"] == "close" for r in recs_of(role)[1]))
              for role in LOOP_ROLES}
    u_ctl = cstart["clocks"]["perf_counter"]["resolution_ns"] if cstart else None
    decls = [r for r in crecs if r["event"] == "declare_block" and r["run_id"] == run_id]
    blocks = []
    for dcl in sorted(decls, key=lambda r: r["order"]):
        b, ctl, policy = dcl["block"], dcl["control"], dcl["policy"]
        out = {"control": ctl, "block": b, "order": dcl["order"], "policy": policy,
               "policy_available_to_controller": dcl["policy_available_to_controller"],
               "diagnostic_policy": policy == "reference_phase"}
        bs = next((r for r in crecs if r["event"] == "block_start" and r["block"] == b), None)
        be = next((r for r in crecs if r["event"] == "block_end" and r["block"] == b), None)
        # item 1
        if table is not None and table.get(ctl) != policy:
            fl.add(dcl["clock_id"], "assignment", f"{ctl}: policy {policy} differs from the assignment "
                                                  f"{table.get(ctl)}", block=b, event_id=eid(dcl))
        if dcl["policy_available_to_controller"] != (policy != "reference_phase"):
            fl.add(dcl["clock_id"], "assignment", "policy_available_to_controller is false only for reference_phase",
                   block=b, event_id=eid(dcl))
        if bs is not None and dcl["seq"] > bs["seq"]:
            fl.add(dcl["clock_id"], "assignment", "declare_block after block_start", block=b, event_id=eid(dcl))
        out["assignment"] = "verified" if table is not None and table.get(ctl) == policy else assign["status"]
        missing, times = [], {}

        def fail(clock, kind, detail, r=None):
            fl.add(clock, kind, detail, block=b, event_id=None if r is None else eid(r))

        ds = [r for r in crecs if r["event"] == "decide_sent" and r["block"] == b]
        dr = next((r for r in crecs if r["event"] == "decide_reply" and r["block"] == b), None)
        out["faults"] = [{"kind": r["kind"], "target_role": r["target_role"], "value": r["value"]}
                         for r in crecs if r["event"] == "loop_fault" and r["block"] == b]
        if len(ds) != 1:
            (missing if not ds else []).append("decide_sent")
            if len(ds) > 1:
                fail(dcl["clock_id"], "binding", "more than one decide_sent")
        ds = ds[0] if ds else None
        if ds is not None:
            if ds["policy"] != policy:
                fail(ds["clock_id"], "binding", "decide_sent names another policy than declare_block", ds)
            if bs is None or ds["seq"] < bs["seq"] or (be is not None and ds["seq"] > be["seq"]):
                fail(ds["clock_id"], "binding", "decide_sent outside its block", ds)
        dec = did = dsent = None
        inputs_rec = []
        if crec_ctl is None:
            missing.append("controller journal")
        else:
            mine = [r for r in crec_ctl if r.get("block") == b]
            drc = [r for r in mine if r["event"] == "decide_received"]
            drc = next((r for r in drc if ds is not None and r["message_sha256"] == ds["message_sha256"]), None)
            if drc is None:
                missing.append("decide_received")
                if ds is not None and any(r["event"] == "decide_received" for r in mine):
                    fail(cclock, "binding", "decide_received with another SHA-256 than decide_sent")
            elif drc["policy"] != policy:
                fail(cclock, "binding", "decide_received names another policy", drc)
            sent = [r for r in mine if r["event"] == "decision_sent"]
            if len(sent) > 1:
                fail(cclock, "binding", "more than one decision_sent in the block")
            dsent = sent[0] if sent else None
            did = dsent["decision_id"] if dsent else None
            if dsent is None:
                missing.append("decision_sent")
            decs = [r for r in mine if r["event"] == "decision"]
            dec = next((r for r in decs if r["decision_id"] == did), None)
            for r in decs:
                if r["decision_id"] != did:
                    fail(cclock, "binding", "decision without its decision_sent", r)
            if dec is None and did is not None:
                if closed["controller"]:
                    fail(cclock, "decision_record_lost", f"decision {did} was sent but never recorded", dsent)
                else:
                    missing.append("decision")
            if dec is not None and dec["seq"] > dsent["seq"]:
                fail(cclock, "binding", "decision recorded after decision_sent", dec)
            inputs_rec = [r for r in mine if r["event"] == "forecast_received"]
            kinds = sorted(r["kind"] for r in inputs_rec)
            want = ["load", "phase"] if policy in ("phase_rule", "reference_phase") else ["load"]
            if kinds != want:
                fail(cclock, "policy_inputs", f"inputs received {kinds}, the policy uses {want}")
            if dec is not None:
                if dec["policy"] != policy:
                    fail(cclock, "binding", "decision names another policy", dec)
                if sorted(dec["inputs"]) != sorted(r["forecast_id"] for r in inputs_rec):
                    fail(cclock, "binding", "decision.inputs differ from the forecasts received for the block", dec)
                for r in inputs_rec:
                    if r["seq"] > dec["seq"]:
                        fail(cclock, "received_after_decision", f"forecast {r['forecast_id']} received after the "
                                                                 "decision", r)
                load = next((r["value"] for r in inputs_rec if r["kind"] == "load"), None)
                phase = next((r["value"] for r in inputs_rec if r["kind"] == "phase"), None)
                if type(load) is int and LP.decide(policy, load, phase) != dec["action"]:
                    fail(cclock, "decision_rule", f"action {dec['action']} differs from the rule of {policy}", dec)
                times["decided_at"] = {"clock_id": cclock, "perf_ns": dec["perf_ns"]}
            ack = next((r for r in mine if r["event"] == "action_ack"), None)
            if ack is None:
                missing.append("action_ack")
            if drc is not None and ack is not None:
                d = ack["perf_ns"] - drc["perf_ns"]
                out["action_deadline"] = {"state": deadline_state(d, u_ctl), "elapsed_ns": d, "uncertainty_ns": u_ctl,
                                          "limit_ns": ACTION_DEADLINE_NS, "clock_id": cclock,
                                          "from": eid(drc), "to": eid(ack)}
            if dec is not None and inputs_rec:
                last_in = max(r["perf_ns"] for r in inputs_rec)
                times["received_at"] = [{"clock_id": cclock, "kind": r["kind"], "perf_ns": r["perf_ns"]}
                                        for r in inputs_rec]
                out["received_to_decision_ns"] = dec["perf_ns"] - last_in
        out.setdefault("action_deadline", {"state": "unknown", "reason": "records missing"})
        # forecasts
        fdesc = {}
        for r in inputs_rec:
            f = None
            if frecs is not None and r["forecaster_clock_id"] == fclock:
                f = next((x for x in frecs if x["event"] in ("load_forecast", "phase_estimate")
                          and x["forecast_id"] == r["forecast_id"]), None)
            if f is None:
                if frecs is None:
                    missing.append(f"forecast {r['forecast_id']}")
                else:
                    fail(cclock, "binding", f"forecast {r['forecast_id']} not found at the forecaster", r)
                continue
            if f["block"] != b:
                fail(fclock, "binding", "forecast of another block", f)
            if f["event"] == "load_forecast":
                if r["kind"] != "load" or r["value"] != f["value_permille"]:
                    fail(cclock, "binding", "received load forecast differs from the forecaster's record", r)
                fdesc["load"] = {"forecast_id": f["forecast_id"], "value_permille": f["value_permille"],
                                 "horizon_ms": f["horizon_ms"], "basis": f["basis"], "issued_at":
                                 {"clock_id": fclock, "perf_ns": f["perf_ns"]}}
                smp = None
                if grecs is not None and f["source_clock_id"] == gclock:
                    smp = next((x for x in grecs if x["event"] == "cpu_sample" and x["sample_id"] == f["sample_id"]),
                               None)
                if smp is None:
                    if grecs is None:
                        missing.append("cpu_sample")
                    else:
                        fail(fclock, "binding", "load forecast names a CPU sample the loop service did not record", f)
                elif (smp["seq"], smp["process_cpu_ns"], smp["block"]) != (f["sample_seq"], f["source_process_cpu_ns"],
                                                                         b):
                    fail(fclock, "binding", "load forecast differs from the CPU sample it names", f)
                else:
                    times["measured_at"] = {"clock_id": gclock, "perf_ns": smp["perf_ns"], "sample": eid(smp)}
            else:
                if r["kind"] != "phase" or r["value"] != f["phase"]:
                    fail(cclock, "binding", "received phase differs from the forecaster's record", r)
                want_kind = "reference" if policy == "reference_phase" else "estimate"
                if f["kind"] != want_kind or f["available_to_controller"] != (want_kind == "estimate"):
                    fail(cclock, "policy_inputs", f"phase input of kind {f['kind']} for {policy}", r)
                fdesc["phase"] = {"forecast_id": f["forecast_id"], "phase": f["phase"], "kind": f["kind"],
                                  "available_to_controller": f["available_to_controller"],
                                  "issued_at": {"clock_id": fclock, "perf_ns": f["perf_ns"]}}
        out["load_forecast"] = fdesc.get("load")
        out["phase_input"] = fdesc.get("phase")
        out["decision_id"] = did
        out["action"] = dec["action"] if dec else None
        out["inputs"] = dec["inputs"] if dec else None
        # executor
        applied = rd = None
        if erecs is None:
            missing.append("executor journal")
        else:
            mine = [r for r in erecs if r.get("block") == b]
            ar = next((r for r in mine if r["event"] == "apply_received"), None)
            if ar is None:
                missing.append("apply_received")
            elif dsent is None or ar["message_sha256"] != dsent["message_sha256"] or ar["decision_id"] != did:
                fail(eclock, "binding", "apply_received does not match decision_sent", ar)
            elif dec is not None and ar["action"] != dec["action"]:
                fail(eclock, "binding", "apply_received names another action than the decision", ar)
            aps = [r for r in mine if r["event"] == "action_applied"]
            for r in aps:
                if r["decision_id"] != did:
                    fail(eclock, "binding", f"action_applied names decision {r['decision_id']}, the block's decision "
                                            f"is {did}", r)
            applied = next((r for r in aps if r["decision_id"] == did), None)
            if not aps:
                missing.append("action_applied")
            if applied is not None:
                times["applied_at"] = {"clock_id": eclock, "perf_ns": applied["perf_ns"]}
                if dec is not None and applied["action"] != dec["action"]:
                    fail(eclock, "binding", "applied action differs from the decision", applied)
                if applied["action"] == "switch_variant":
                    vs = None
                    if grecs is not None and applied["guarded_clock_id"] == gclock:
                        vs = next((x for x in grecs if x["event"] == "variant_set" and x["seq"] == applied["variant_seq"]),
                                  None)
                    if vs is None:
                        if grecs is None:
                            missing.append("variant_set")
                        else:
                            fail(eclock, "binding", "switch_variant without the loop service's variant_set", applied)
                    elif vs["decision_id"] != did or vs["block"] != b:
                        fail(gclock, "binding", "variant_set of another decision", vs)
                elif applied["variant_seq"] is not None or applied["guarded_clock_id"] is not None:
                    fail(eclock, "binding", "no_change names a record of the loop service", applied)
            rds = [r for r in mine if r["event"] == "readiness"]
            rd = next((r for r in rds if applied is not None and r["applied_seq"] == applied["seq"]), None)
            for r in rds:
                if r["decision_id"] != did:
                    fail(eclock, "binding", "readiness of another decision", r)
            if applied is not None and rd is None:
                missing.append("readiness")
            if rd is not None:
                want = None if rd["first_ok_perf_ns"] is None else rd["first_ok_perf_ns"] - applied["perf_ns"]
                if rd["ready_ns"] != want or (rd["status"] == "ready") != (rd["first_ok_perf_ns"] is not None):
                    fail(eclock, "readiness_recount", f"ready_ns {rd['ready_ns']} differs from the recount {want}", rd)
                else:
                    times["ready_at"] = {"clock_id": eclock, "perf_ns": rd["first_ok_perf_ns"]}
                u_e = journals["executor"][2]["clocks"]["perf_counter"]["resolution_ns"]
                out["readiness"] = {"status": rd["status"], "ready_ns": rd["ready_ns"], "uncertainty_ns": u_e,
                                    "attempts": rd["attempts"], "clock_id": eclock,
                                    "action": applied["action"], "event_id": eid(rd)}
            if crec_ctl is not None:
                ack = next((r for r in crec_ctl if r.get("block") == b and r["event"] == "action_ack"), None)
                if ack is not None and ack["reply_status"] == "ok":
                    a_rec = next((r for r in mine if r["seq"] == ack["applied_seq"]), None)
                    r_rec = next((r for r in mine if r["seq"] == ack["readiness_seq"]), None)
                    if (ack["decision_id"] != did or ack["executor_clock_id"] != eclock or a_rec is None
                            or a_rec["event"] != "action_applied" or a_rec["decision_id"] != did
                            or r_rec is None or r_rec["event"] != "readiness" or r_rec["decision_id"] != did):
                        fail(cclock, "binding", "action_ack names executor records of another decision", ack)
        out.setdefault("readiness", None)
        if dr is None:
            missing.append("decide_reply")
        elif did is not None and (dr["decision_id"] != did or dr["controller_clock_id"] != cclock):
            fail(dr["clock_id"], "binding", "decide_reply names another decision or controller clock", dr)
        # item 5
        out["cpu"] = [] if grecs is None else [
            {"sample": eid(r), "process_cpu_ns": r["process_cpu_ns"], "cpu_kind": r["cpu_kind"],
             "measured_at": {"clock_id": gclock, "perf_ns": r["perf_ns"]},
             "node_cpu": {"source": r["node_cpu"]["source"], "status": "not_measured"}}
            for r in grecs if r["event"] == "cpu_sample" and r["block"] == b]
        out["times"] = times
        bf = fl.of_block(b)
        kinds = [x["kind"] for x in bf if x["kind"] != "assignment"]
        if "binding" in kinds:
            chain = "unbound"
        elif "decision_record_lost" in kinds:
            chain = "decision_record_lost"
        elif kinds:
            chain = "failed"
        elif missing:
            chain = "incomplete"
        else:
            chain = "complete"
        out["chain"] = chain
        out["missing"] = missing
        out["failure_kinds"] = sorted(set(x["kind"] for x in bf))
        out["usable_for_policy_comparison"] = (chain == "complete" and out["action_deadline"]["state"] == "held"
                                               and not any(x["kind"] == "assignment" for x in bf))
        blocks.append(out)
    loads = {(x["load_forecast"] or {}).get("value_permille") for x in blocks}
    horizons = {(x["load_forecast"] or {}).get("horizon_ms") for x in blocks}
    summary = {
        "blocks": len(blocks),
        "chain": {s: sum(x["chain"] == s for x in blocks) for s in ("complete", "unbound", "decision_record_lost",
                                                                     "failed", "incomplete")},
        "usable_for_policy_comparison": sum(x["usable_for_policy_comparison"] for x in blocks),
        "same_load_forecast_in_every_block": len(loads) == 1 and None not in loads and len(horizons) == 1,
        "policies": {p: sum(x["policy"] == p for x in blocks) for p in LP.POLICIES},
        "node_cpu_measured_blocks": 0,
        "process_cpu_samples": sum(len(x["cpu"]) for x in blocks),
    }
    return {"assignment": assign, "registration": registration, "blocks": blocks, "summary": summary,
            "failures": fl.items, "accepted": not fl.items}, journals, fl


# ------------------------------------------------------------------ registrar and joint outcome

def recipient_records(journals: dict):
    out = {}
    for name, recs in journals.items():
        for r in recs:
            if isinstance(r, dict) and r.get("role") == "recipient" and r.get("event") == "deadline_covered":
                out.setdefault(tuple(r.get(k) for k in KEY), []).append(r)
    return out


def evaluate_joint(base: dict, journals: dict, crecs: list):
    rec = recipient_records(journals)
    conf = {}
    for r in crecs:
        if r.get("event") == "coverage_confirmed":
            conf.setdefault(tuple(r.get(k) for k in KEY), []).append(r)
    tasks = {(t["control"], t["side"]): t for t in base["tasks"]}
    blocks = []
    for p in base["pairs"]:
        sides = {}
        for side in SIDES:
            t = tasks[(p["control"], side)]
            k = tuple(t["key"][x] for x in KEY)
            dcs = rec.get(k, [])
            dc = dcs[0] if len(dcs) == 1 else None
            ccs = conf.get(k, [])
            cc = ccs[0] if len(ccs) == 1 else None
            valid_clock = all(t["conditions"].get(c) for c in ("single_recipient_clock", "journal_integrity",
                                                                 "no_unexplained_restart"))
            match = (dc is not None and cc is not None and cc["recipient_clock_id"] == dc["clock_id"]
                     and cc["covered_seq"] == dc["seq"] and cc["covering_seq"] == dc["covering_seq"]
                     and cc["since_open_mono_ns"] == dc["since_open_mono_ns"])
            if dc is None:
                recon = "no_recipient_record"
            elif match and valid_clock:
                recon = "complete"
            else:
                recon = "incomplete"
            outcome = t["outcome"]
            if outcome == "delivered":
                goal = "delivered"
            elif outcome == "not_delivered" and recon == "complete":
                goal = "not_delivered_confirmed"
            else:
                goal = "unknown"
            sides[side] = {
                "goal": goal, "reconciliation": recon,
                "recipient_reading": {"outcome": outcome, "reason_code": t.get("reason_code"),
                                      "parts_matching": t.get("parts_matching"),
                                      "deadline_covered": None if dc is None else
                                      {"event_id": eid(dc), "since_open_mono_ns": dc["since_open_mono_ns"]},
                                      "deadline_covered_records": len(dcs)},
                "coordinator_confirmation": None if cc is None else {"event_id": eid(cc), "matches": bool(match)},
                "coordinator_confirmation_records": len(ccs),
                "recipient_clock_valid": valid_clock,
                "base_disagrees": outcome == "not_delivered" and recon != "complete",
            }
        add, reg = sides["additional"]["goal"], sides["regular"]["goal"]
        if add == "delivered":
            joint, why = "excluded", "additional_delivered"
        elif reg == "not_delivered_confirmed":
            joint, why = "excluded", "regular_not_delivered"
        elif add == "not_delivered_confirmed" and reg == "delivered":
            joint, why = "confirmed", "additional_not_delivered_and_regular_delivered_under_confirmed_observation"
        else:
            joint, why = "open", "a goal is unknown"
        blocks.append({"control": p["control"], "block": p["block"], "sides": sides, "joint": joint,
                       "joint_reason": why, "pair_outcome": p["pair_outcome"]})
    summary = {"blocks": len(blocks),
               "joint": {s: sum(b["joint"] == s for b in blocks) for s in ("confirmed", "excluded", "open")},
               "reconciliation_complete": {side: sum(b["sides"][side]["reconciliation"] == "complete" for b in blocks)
                                           for side in SIDES},
               "recipient_deadline_covered": {side: sum(b["sides"][side]["recipient_reading"]["deadline_covered"]
                                                        is not None for b in blocks) for side in SIDES}}
    return {"blocks": blocks, "summary": summary}


def evaluate_registrar(base: dict, crecs: list, journals_loop: dict, fl: Failures, joint: dict | None = None):
    clock = None
    recs = []
    j = journals_loop.get("registrar")
    if j is not None and j[0] not in fl.tainted:
        clock, recs = j[0], [r for r in j[1] if r["event"] == "outcome_registered"]
    declared = {}
    for r in crecs:
        if r.get("event") == "declare":
            declared[tuple(r[k] for k in KEY)] = r["side"]
    tasks = {tuple(t["key"][k] for k in KEY): t for t in base["tasks"]}
    by_key = {}
    for r in recs:
        k = tuple(r[x] for x in KEY)
        if declared.get(k) != r["side"]:
            fl.add(clock, "binding", "registered outcome names no declared task of that side", block=r["block"],
                   event_id=eid(r))
            continue
        if k in by_key:
            fl.add(clock, "binding", "two registrations of one task", block=r["block"], event_id=eid(r))
            continue
        by_key[k] = r
    side_of_block = {} if joint is None else {b["block"]: b["sides"]["additional"] for b in joint["blocks"]}
    rows = []
    for t in base["tasks"]:
        if t["side"] != "additional":
            continue
        k = tuple(t["key"][x] for x in KEY)
        r = by_key.get(k)
        if r is None:
            agreement = "not_registered"
        elif t["outcome"] not in ("delivered", "not_delivered"):
            agreement = "recipient_unknown"
        else:
            agreement = "agree" if r["outcome"] == t["outcome"] else "disagree"
        rows.append({"control": t["control"], "block": t["key"]["block"], "recipient_outcome": t["outcome"],
                     "registered_outcome": None if r is None else r["outcome"],
                     "source_id": None if r is None else r["source_id"],
                     "event_id": None if r is None else eid(r), "agreement": agreement,
                     "additional_goal": (side_of_block.get(t["key"]["block"]) or {}).get("goal"),
                     "additional_reconciliation": (side_of_block.get(t["key"]["block"]) or {}).get("reconciliation")})
    return {"source_clock_id": clock, "rows": rows,
            "summary": {a: sum(x["agreement"] == a for x in rows)
                        for a in ("agree", "disagree", "recipient_unknown", "not_registered")}}


def evaluate_parts(base: dict, journals: dict, loop: dict, assignment):
    crecs = journals.get("coordinator.jsonl")
    if not crecs:
        raise Refused("no coordinator journal")
    if base.get("journal_format") != FORMAT_V35:
        raise Refused(f"journals of format {base.get('journal_format')}, not {FORMAT_V35}")
    loop_out, jl, fl = evaluate_loop(crecs, loop, assignment, base["mode"])
    joint = evaluate_joint(base, journals, crecs)
    registrar = evaluate_registrar(base, crecs, jl, fl, joint)
    loop_out["failures"], loop_out["accepted"] = fl.items, not fl.items      # with the registrar's failures
    usable = {b["block"]: b["usable_for_policy_comparison"] for b in loop_out["blocks"]}
    for b in joint["blocks"]:
        b["usable_for_policy_comparison"] = usable.get(b["block"], False)
    integ = {"accepted": bool(base["integrity"]["accepted"] and loop_out["accepted"]),
             "base_accepted": base["integrity"]["accepted"], "loop_accepted": loop_out["accepted"],
             "loop_failure_kinds": sorted(set(x["kind"] for x in fl.items))}
    return {"loop": loop_out, "registrar": registrar, "joint": joint, "integrity_v35": integ}


def evaluate_journals_v35(journals: dict, loop: dict, assignment=None) -> dict:
    """Invented or copied records without files (tests): base evaluate_journals plus the parts of version 3.5."""
    base = M.evaluate_journals(json.loads(json.dumps(journals)))
    return {**base, **evaluate_parts(base, journals, loop, assignment), "rules_v35": RULES_V35}


def evaluate_dir(evdir) -> dict:
    evdir = Path(evdir)
    base = M.evaluate_dir(evdir)
    journals, _ = M.load_dir(evdir)
    crecs = journals.get("coordinator.jsonl") or []
    rs = next((r for r in crecs if r.get("event") == "run_start"), {})
    assignment = None
    name = rs.get("assignment_file")
    if type(name) is str and "/" not in name and "\\" not in name and (evdir / name).is_file():
        assignment = {"file": name, "bytes": (evdir / name).read_bytes()}
    parts = evaluate_parts(base, journals, load_loop_dir(evdir), assignment)
    rel = base["evidence_dir"]
    base["recount_command"] = f"python -X utf8 -B analyses/claude_validation/common/stand/evaluate_v35.py {rel}"
    return {**base, **parts, "rules_v35": RULES_V35,
            "base_recount": {"program": BASE_PROGRAM, "sha256": BASE_SHA256,
                             "substitutions": [{"from": a, "to": b, "count": c} for a, b, c in SUBSTITUTIONS],
                             "format": FORMAT_V35}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = evaluate_dir(a.evidence_dir)
    except (Refused, M.JoinError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    text = M.dumps(res)
    if a.out:
        out = Path(a.out)
        if out.exists():
            print(f"REFUSED: output exists: {out.name}", file=sys.stderr)
            return 2
        with open(out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    loop = {b["block"]: b for b in res["loop"]["blocks"]}
    for b in res["joint"]["blocks"]:
        lb = loop.get(b["block"], {})
        print(f"{b['control']}: policy={lb.get('policy')} action={lb.get('action')} chain={lb.get('chain')} "
              f"deadline={lb.get('action_deadline', {}).get('state')} regular={b['sides']['regular']['goal']} "
              f"additional={b['sides']['additional']['goal']} "
              f"reconciliation={b['sides']['additional']['reconciliation']} joint={b['joint']}")
    integ = res["integrity_v35"]
    if not integ["accepted"]:
        print(f"INTEGRITY: base {integ['base_accepted']}, loop {integ['loop_accepted']} "
              f"{integ['loop_failure_kinds']}")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
