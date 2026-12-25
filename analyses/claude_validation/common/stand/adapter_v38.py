"""Journals of format stand-v3.8 read into the structures of the recount layer (pilot 76, stage 1).

As adapter_v36 reuses the functions of adapter_v3 unchanged and adds only the rule of 3.6, this module reuses the
frozen base of version 3.4 unchanged and adds only what is new in 3.8.  The base evaluate_v3.py is imported, never
changed or substituted; the imported module must be the file evaluate_v3.py next to this module and its SHA-256 must
equal BASE_SHA256 (otherwise Refused at import; the sum is taken over E.__file__, the code that runs).  Used from it:
the schema vocabulary (ID, HEX, NAT, ...), SCHEMA_V34, schema_problem, parse_journal_bytes, deadline_class.

Layout of a v3.8 evidence directory (the coordinator of stage 2 is to write it so):
  journals/   coordinator, recipient, meter, service and client journals (as in 3.4; read by the base)
  loop/       journals of the loop roles, each with its own clock (executor_v38 now; controller and forecaster in
              stage 2), as loop/ of version 3.5
  background/ journals of the background clients (role background; context only, never read by the base)
Structures returned by load_v38: journals {name: [records]}, raw {name: bytes}, meta, tails (as
evaluate_v3.load_dir(with_raw=True) with the torn-tail rule of 3.4 applied to stand-v3.8: bytes after the last LF are a
torn tail; a journal without any LF holds no record and is listed, not joined, except coordinator.jsonl, which the
base always parses, so a coordinator journal without a complete record is Refused), loop and background
{name: {"records", "raw", "tail"}} (as evaluate_v35.load_loop_dir, plus the torn tail or None).  Every journal must be
stand-v3.8 (one run, one format).

Schema.  schema_v38(base) is SCHEMA_V34 of the given base plus NEW_RECORDS: recipient 'rotation', 'observe' (with
line_clock), 'clock_start', 'line' (the registration of an incoming line, recipient_v38) and the v3.8 form of 'reject'
(identifiers of the form of a key only, decision_id, observe_id, integer part and tick, message_sha256); service
'count' (window_ns fixed at 1000 ms, PILOT76.md, sec. 2), 'count_answer', 'reject', 'process_time' (the CPU time of the
service after every cut, and once right after the start record with run_id, block, cut_id and cut_seq null) and the
close record with the optional field owed; coordinator: the records of coordinator_v38 (COORDINATOR_V38: run_start,
declare_block and declare with the fields of the plan, declare_background, loop_hello, background_go, background_cut,
background_cut_unconfirmed, decide_sent, decide_reply, clock_start_sent, clock_start_reply, go_sent (the five keys of
the task of a client, written just before GO is sent to that client), estimator_declared, estimator_prepare_sent,
estimator_prepare_reply).  LOOP_SCHEMA_V38 holds the executor, the forecaster and the controller (with
estimator_prepare, estimate with send_elapsed_ns and estimator_end of stage 2), BACKGROUND_SCHEMA_V38 the background
client.  Records of 3.4 keep their schema.  The loader base_v38.load_base installs
schema_v38(M.SCHEMA_V34) into its own copy M of the base, as evaluate_v36 installs SCHEMA_V36; this module installs
nothing anywhere.

Views and checks (readings of one clock only; readings of different processes are never subtracted):
  view_v38        the new records: rotation, observe, count, reject (all roles), each with its event id
  observe_check   every observe record against the snapshot recomputed from the records of the same recipient journal
                  with a lower seq (records and the registration of lines, recipient_v38.line_view), its digest and
                  its line_clock (the clock_start of the block and the perf_ns of the observe record itself)
  count_check     every count record against the accept records of the same service journal with read_perf_ns in
                  [request_perf_ns - window_ns, request_perf_ns), and its count_answer (written after the reply)
  accepts_between accept records of one service journal with start <= read_perf_ns < end
  horizon_accepts accept records in [replied_perf_ns, replied_perf_ns + horizon) of the count_answer of one count: the
                  actual number of requests of the forecast horizon (PILOT76.md, sec. 2), same service clock
  rotation_binding  every executor rotate_sent against the recipient rotation with the same SHA-256 of the line,
                  decision_id and task, and action_applied.rotation_seq and recipient_clock_id against that rotation;
                  and every recipient rotation that no rotate_sent of the executor journal names (unbound)
  lease_summary   per task on one recipient journal: rotations, refusals, renewals, parts, and per refusal the next
                  accepted part of the same part number (mono_ns difference on the recipient clock)
  parts_reading   the delivered rule of 3.4 restricted to the recipient journal (matching parts 1, 2, 3, the receipt
                  completing the set D + u <= 3000 ms from the open on the recipient's monotonic clock); it is a
                  reading of the recipient journal, not an outcome (the outcome is the frozen recount's)
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import evaluate_v3 as E  # noqa: E402  (frozen base of 3.4; imported, not changed)
import loop_v35 as LP  # noqa: E402  (POLICIES, ACTIONS; unchanged)
import recipient_v38 as R  # noqa: E402  (snapshot form)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
BASE_PROGRAM = "evaluate_v3.py"
BASE_SHA256 = "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b"
LAYOUT = ("journals", "loop", "background")
KEY = E.KEY


class Refused(Exception):
    pass


def base_path() -> Path:
    """The file of the imported base module (the code that runs)."""
    return Path(E.__file__).resolve()


def base_sha256() -> str:
    return hashlib.sha256(base_path().read_bytes()).hexdigest()


if base_path() != (HERE / BASE_PROGRAM).resolve():
    raise Refused(f"evaluate_v3 is imported from another file than the {BASE_PROGRAM} next to this module")
if base_sha256() != BASE_SHA256:
    raise Refused(f"{BASE_PROGRAM}: SHA-256 differs from the pinned {BASE_SHA256}")

ID, HEX, INT, NAT, POS, STR, BOOL, LIST, DICT, ANY, NULL, ENUM = (E.ID, E.HEX, E.INT, E.NAT, E.POS, E.STR, E.BOOL,
                                                                   E.LIST, E.DICT, E.ANY, E.NULL, E.ENUM)
IDS5 = {k: ID for k in KEY}
START38 = ({**E.START, "clock_source": E.CLOCKSRC}, E.START_OPT)
REJECT38 = ({"kind": STR, "reason": STR, "message_sha256": HEX}, {})
COUNT_WINDOW_NS = 1_000_000_000              # PILOT76.md, sec. 2: the count covers the 1000 ms before the request
MODES = ("K", "P", "D", "F")                 # К (control), П (direct rule), Д (diagnostic reference), Ф (phase rule)
TEMPLATES = ("A", "B_running", "B_completed")
B = {"run_id": ID, "block": ID}
_CO = E.SCHEMA_V34["coordinator"]

# the records of coordinator_v38 (coordinator journal, read by the base through base_v38.load_base)
COORDINATOR_V38 = {
    "run_start": ({**_CO["run_start"][0], "plan_file": STR, "plan_sha256": HEX, "stage": ENUM(1, 2),
                   "run_kind": ENUM("trial", "main", "test"), "execute": BOOL, "triple": POS}, _CO["run_start"][1]),
    "declare_block": ({**_CO["declare_block"][0], "session_layout": ENUM("shared"), "reference_control": NULL,
                       "triple": POS, "position": ENUM(1, 2, 3), "pilot_mode": ENUM(*MODES),
                       "policy": ENUM(*LP.POLICIES), "cell": STR, "b_state": ENUM("running", "completed"),
                       "rate": ENUM("low", "high"), "rate_per_s": POS, "package_order": LIST,
                       "target_side": ENUM("low", "high")},
                      _CO["declare_block"][1]),
    "declare": ({**_CO["declare"][0], "key": ID, "template": ENUM(*TEMPLATES)}, _CO["declare"][1]),
    "declare_background": ({**IDS5, "rate_per_s": POS, "duration_ms": POS, "lead_ms": NAT, "spec_sha256": HEX}, {}),
    "loop_hello": ({"node_role": ENUM("forecaster", "executor", "controller"), "node_clock_id": STR, "python": STR,
                    "node_mode": STR, "perf_resolution_ns": POS, "monotonic_resolution_ns": POS,
                    "clock_source": E.CLOCKSRC}, {"host_label": (E.LABEL, NULL)}),
    "background_go": ({**B, "spec_sha256": HEX}, {}),
    "background_cut": ({**B, "background_clock_id": STR, "last_seq": POS, "from_bytes": NAT, "to_bytes": POS,
                        "previous_chain_sha256": HEX, "chain_sha256": HEX}, {}),
    "background_cut_unconfirmed": ({**B, "reason": STR}, {}),
    "decide_sent": ({**B, "policy": ENUM(*LP.POLICIES), "stage": ENUM(1, 2), "execute": BOOL, "message_sha256": HEX},
                    {}),
    "decide_reply": ({**B, "reply_status": ANY, "controller_clock_id": (STR, NULL), "decision_id": (ID, NULL),
                      "package_sha256": (HEX, NULL), "executed": (BOOL, NULL), "actions": (LIST, NULL)}, {}),
}

COORDINATOR_V38.update({
    # stage 2, part 3: the block start signal to the recipient and the bridge to the estimator of Codex
    "clock_start_sent": ({**B, "start_id": ID, "message_sha256": HEX}, {}),
    "clock_start_reply": ({**B, "start_id": ID, "reply_status": ANY, "recipient_clock_id": (STR, NULL),
                           "clock_start_seq": (POS, NULL)}, {}),
    # the review of part 3: GO to each client, recorded just before it is sent (the order clock_start_reply -> go_sent
    # -> clients_go is checked by evaluate_v38)
    "go_sent": (IDS5, {}),
    "estimator_declared": ({"program": STR, "program_sha256": HEX, "manifest_sha256": HEX, "files": POS,
                            "python": STR, "environment": DICT}, {}),
    "estimator_prepare_sent": (B, {}),
    "estimator_prepare_reply": ({**B, "reply_status": ANY, "controller_clock_id": (STR, NULL),
                                 "ready": (BOOL, NULL), "reason": (STR, NULL)}, {}),
})
NEW_RECORDS = {
    "recipient": {
        "rotation": ({**IDS5, "decision_id": ID, "message_sha256": HEX}, {}),
        "observe": ({"run_id": ID, "block": ID, "observe_id": ID, "tasks": LIST, "snapshot_sha256": HEX,
                     "line_clock": (DICT, NULL), "message_sha256": HEX}, {}),
        "reject": ({"kind": STR, "reason": STR, "message_sha256": HEX},
                   {**IDS5, "decision_id": ID, "observe_id": ID, "part": INT, "tick": INT, "payload_sha256": HEX}),
        "clock_start": ({"run_id": ID, "block": ID, "start_id": ID, "message_sha256": HEX}, {}),
        "line": ({"bound": BOOL, "line_bytes": POS, "lf": BOOL, "end_perf_ns": NAT, "record_seq": (POS, NULL)},
                 IDS5),
    },
    "service": {
        "count": ({"run_id": ID, "block": ID, "count_id": ID, "request_perf_ns": NAT,
                   "window_ns": ENUM(COUNT_WINDOW_NS), "accepts": NAT, "first_accept_seq": (POS, NULL),
                   "last_accept_seq": (POS, NULL), "message_sha256": HEX}, {}),
        "count_answer": ({"run_id": ID, "block": ID, "count_id": ID, "count_seq": POS, "reply_written": BOOL,
                          "replied_perf_ns": NAT}, {}),
        "reject": REJECT38,
        "close": (E.CLOSE[0], {**E.CLOSE[1], "owed": NAT}),
        # stage 2, part 3: the CPU time of the process after every cut (PILOT76.md, sec. 5, a new measurement); the
        # reading right after the start record has run_id, block, cut_id and cut_seq null
        "process_time": ({"run_id": (ID, NULL), "block": (ID, NULL), "cut_id": (ID, NULL), "cut_seq": (POS, NULL),
                          "process_time_ns": NAT, "resolution_ns": POS, "implementation": STR}, {}),
    },
    "coordinator": COORDINATOR_V38,
}
FORECAST = {"forecast_id": ID, "count_id": ID, "service_clock_id": STR, "count_seq": POS, "request_perf_ns": NAT,
            "window_ns": ENUM(COUNT_WINDOW_NS), "accepts": NAT, "capacity_accepts": POS, "interval_rule": STR,
            "point_accepts": NAT, "interval_low_accepts": NAT, "interval_high_accepts": NAT, "value_permille": NAT,
            "interval_low_permille": NAT, "interval_high_permille": NAT, "threshold_permille": NAT,
            "side": ENUM("low", "high"), "horizon_ms": POS}
LOOP_SCHEMA_V38 = {
    "executor": {
        "start": ({**START38[0], "decide_program": STR, "decide_sha256": HEX}, START38[1]),
        "apply_received": ({"run_id": ID, "block": ID, "decision_id": ID, "policy": ENUM(*LP.POLICIES),
                            "load_permille": NAT, "tasks": LIST, "actions": LIST, "message_sha256": HEX}, {}),
        "rotate_sent": ({**IDS5, "decision_id": ID, "key": ID, "message_sha256": HEX}, {}),
        "action_applied": ({"run_id": ID, "block": ID, "decision_id": ID, "key": ID, "action": ENUM(*LP.ACTIONS),
                            "rotate_sent_seq": (POS, NULL), "reply_status": ANY, "recipient_clock_id": (STR, NULL),
                            "rotation_seq": (POS, NULL), "confirmed": (BOOL, NULL)}, {}),
        "reject": REJECT38,
        "close": E.CLOSE,
    },
    "forecaster": {
        "start": ({**START38[0], "capacity_accepts": POS, "interval_rule": DICT, "threshold_permille": NAT,
                   "horizon_ms": POS, "count_window_ns": ENUM(COUNT_WINDOW_NS)}, START38[1]),
        "load_forecast": ({**B, **FORECAST, "message_sha256": HEX}, {}),
        "forecast_failed": ({**B, "forecast_id": ID, "count_id": ID, "reason": STR, "reply_status": ANY,
                             "message_sha256": HEX}, {}),
        "reject": REJECT38,
        "close": E.CLOSE,
    },
    "controller": {
        "start": ({**START38[0], "decide_program": STR, "decide_sha256": HEX, "stage": ENUM(1, 2)},
                  {**START38[1], "estimator": DICT}),
        # stage 2: the bridge to the estimator of Codex (estimator_v38): one process per block
        "estimator_prepare": ({**B, "status": STR, "reason": (STR, NULL), "program_sha256": HEX,
                               "elapsed_ns": (NAT, NULL)}, {}),
        "estimate": ({**B, "observe_id": ID, "status": STR, "reason": (STR, NULL), "program_sha256": HEX,
                      "input": (DICT, NULL), "aliases": DICT, "input_sha256": (HEX, NULL), "reply": ANY,
                      "reply_sha256": (HEX, NULL), "elapsed_ns": (NAT, NULL), "send_elapsed_ns": (NAT, NULL),
                      "labels": LIST}, {}),
        "estimator_end": ({**B, "returncode": (INT, NULL), "killed": BOOL}, {}),
        "decide_received": ({**B, "policy": ENUM(*LP.POLICIES), "stage": ENUM(1, 2), "execute": BOOL,
                             "message_sha256": HEX}, {}),
        "observe_received": ({**B, "observe_id": ID, "reply_status": ANY, "recipient_clock_id": (STR, NULL),
                              "observe_seq": (POS, NULL), "snapshot_sha256": (HEX, NULL)}, {}),
        "forecast_received": ({**B, "reply_status": ANY, "forecaster_clock_id": (STR, NULL),
                               "forecast_id": (ID, NULL), "value_permille": (NAT, NULL)}, {}),
        "decision": ({**B, "decision_id": ID, "policy": ENUM(*LP.POLICIES), "pilot_mode": ENUM(*MODES),
                      "stage": ENUM(1, 2), "execute": BOOL, "package": DICT, "package_sha256": HEX,
                      "diagnostic_reference": (DICT, NULL), "shadow": LIST, "assigned": LIST, "inputs": LIST,
                      "rule": STR}, {}),
        "decision_sent": ({**B, "decision_id": ID, "message_sha256": HEX}, {}),
        "action_ack": ({**B, "decision_id": ID, "reply_status": ANY, "executor_clock_id": (STR, NULL),
                        "apply_seq": (POS, NULL), "results": (LIST, NULL)}, {}),
        "not_executed": ({**B, "decision_id": ID, "reason": STR}, {}),
        "decide_refused": ({**B, "step": ENUM("observe", "forecast", "package"), "reason": STR}, {}),
        "reject": REJECT38,
        "close": E.CLOSE,
    },
}
BACKGROUND_SCHEMA_V38 = {
    "background": {
        "start": START38,
        "ready": ({**IDS5, "spec_sha256": HEX, "rate_per_s": POS, "period_ns": POS, "duration_ms": POS,
                   "requests_planned": POS, "answer_timeout_ns": POS}, {}),
        "go": (IDS5, {}),
        "request": ({**IDS5, "request_id": ID, "k": POS, "scheduled_perf_ns": NAT, "sent_perf_ns": NAT,
                     "answered_perf_ns": NAT, "status": ENUM("ok", "bad_reply", "timeout", "error")}, {}),
        "done": ({**IDS5, "requests_sent": NAT, "requests_ok": NAT}, {}),
        "abort": (IDS5, {}),
    },
}


def schema_v38(base_schema34=None) -> dict:
    """SCHEMA_V34 of the given base (default: the imported evaluate_v3) plus NEW_RECORDS; a new copy."""
    out = {role: dict(events) for role, events in (E.SCHEMA_V34 if base_schema34 is None else base_schema34).items()}
    for role, events in NEW_RECORDS.items():
        out.setdefault(role, {}).update(events)
    return out


SCHEMA_V38 = schema_v38()
SCHEMA_OF = {"journals": SCHEMA_V38, "loop": LOOP_SCHEMA_V38, "background": BACKGROUND_SCHEMA_V38}


# ------------------------------------------------------------------ reading

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_dir(d: Path, label: str) -> dict:
    """The stand-v3.8 journals of one directory.  Bytes after the last LF are a torn tail (not parsed); a file
    without any LF holds no record and is listed, not joined (the rule of 3.4, evaluate_v3.load_dir), except
    coordinator.jsonl: the base always parses the coordinator journal and refuses a run whose coordinator journal has
    no complete record, so such a file is Refused here too."""
    out = {"journals": {}, "raw": {}, "meta": [], "tails": {}}
    if not Path(d).is_dir():
        return out
    for p in sorted(Path(d).glob("*.jsonl")):
        data = p.read_bytes()
        if b"\n" not in data:
            if p.name == "coordinator.jsonl":
                raise Refused(f"{label}/{p.name}: no complete record in the coordinator journal")
            out["meta"].append({"file": f"{label}/{p.name}", "sha256": _sha(data), "lines": 0,
                                "torn_tail_bytes": len(data), "not_joined": True})
            continue
        body = data[:data.rfind(b"\n") + 1]
        item = {}
        if len(body) != len(data):
            item["torn_tail_bytes"] = len(data) - len(body)
            out["tails"][p.name] = data[len(body):]
        try:
            recs = E.parse_journal_bytes(body)
        except UnicodeDecodeError:
            raise Refused(f"{label}/{p.name}: journal is not UTF-8") from None
        if any(isinstance(r, dict) and "_unparsable_line" in r for r in recs):
            raise Refused(f"{label}/{p.name}: unparsable line")
        first = recs[0] if recs else None
        fmt = first.get("journal_format") if isinstance(first, dict) else None
        if fmt != FORMAT_V38:
            raise Refused(f"{label}/{p.name}: journal format {fmt!r} is not {FORMAT_V38}")
        out["journals"][p.name] = recs
        out["raw"][p.name] = body
        out["meta"].append({"file": f"{label}/{p.name}", "sha256": _sha(data), "lines": len(recs), **item})
    return out


def load_v38(evdir) -> dict:
    evdir = Path(evdir)
    main = read_dir(evdir / "journals", "journals")
    loop = read_dir(evdir / "loop", "loop")
    bg = read_dir(evdir / "background", "background")
    if not (main["journals"] or loop["journals"] or bg["journals"]):
        raise Refused("no stand-v3.8 journal in journals/, loop/ or background/")
    return {"format": FORMAT_V38, "journals": main["journals"], "raw": main["raw"], "meta": main["meta"] + loop["meta"]
            + bg["meta"], "tails": main["tails"],
            "loop": {n: {"records": r, "raw": loop["raw"][n], "tail": loop["tails"].get(n)}
                     for n, r in loop["journals"].items()},
            "background": {n: {"records": r, "raw": bg["raw"][n], "tail": bg["tails"].get(n)}
                           for n, r in bg["journals"].items()}}


def _groups(loaded: dict):
    """(directory label, journal name, records, raw bytes) of every journal of a loaded directory."""
    for name, recs in loaded["journals"].items():
        yield "journals", name, recs, loaded["raw"].get(name)
    for label in ("loop", "background"):
        for name, item in loaded[label].items():
            yield label, name, item["records"], item["raw"]


def journal_problems(label: str, name: str, recs: list, raw, schema: dict) -> list[dict]:
    """Structure, sequence, canonical bytes and the closed schema of one journal."""
    out = []

    def add(kind, detail, r=None):
        out.append({"journal": f"{label}/{name}", "kind": kind, "detail": detail,
                    "event_id": None if not isinstance(r, dict) else f"{r.get('clock_id')}:{r.get('seq')}"})

    dicts = [r for r in recs if isinstance(r, dict)]
    if len({r.get("clock_id") for r in dicts}) != 1 or len({r.get("role") for r in dicts}) != 1:
        add("structure", "one journal must have one clock_id and one role")
    if not dicts or recs[0] is not dicts[0] or dicts[0].get("event") != "start" or dicts[0].get("seq") != 1:
        add("structure", "first record is not the start record")
    if [r.get("seq") if isinstance(r, dict) else None for r in recs] != list(range(1, len(recs) + 1)):
        add("sequence", "seq is not 1..n in file order")
    perf = [r.get("perf_ns") for r in dicts]
    if any(type(a) is int and type(b) is int and b < a for a, b in zip(perf, perf[1:])):
        add("sequence", "perf_ns decreases")
    if raw is not None and raw != b"".join(sc.canonical_line(r) for r in dicts):
        add("journal_bytes", "file differs from the canonical writing of its records")
    for r in recs:
        why = E.schema_problem(r, schema)
        if why:
            add("schema", why, r)
    return out


def problems_v38(loaded: dict) -> list[dict]:
    out = []
    for label, name, recs, raw in _groups(loaded):
        out += journal_problems(label, name, recs, raw, SCHEMA_OF[label])
    return out


# ------------------------------------------------------------------ views

def records_of(loaded: dict, role: str) -> dict:
    """{journal name: records in seq order} of one role, over journals/, loop/ and background/."""
    out = {}
    for _, name, recs, _ in _groups(loaded):
        mine = [r for r in recs if isinstance(r, dict) and r.get("role") == role and type(r.get("seq")) is int]
        if mine:
            out[name] = sorted(mine, key=lambda r: r["seq"])
    return out


def eid(r: dict) -> str:
    return f"{r.get('clock_id')}:{r.get('seq')}"


def view_v38(loaded: dict) -> dict:
    """The new records of 3.8, each with its event id; rejects of every role (the meter's included)."""
    out = {"rotation": [], "observe": [], "count": [], "count_answer": [], "reject": []}
    for _, name, recs, _ in _groups(loaded):
        for r in recs:
            if not isinstance(r, dict):
                continue
            ev, role = r.get("event"), r.get("role")
            if ev == "rotation" and role == "recipient":
                out["rotation"].append({"event_id": eid(r), "key": [r.get(k) for k in KEY],
                                        "decision_id": r.get("decision_id"), "message_sha256": r.get("message_sha256"),
                                        "mono_ns": r.get("mono_ns")})
            elif ev == "observe" and role == "recipient":
                out["observe"].append({"event_id": eid(r), "run_id": r.get("run_id"), "block": r.get("block"),
                                       "observe_id": r.get("observe_id"), "tasks": r.get("tasks"),
                                       "snapshot_sha256": r.get("snapshot_sha256")})
            elif ev == "count" and role == "service":
                out["count"].append({"event_id": eid(r), **{k: r.get(k) for k in (
                    "run_id", "block", "count_id", "request_perf_ns", "window_ns", "accepts", "first_accept_seq",
                    "last_accept_seq")}})
            elif ev == "count_answer" and role == "service":
                out["count_answer"].append({"event_id": eid(r), **{k: r.get(k) for k in (
                    "run_id", "block", "count_id", "count_seq", "reply_written", "replied_perf_ns")}})
            elif ev == "reject":
                out["reject"].append({"event_id": eid(r), "role": role, "journal": name, "kind": r.get("kind"),
                                      "reason": r.get("reason")})
    return out


# ------------------------------------------------------------------ checks

def clock_start_of(recipient_recs: list, run_id: str, block: str, below_seq: int):
    """{seq, perf_ns} of the first clock_start of the block with a seq below below_seq, or None."""
    for r in sorted((x for x in recipient_recs if isinstance(x, dict)), key=lambda x: x.get("seq", 0)):
        if r.get("seq", 0) >= below_seq:
            break
        if r.get("event") == "clock_start" and (r.get("run_id"), r.get("block")) == (run_id, block):
            return {"seq": r["seq"], "perf_ns": r["perf_ns"]}
    return None


def snapshot_of(recipient_recs: list, run_id: str, block: str, below_seq: int) -> list:
    """The observe snapshot recomputed from one recipient journal: the tasks of the block in the order of their open
    records, each with its records of the snapshot kinds whose seq is below below_seq and its registration of lines
    (recipient_v38.line_view on the line records, the clock_start of the block and the records of the task after its
    open: probe, part, refusal, renewal and the reject of a task message with its keys)."""
    opens, entries, lines, task_seqs, unbound = {}, {}, {}, {}, []
    clock = clock_start_of(recipient_recs, run_id, block, below_seq)
    for r in sorted((x for x in recipient_recs if isinstance(x, dict)), key=lambda x: x.get("seq", 0)):
        s = r.get("seq", 0)
        if s >= below_seq:
            break
        ev = r.get("event")
        k = tuple(r.get(f) for f in KEY)
        if ev == "line":
            if r.get("bound") is True:
                lines.setdefault(k, []).append({"seq": s, "bytes": r.get("line_bytes"), "lf": r.get("lf"),
                                                "end_perf_ns": r.get("end_perf_ns"), "perf_ns": r.get("perf_ns"),
                                                "record_seq": r.get("record_seq")})
            else:
                unbound.append(s)
            continue
        if ev == "reject" and r.get("kind") not in R.SERVICE_KINDS and k in opens:
            task_seqs.setdefault(k, []).append(s)
            continue
        if ev not in R.SNAPSHOT_EVENTS or (k[0], k[1]) != (run_id, block):
            continue
        if ev == "open":
            opens.setdefault(k, s)
        if k in opens:
            entries.setdefault(k, []).append(R.snapshot_entry(r))
            if ev != "open":
                task_seqs.setdefault(k, []).append(s)
    after = clock is not None and any(u > clock["seq"] for u in unbound)
    out = []
    for k in sorted(opens, key=lambda x: opens[x]):
        ls, complete, reason = R.line_view(lines.get(k, []), clock, after, task_seqs.get(k, []))
        out.append({"session": k[2], "task": k[3], "operation": k[4], "records": entries[k], "lines": ls,
                    "lines_complete": complete, "lines_reason": reason})
    return out


def observe_check(recipient_recs: list) -> list[dict]:
    """Every observe record against the snapshot and the line clock recomputed from the same recipient journal."""
    out = []
    for r in recipient_recs:
        if not isinstance(r, dict) or r.get("event") != "observe":
            continue
        again = snapshot_of(recipient_recs, r.get("run_id"), r.get("block"), r["seq"])
        clock = clock_start_of(recipient_recs, r.get("run_id"), r.get("block"), r["seq"])
        want = None if clock is None else {"start_seq": clock["seq"],
                                           "until_ns": r.get("perf_ns", 0) - clock["perf_ns"]}
        out.append({"event_id": eid(r), "observe_id": r.get("observe_id"), "matches_journal": again == r.get("tasks"),
                    "digest_ok": R.snapshot_sha256(r.get("tasks")) == r.get("snapshot_sha256"),
                    "line_clock_ok": r.get("line_clock") == want, "line_clock": r.get("line_clock"),
                    "lines_complete": [t.get("lines_complete") for t in r.get("tasks") or [] if isinstance(t, dict)],
                    "tasks": len(r.get("tasks") or [])})
    return out


def _accepts(service_recs: list) -> list[dict]:
    return [r for r in service_recs if isinstance(r, dict) and r.get("event") == "accept"
            and type(r.get("read_perf_ns")) is int]


def accepts_between(service_recs: list, start_ns: int, end_ns: int) -> int:
    """Accept records of one service journal with start_ns <= read_perf_ns < end_ns (one clock)."""
    return sum(start_ns <= r["read_perf_ns"] < end_ns for r in _accepts(service_recs))


def _count_answers(service_recs: list) -> dict:
    out = {}
    for r in service_recs:
        if isinstance(r, dict) and r.get("event") == "count_answer":
            out.setdefault(r.get("count_seq"), []).append(r)
    return out


def count_check(service_recs: list) -> list[dict]:
    acc = sorted(_accepts(service_recs), key=lambda r: r["seq"])
    answers = _count_answers(service_recs)
    out = []
    for r in service_recs:
        if not isinstance(r, dict) or r.get("event") != "count":
            continue
        t, w = r.get("request_perf_ns"), r.get("window_ns")
        window_ok = w == COUNT_WINDOW_NS
        inside = [a for a in acc if t - COUNT_WINDOW_NS <= a["read_perf_ns"] < t] if type(t) is int else []
        first = inside[0]["seq"] if inside else None
        last = inside[-1]["seq"] if inside else None
        ans = answers.get(r["seq"], [])
        a = ans[0] if len(ans) == 1 else None
        out.append({"event_id": eid(r), "count_id": r.get("count_id"), "recorded": r.get("accepts"),
                    "recount": len(inside), "counted_accepts_precede": all(x["seq"] < r["seq"] for x in inside),
                    "window_ok": window_ok,
                    "ok": window_ok and (r.get("accepts"), r.get("first_accept_seq"),
                                         r.get("last_accept_seq")) == (len(inside), first, last),
                    "answer": None if a is None else eid(a), "answers": len(ans),
                    "answer_ok": a is not None and a.get("count_id") == r.get("count_id") and a["seq"] > r["seq"]
                    and a.get("reply_written") is True
                    and r["perf_ns"] <= a.get("replied_perf_ns", -1) <= a["perf_ns"]})
    return out


def horizon_accepts(service_recs: list, count_id: str, horizon_ns: int = 1_000_000_000) -> dict | None:
    """The accept records of the horizon of one count: [replied_perf_ns, replied_perf_ns + horizon_ns) of its
    count_answer, on the clock of this service journal.  None without exactly one count and one count_answer, or when
    the journal does not show that every accept read before the end of the horizon was written: the number is then
    not known.  It is shown by a record of the writer's queue order beyond the end (an accept with read_perf_ns or a
    count with request_perf_ns at or after it; both are queued in the order of their read marks) or by a close record
    at or after it with owed = 0 (the service writes close after settle(); a close with owed > 0, or without owed,
    proves nothing: the records still owed were lost)."""
    counts = [r for r in service_recs if isinstance(r, dict) and r.get("event") == "count"
              and r.get("count_id") == count_id]
    if len(counts) != 1:
        return None
    ans = _count_answers(service_recs).get(counts[0]["seq"], [])
    if len(ans) != 1 or type(ans[0].get("replied_perf_ns")) is not int:
        return None
    start = ans[0]["replied_perf_ns"]
    end = start + horizon_ns
    mark = {"accept": "read_perf_ns", "count": "request_perf_ns", "close": "perf_ns"}
    reached = any(isinstance(r, dict) and r.get("event") in mark and type(r.get(mark[r["event"]])) is int
                  and r[mark[r["event"]]] >= end and (r["event"] != "close" or (type(r.get("owed")) is int
                                                                                and r["owed"] == 0))
                  for r in service_recs)
    if not reached:
        return None
    return {"count_id": count_id, "start_perf_ns": start, "end_perf_ns": end,
            "accepts": accepts_between(service_recs, start, end)}


def rotation_binding(executor_recs: list, recipient_recs: list) -> dict:
    """Every rotate_sent of an executor journal against the recipient journal: a rotation with the same SHA-256 of the
    line, decision_id and task (all five keys); the action_applied that names it (rotate_sent_seq), whose rotation_seq
    and recipient_clock_id must name that rotation.  {"bindings": [one per rotate_sent], "unbound_rotations": [every
    rotation of the recipient journal that no rotate_sent binds: a rotation without a line of this executor]}."""
    rot = [r for r in recipient_recs if isinstance(r, dict) and r.get("event") == "rotation"]
    applied = {r.get("rotate_sent_seq"): r for r in executor_recs
               if isinstance(r, dict) and r.get("event") == "action_applied" and r.get("rotate_sent_seq") is not None}
    out, bound = [], set()
    for s in executor_recs:
        if not isinstance(s, dict) or s.get("event") != "rotate_sent":
            continue
        same = [r for r in rot if r.get("message_sha256") == s.get("message_sha256")
                and r.get("decision_id") == s.get("decision_id") and all(r.get(k) == s.get(k) for k in KEY)]
        bound.update(eid(r) for r in same)
        a = applied.get(s["seq"])
        out.append({"rotate_sent": eid(s), "key": s.get("key"), "rotation": eid(same[0]) if len(same) == 1 else None,
                    "rotations_with_this_line": len(same), "action_applied": None if a is None else eid(a),
                    "confirmed": None if a is None else a.get("confirmed"),
                    "rotation_seq_matches": a is not None and len(same) == 1 and a.get("rotation_seq") == same[0]["seq"]
                    and a.get("recipient_clock_id") == same[0]["clock_id"]})
    unbound = [{"rotation": eid(r), "decision_id": r.get("decision_id"), "key": [r.get(k) for k in KEY]}
               for r in rot if eid(r) not in bound]
    return {"bindings": out, "unbound_rotations": unbound}


def task_records(recipient_recs: list, key) -> list[dict]:
    k = tuple(key)
    return sorted((r for r in recipient_recs if isinstance(r, dict) and r.get("event") not in ("observe", "reject")
                   and tuple(r.get(f) for f in KEY) == k), key=lambda r: r["seq"])


def lease_summary(recipient_recs: list, key) -> dict:
    """Lease records of one task on one recipient journal, in seq order; for every refusal the next accepted part of
    the same part number and the mono_ns difference (one recipient clock)."""
    recs = task_records(recipient_recs, key)
    out = {"rotations": [], "refusals": [], "renewals": [], "parts": []}
    for r in recs:
        ev = r["event"]
        if ev == "rotation":
            out["rotations"].append({"seq": r["seq"], "decision_id": r["decision_id"]})
        elif ev == "renewal":
            out["renewals"].append({"seq": r["seq"], "tick": r["tick"]})
        elif ev == "part":
            out["parts"].append({"seq": r["seq"], "tick": r["tick"], "part": r["part"]})
        elif ev == "refusal":
            nxt = next((p for p in recs if p["event"] == "part" and p["part"] == r["part"] and p["seq"] > r["seq"]),
                       None)
            out["refusals"].append({"seq": r["seq"], "tick": r["tick"], "part": r["part"],
                                    "accepted_after": None if nxt is None else nxt["seq"],
                                    "to_accepted_mono_ns": None if nxt is None else nxt["mono_ns"] - r["mono_ns"]})
    return out


def _mono_u(recipient_recs: list) -> int | None:
    start = next((r for r in recipient_recs if isinstance(r, dict) and r.get("event") == "start"), None)
    try:
        return int(start["clocks"]["monotonic"]["resolution_ns"])
    except (TypeError, KeyError, ValueError):
        return None


def parts_reading(recipient_recs: list, key, digests: dict | None = None) -> dict:
    """The delivered rule of 3.4 restricted to one recipient journal (see the module docstring).  digests: part ->
    SHA-256 of the declared payload; None accepts any part record of the task."""
    recs = task_records(recipient_recs, key)
    o = next((r for r in recs if r["event"] == "open"), None)
    u = _mono_u(recipient_recs)
    if o is None or u is None:
        return {"reading": "no_open" if o is None else "no_clock_resolution", "parts_matching": []}
    first = {}
    for r in recs:
        if r["event"] == "part" and (digests is None or digests.get(r["part"]) == r["payload_sha256"]):
            first.setdefault(r["part"], r)
    if len(first) < 3:
        return {"reading": "incomplete", "parts_matching": sorted(first)}
    third = max(first.values(), key=lambda r: (r["mono_ns"], r["seq"]))
    d = third["mono_ns"] - o["mono_ns"]
    cls = E.deadline_class(d, u)
    reading = {"in_time": "delivered", "late": "late", "indeterminate": "indeterminate"}[cls]
    return {"reading": reading, "parts_matching": [1, 2, 3], "third_part_seq": third["seq"],
            "third_part_since_open_ns": d, "uncertainty_ns": u, "deadline_class": cls}
