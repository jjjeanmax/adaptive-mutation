"""Check time versus execution time, and task outcomes under execution and in the paired control
(answer to message 08 of Codex for articles 4 and 5; article 3 supplies the paired blocks).

Evidence kind of every number: recount of old logs («пересчёт старых журналов»).  Statements about
what a stamp means (who takes it, before or after which call) are code reading («чтение кода»)
and are kept in fields named ``by_code_reading``.  The numbers copied from TRACEABILITY.md for
the comparison are document reading («чтение документа»).  Nothing is measured here, nothing is
written into an archive, and no interval is formed from stamps of two different clocks.

What is computed

  timing.closed_loop        the four closed-loop series: intervals between recorded stamps of
                            the coordinator clock and, separately, of the service clock, for
                            tasks where a change was applied and where the configuration was kept;
  timing.article4           eight archives r01-r08: decision, start and end of the change,
                            readiness and the first served request after the change;
  timing.article5_series1   144 episodes: preparation, check before execution, application or
                            rejection, per check order;
  timing.summary            which recorded interval is the check time and which is the execution
                            time in every group, or which stamp is missing;
  outcomes_by_plan_role     outcome of the goal task and of the regular task of every policy in a
                            planned block against the control policy of the same block.  The role
                            of a task is a plan label: «расчёт с эталонной ролью, контроллеру
                            недоступно».  The block is separate for that reason;
  article5_series1_requests regular requests per condition and check order;
  gaps                      requested fields that no record carries;
  agreement                 cell-by-cell comparison with article3/paired.json, with the block
                            ``divergence`` of traceability.json and with section 9a of
                            TRACEABILITY.md.

Every interval is the difference of two recorded stamps of one clock; ``one_clock`` refuses an
interval over two clocks.  In article 4 the runner and the service child are two processes of one
host that read one system clock: the check interval and the execution interval are each read by
one process, five other intervals by both, and the field ``read_by`` says so.  The tables of
TIMING_OUTCOMES.md (headers and rows) are produced here by ``document_rows`` from the result only.

The outcome of a task follows article3/paired.py: receipts of the receiver for the four ticks and
the 3 s deadline on the coordinator clock.  It is implemented here a second time, on the rows
joined by ``traceability.episodes`` (operation identifier only), and compared with paired.json.

    python -X utf8 -B timing_outcomes.py            # JSON to stdout
    python -X utf8 -B timing_outcomes.py --write    # also writes timing_outcomes.json
    python -X utf8 -B timing_outcomes.py --check    # recompute and compare with the stored file
    python -X utf8 -B timing_outcomes.py --rows     # table rows of TIMING_OUTCOMES.md

Archives are located as in paths.py and traceability.py: CV_MAIN_ROOT, ARTICLE4_BRANCH_ROOT or
ARTICLE4_LAB, ARTICLE5_BRANCH_ROOT or the sibling work trees.  A series that is not found is reported as not
available; nothing is substituted for it.
"""
from __future__ import annotations

import argparse
import gzip
import json
import sqlite3
import sys
import zipfile
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parent
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))

from common import paths                                  # noqa: E402
from common import traceability as T                      # noqa: E402
from common.adapters import article5_series1 as A5        # noqa: E402
from common.adapters import closed_loop as CL             # noqa: E402

STORED = HERE / "timing_outcomes.json"
DOCUMENT = HERE / "TIMING_OUTCOMES.md"
PAIRED_JSON = CV / "article3" / "paired.json"
TRACEABILITY_JSON = HERE / "traceability.json"

KIND_LOGS = "recount of old logs"
KIND_CODE = "code reading"
KIND_DOCUMENT = "document reading"
REFERENCE_ROLE_LABEL = "расчёт с эталонной ролью, контроллеру недоступно"

MS = 1_000_000
DEADLINE_NS = 3000 * MS           # article3/paired.py: from the request of the assignment, coordinator clock
LATENCY_LIMIT_NS = 100 * MS       # article3/paired.py: every successful background request
SLOTS = 4
PARTS = 3


# ---------------------------------------------------------------- statistics

def stat(values) -> dict:
    """Count, minimum, the two middle values and maximum of integer nanoseconds.

    The median of an even count is kept as its two middle values and as their sum
    (``median_x2``), so that no value is rounded.  Negative values are kept and counted.
    """
    values = sorted(values)
    if any(type(value) is not int for value in values):
        raise TypeError("intervals are exact integers of nanoseconds")
    count = len(values)
    if count == 0:
        return {"n": 0}
    low, high = values[(count - 1) // 2], values[count // 2]
    return {"n": count, "min": values[0], "median_low": low, "median_high": high,
            "median_x2": low + high, "max": values[-1], "negative": sum(value < 0 for value in values)}


def one_clock(start: str, end: str, clocks: dict) -> str:
    """Clock of an interval; an interval over two clocks, or over an unnamed clock, is refused."""
    first, second = clocks.get(start), clocks.get(end)
    if first is None or second is None:
        raise ValueError("the clock of a stamp is not named: %s, %s" % (start, end))
    if first != second:
        raise ValueError("no interval is formed from stamps of two clocks: %s (%s), %s (%s)"
                         % (start, first, end, second))
    return first


def span(stamps: dict, start: str, end: str, clocks: dict):
    """An interval exists only when both of its stamps are recorded and lie on one clock."""
    one_clock(start, end, clocks)
    a, b = stamps.get(start), stamps.get(end)
    return b - a if type(a) is int and type(b) is int else None


def integer(row, key):
    value = row.get(key) if isinstance(row, dict) else None
    return value if type(value) is int else None


def collect_intervals(rows: list, names) -> dict:
    """rows: one dict {interval name: value or None} per unit; returns {name: stat} of formed ones."""
    return {name: stat([row[name] for row in rows if row.get(name) is not None]) for name in names}


# ---------------------------------------------------------------- closed loop: timing

COORDINATOR = "coordinator (perf_counter_ns of the coordinator process)"
SERVICE = "service node (perf_counter_ns of the service process)"

# name, clock, start stamp, end stamp
CLOSED_LOOP_INTERVALS = (
    ("estimator_call", COORDINATOR, "estimator_tick", "answer_issued"),
    ("answer_issued_to_choice_stamp", COORDINATOR, "answer_issued", "choice_at"),
    ("policy_window_to_check_request", COORDINATOR, "policy_window_start", "check_request_sent"),
    ("service_state_query_round_trip", COORDINATOR, "check_request_sent", "check_reply_arrived"),
    ("check_reply_to_choice_stamp", COORDINATOR, "check_reply_arrived", "choice_at"),
    ("choice_stamp_to_apply_request", COORDINATOR, "choice_at", "apply_request_sent"),
    ("apply_round_trip", COORDINATOR, "apply_request_sent", "apply_reply_arrived"),
    ("choice_stamp_to_apply_reply", COORDINATOR, "choice_at", "apply_reply_arrived"),
    ("assignment_request_to_choice_stamp", COORDINATOR, "assignment_request_sent", "choice_at"),
    ("service_check_reply_to_apply_reply", SERVICE, "service_check_stamp", "service_apply_stamp"),
)
CLOSED_LOOP_ORDER = ("estimator_tick", "answer_issued", "check_request_sent", "check_reply_arrived", "choice_at",
                     "apply_request_sent", "apply_reply_arrived")

CLOSED_LOOP_STAMPS = {
    "assignment_request_sent": ("calls.jsonl, reply kind next, field sent", "coordinator", COORDINATOR),
    "estimator_tick": ("issued.jsonl (forecasts.jsonl in the pilots), answer record, field tick", "coordinator",
                       COORDINATOR),
    "answer_issued": ("the same record, field issued", "coordinator", COORDINATOR),
    "answer_received": ("forecasts.jsonl, field received (pilots only)", "coordinator", COORDINATOR),
    "accept_reply_arrived": ("calls.jsonl, reply kind accept, field arrived (reservation, contrast26)",
                             "coordinator", COORDINATOR),
    "check_request_sent": ("calls.jsonl, reply kind check, field sent", "coordinator", COORDINATOR),
    "check_reply_arrived": ("calls.jsonl, reply kind check, field arrived", "coordinator", COORDINATOR),
    "choice_at": ("issued.jsonl (decisions.jsonl in the pilots), record with entry, field at", "coordinator",
                  COORDINATOR),
    "apply_request_sent": ("calls.jsonl, reply kind apply, field sent", "coordinator", COORDINATOR),
    "apply_reply_arrived": ("calls.jsonl, reply kind apply, field arrived", "coordinator", COORDINATOR),
    "service_check_stamp": ("service.jsonl, kind check, field stamp", "service process", SERVICE),
    "service_apply_stamp": ("service.jsonl, kind apply, field stamp", "service process", SERVICE),
    "service_age": ("service.jsonl, kind apply, field answer.age (a duration, not a stamp)", "service process",
                    SERVICE),
}

CLOSED_LOOP_CLOCKS = dict({name: clock for name, (_, _, clock) in CLOSED_LOOP_STAMPS.items()},
                          policy_window_start=COORDINATOR)
for _name, _clock, _start, _end in CLOSED_LOOP_INTERVALS:
    if one_clock(_start, _end, CLOSED_LOOP_CLOCKS) != _clock:
        raise ValueError("declared clock of the interval %s differs from the clock of its stamps" % _name)

CLOSED_LOOP_CODE_READING = {
    "choice_at": "at = now() is taken right after the reply to the request 'check' and BEFORE the admission function "
                 "authorize(); the candidate, the admission entry and 'at' are written as one record "
                 "(collect.py, run_contrast.py, reservation/run.py collect())",
    "admission": "authorize() -> admission.decide() runs between 'at' and the request 'apply'; its end has no stamp, "
                 "so choice_stamp_to_apply_request contains the admission, the write of the decision record and "
                 "the building of the request",
    "policy_function": "pilots: select() runs between forecasts.received and the request 'check' (for the policy "
                       "'oracle' a call to the source lies in between); reservation: action() runs between the reply "
                       "'accept' and the request 'check'; contrast26: the policy function is computed inside "
                       "estimate() together with the estimator, between tick and issued, and action() only returns "
                       "answer['selected'] (contrast26/run.py)",
    "service_apply_stamp": "one stamp, taken when the reply is written, after the service's own check (version, "
                           "age >= 250 ms), the change and three HTTP requests that verify it (fixture.py "
                           "Service.apply, guest.py, reservation/node.py)",
    "service_age": "age = now() - started at the ENTRY of apply, before the change; 'started' is set in prepare() "
                   "and is not journalled, so the entry moment has no stamp of its own",
    "clocks": "coordinator and the three nodes each use perf_counter_ns of their own process, and the three nodes "
              "are three hosts (collect.py execute(): three different host keys); the clocks are not brought "
              "together, no interval is formed across them; the coordinator is one process for the whole series, so "
              "stamps of different tasks and sessions of one series lie on one coordinator clock",
}

CLOSED_LOOP_NOT_SEPARABLE = (
    "acceptance, the service's own check and the application have one stamp of the service (stamp of the reply)",
    "the choice and the admission share one record with one stamp 'at'; the end of the admission is not stamped",
    "the policy function has no stamp of its own; in contrast26 it is inside the interval of the estimator call",
    "transport and handling inside apply_round_trip (the coordinator sees only sent and arrived)",
)


def closed_loop_stamps(rows: dict) -> dict:
    """Recorded stamps of one task (rows as joined by traceability.episodes)."""
    estimate, decision = T.one(rows, "estimate"), T.one(rows, "decision")
    order, accept = T.one(rows, "call:source:next"), T.one(rows, "call:recorder:accept")
    check, apply = T.one(rows, "call:service:check"), T.one(rows, "call:service:apply")
    own_check, own_apply = T.one(rows, "service:check"), T.one(rows, "service:apply")
    stamps = {
        "assignment_request_sent": integer(order, "sent"),
        "estimator_tick": integer(estimate, "tick"),
        "answer_issued": integer(estimate, "issued"),
        "answer_received": integer(estimate, "received"),
        "accept_reply_arrived": integer(accept, "arrived"),
        "check_request_sent": integer(check, "sent"),
        "check_reply_arrived": integer(check, "arrived"),
        "choice_at": integer(decision, "at"),
        "apply_request_sent": integer(apply, "sent"),
        "apply_reply_arrived": integer(apply, "arrived"),
        "service_check_stamp": integer(own_check, "stamp"),
        "service_apply_stamp": integer(own_apply, "stamp"),
        "service_age": integer(own_apply["answer"], "age") if own_apply else None,
    }
    stamps["policy_window_start"] = (stamps["accept_reply_arrived"] if stamps["accept_reply_arrived"] is not None
                                     else stamps["answer_received"])
    return stamps


def closed_loop_task(rows: dict) -> dict:
    """Class of the task and every interval that its recorded stamps allow."""
    stamps = closed_loop_stamps(rows)
    own_apply, sent, decision = T.one(rows, "service:apply"), T.one(rows, "call:service:apply"), T.one(rows, "decision")
    estimate = T.one(rows, "estimate")
    applied = own_apply["answer"]["applied"] if own_apply else None
    intervals = {name: span(stamps, start, end, CLOSED_LOOP_CLOCKS) for name, _, start, end in CLOSED_LOOP_INTERVALS}
    intervals["service_age_at_apply_entry"] = stamps["service_age"]
    ordered = [stamps[name] for name in CLOSED_LOOP_ORDER]
    return {
        "class": "no_apply_record" if applied is None else ("change_applied" if applied != "a0"
                                                            else "configuration_kept"),
        "stamps": stamps, "intervals": intervals,
        "order_holds": None not in ordered and all(a <= b for a, b in zip(ordered, ordered[1:])),
        "candidate": None if decision is None else decision.get("action", decision.get("candidate")),
        "permitted": None if decision is None else decision["entry"]["action"],
        "reason": None if decision is None else decision["entry"]["reason"],
        "requested": sent["inputs"].get("action") if sent else None,
        "applied": applied,
        "placeholder": bool(estimate) and T.is_placeholder(estimate["answer"]),
    }


CLOSED_LOOP_NAMES = tuple(name for name, *_ in CLOSED_LOOP_INTERVALS) + ("service_age_at_apply_entry",)


def closed_loop_timing(eps: list) -> dict:
    tasks = [closed_loop_task(episode["rows"]) for episode in eps]
    classes = {}
    for name in ("change_applied", "configuration_kept", "no_apply_record"):
        members = [task for task in tasks if task["class"] == name]
        if members or name != "no_apply_record":
            classes[name] = {"tasks": len(members),
                             "intervals": collect_intervals([task["intervals"] for task in members],
                                                            CLOSED_LOOP_NAMES)}
    present = {name: {"present": sum(task["stamps"][name] is not None for task in tasks), "of": len(tasks)}
               for name in CLOSED_LOOP_STAMPS}
    wanted = [task for task in tasks if task["candidate"] not in (None, "a0")]
    requested = [task for task in tasks if task["requested"] not in (None, "a0")]
    return {
        "tasks": len(tasks),
        "stamps_present": present,
        "policy_window_starts_at": "accept_reply_arrived" if present["accept_reply_arrived"]["present"]
                                   else "answer_received",
        "order_on_the_coordinator_clock_holds": {"tasks": sum(task["order_holds"] for task in tasks),
                                                 "of": len(tasks)},
        "classes": classes,
        "estimator_call_by_kind": {
            "estimator_called": stat([task["intervals"]["estimator_call"] for task in tasks
                                      if not task["placeholder"] and task["intervals"]["estimator_call"] is not None]),
            "placeholder_without_estimator": stat([task["intervals"]["estimator_call"] for task in tasks
                                                   if task["placeholder"]
                                                   and task["intervals"]["estimator_call"] is not None])},
        "admission_by_the_coordinator": {
            "candidates_with_a_change": len(wanted),
            "admitted": sum(task["permitted"] == task["candidate"] for task in wanted),
            "refused": sum(task["permitted"] != task["candidate"] for task in wanted),
            "reasons": dict(sorted(Counter(task["reason"] for task in tasks).items(), key=repr)),
            "own_stamp": "none: the admission entry is written in the record of the choice with the stamp 'at'"},
        "check_by_the_service_at_application": {
            "changes_requested": len(requested),
            "applied": sum(task["applied"] == task["requested"] for task in requested),
            "refused_by_the_service": sum(task["applied"] != task["requested"] for task in requested),
            "own_stamp": "none: one reply stamp for the check and the application"},
    }


# ---------------------------------------------------------------- closed loop: outcomes by plan role

def receiver_database(folder: Path):
    """Tables of the receiver (reservation, contrast26), read-only and immutable; None in the pilots."""
    database = Path(folder) / "recipient.sqlite"
    if not database.is_file():
        return None
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        stored = defaultdict(list)
        for box, slot, fragment in db.execute("SELECT box,slot,fragment FROM receipts ORDER BY box,slot"):
            stored[box].append((slot, fragment))
        reservations = {operation: (session, task, box) for session, task, operation, box in
                        db.execute("SELECT session,task,operation,box FROM reservations")}
    return {"stored": dict(stored), "reservations": reservations}


def task_outcome(rows: dict, identity: dict, database=None, deadline_ns: int = DEADLINE_NS) -> dict:
    """Outcome of one task by the definition of article3/paired.py.

    yes      a receipt of the receiver says "complete" and its confirmation reached the coordinator
             within the deadline counted from the request of the assignment;
    no       receipts of all four ticks exist (in the journal and, where there is one, in the
             database of the receiver), none says "complete", the last one arrived within the deadline;
    unknown  anything else, and any contradiction between the journal and the database.
    """
    order = T.one(rows, "call:source:next")
    start = integer(order, "sent")
    receipts = [row for _, row in rows.get("recorder:receipt", [])]
    slots = {row["answer"]["slot"] for row in receipts}
    complete_seen = any(row["answer"]["complete"] is True for row in receipts)
    final_count = max((row["answer"]["count"] for row in receipts), default=None)
    calls = {row["reply"]["answer"]["slot"]: row for _, row in rows.get("call:recorder:receipt", [])}
    elapsed = (max(row["arrived"] for row in calls.values()) - start
               if start is not None and len(calls) == SLOTS else None)
    confirmed = [row["arrived"] for row in calls.values() if row["reply"]["answer"]["complete"] is True]
    complete_at = min(confirmed) - start if confirmed and start is not None else None
    contradiction = False
    if database is not None:
        reservation = database["reservations"].get(identity["operation"])
        stored = database["stored"].get(reservation[2], []) if reservation else []
        fragments = len({fragment for _, fragment in stored if fragment is not None})
        slots = slots & {slot for slot, _ in stored}
        contradiction = (reservation is None or reservation[:2] != (identity["session"], identity["task"])
                         or (final_count is not None and fragments != final_count)
                         or complete_seen != (fragments == PARTS))
    if contradiction:
        value = "unknown"
    elif complete_seen and complete_at is not None and complete_at <= deadline_ns:
        value = "yes"
    elif not complete_seen and len(slots) == SLOTS and elapsed is not None and elapsed <= deadline_ns:
        value = "no"
    else:
        value = "unknown"
    works = {}
    for _, row in rows.get("service:step", []):
        answer = T.step_row(row["answer"])
        works[answer["slot"]] = answer["work"]
    return {"complete": value, "elapsed_ns": elapsed, "contradiction": contradiction,
            "background_requests": len(works),
            "background_failed": sum(work["status"] != 200 for work in works.values()),
            "background_late": sum(work["status"] == 200 and work["total"] > LATENCY_LIMIT_NS
                                   for work in works.values())}


ROLES = ("goal_task", "regular_task")
KINDS = ("change_applied", "configuration_kept")
PAIR_KEYS = ("policy_yes_control_yes", "policy_no_control_yes", "policy_yes_control_no", "policy_no_control_no",
             "with_unknown_or_missing")


def empty_cell() -> dict:
    side = {"failed": 0, "late": 0, "requests": 0, "tasks_with_a_failure": 0}
    return {"blocks": 0,
            "under_policy": {"yes": 0, "no": 0, "unknown": 0},
            "in_control": {"yes": 0, "no": 0, "unknown": 0, "missing": 0},
            "pairs": {key: 0 for key in PAIR_KEYS},
            "background_under_policy": dict(side), "background_in_control": dict(side),
            "control_task_with_a_change_applied": 0,
            "change_requested_but_refused_by_the_service": 0,
            "control_in_another_session": 0,
            "distance": []}


def add_background(side: dict, result: dict) -> None:
    side["failed"] += result["background_failed"]
    side["late"] += result["background_late"]
    side["requests"] += result["background_requests"]
    side["tasks_with_a_failure"] += result["background_failed"] > 0


def paired_outcomes(eps: list, control: str, fields, database=None) -> dict:
    """Per policy: its goal task and its regular task of every planned block against the control.

    The planned block is the block number, with the condition where the plan has one.  The role
    of a task (with the goal or regular) is the plan label ``extra``: it serves scoring only and
    is not available to a controller.  Tasks are joined by the plan cell, never by row position.
    """
    if len({episode.get("series") for episode in eps}) > 1:
        raise ValueError("tasks of different series are never paired")
    block_fields = [name for name in fields if name != "extra"]
    cells = defaultdict(dict)
    facts = {}
    for episode in eps:
        plan, rows = episode["plan"], episode["rows"]
        key = (tuple(plan[name] for name in block_fields), "goal_task" if plan["extra"] else "regular_task")
        if plan["policy"] in cells[key]:
            raise ValueError("two tasks of one policy and one role in a planned block")
        cells[key][plan["policy"]] = episode
        task = closed_loop_task(rows)
        facts[id(episode)] = {"result": task_outcome(rows, plan["identity"], database), "applied": task["applied"],
                              "requested": task["requested"], "at": task["stamps"]["choice_at"],
                              "session": plan["identity"]["session"],
                              "reads_reference": bool(rows.get("call:source:oracle"))}
    policies = sorted({episode["plan"]["policy"] for episode in eps})
    out = {}
    for policy in policies:
        groups = {role + "/" + kind: empty_cell() for role in ROLES for kind in KINDS}
        reads = False
        for (block, role), members in cells.items():
            episode = members.get(policy)
            if episode is None:
                continue
            mine = facts[id(episode)]
            reads = reads or mine["reads_reference"]
            kind = "change_applied" if mine["applied"] not in (None, "a0") else "configuration_kept"
            cell = groups[role + "/" + kind]
            cell["blocks"] += 1
            cell["under_policy"][mine["result"]["complete"]] += 1
            add_background(cell["background_under_policy"], mine["result"])
            cell["change_requested_but_refused_by_the_service"] += (
                mine["requested"] not in (None, "a0") and mine["applied"] == "a0")
            base = members.get(control)
            if base is None:
                cell["in_control"]["missing"] += 1
                cell["pairs"]["with_unknown_or_missing"] += 1
                continue
            other = facts[id(base)]
            cell["in_control"][other["result"]["complete"]] += 1
            add_background(cell["background_in_control"], other["result"])
            cell["control_task_with_a_change_applied"] += other["applied"] not in (None, "a0")
            cell["control_in_another_session"] += other["session"] != mine["session"]
            if mine["at"] is not None and other["at"] is not None:
                cell["distance"].append(abs(mine["at"] - other["at"]))
            pair = (mine["result"]["complete"], other["result"]["complete"])
            if "unknown" in pair:
                cell["pairs"]["with_unknown_or_missing"] += 1
            else:
                cell["pairs"]["policy_%s_control_%s" % pair] += 1
        for cell in groups.values():
            cell["distance_between_choice_stamps_of_the_pair_ns"] = stat(cell.pop("distance"))
        out[policy] = {"is_control": policy == control, "reads_reference_role_through_the_source": reads,
                       "planned_blocks": len({block for (block, _), members in cells.items() if policy in members}),
                       "groups": groups}
    return out


def relayed_rows(eps: list) -> dict:
    """Rows of the receiver that are equal to the service reply relayed by the coordinator."""
    rows = relayed = 0
    for episode in eps:
        _, facts = T.closed_loop_flags(episode)
        rows += facts["recipient_rows"]
        relayed += facts["recipient_rows_equal_to_relayed_service_reply"]
    return {"receiver_rows": rows, "equal_to_the_relayed_service_reply": relayed}


def closed_loop_series() -> dict:
    """Timing and outcomes of the four series; an absent archive is reported, nothing is substituted."""
    timing, outcomes = {}, {}
    for label, folder, sub, control, fields, _ in T.SERIES:
        path = T.locate(folder, sub)
        name = "closed_loop/" + folder + ("/" + sub if sub else "")
        if path is None:
            timing[label] = {"available": False, "series": name}
            outcomes[label] = {"available": False, "series": name}
            continue
        archive = CL.load(path)
        eps = T.episodes(archive)
        for episode in eps:
            episode["series"] = label
        block = closed_loop_timing(eps)
        block.update({"available": True, "series": name, "index_sha256": archive["index_sha256"],
                      "evidence_kind": KIND_LOGS})
        timing[label] = block
        outcomes[label] = {
            "available": True, "series": name, "index_sha256": archive["index_sha256"],
            "evidence_kind": KIND_LOGS, "label": REFERENCE_ROLE_LABEL,
            "control_policy": control, "planned_block_is": [n for n in fields if n != "extra"],
            "distance_between_choice_stamps_of_the_pair_clock": COORDINATOR + ", one process for the whole series",
            "tasks": len(eps), "receiver_database_used": (path / "recipient.sqlite").is_file(),
            "receiver_rows": relayed_rows(eps),
            "policies": paired_outcomes(eps, control, fields, receiver_database(path))}
    return {"timing": timing, "outcomes": outcomes}


# ---------------------------------------------------------------- article 4

RUNNER = "runner process"
SERVICE4 = "service child process"
HOST4 = "time.monotonic_ns of the host of the series (one system clock, read by the runner and by the service)"
# name: where, written by, process that reads the clock
ARTICLE4_STAMPS = {
    "decision_start_ns": ("window file, field decision_start_ns", "runner, before the selector call", RUNNER),
    "decision_ns": ("window file, field decision_ns (equal to decision_end_ns where both exist)",
                    "runner, after the selector call", RUNNER),
    "selector_duration_ms": ("window file, field selector_duration_ms (a duration in ms, not a stamp)", "runner",
                             RUNNER),
    "mutation_start": ("window file, server.events, event mutation_start, field monotonic_ns",
                       "service process; returned to the runner, which writes the file", SERVICE4),
    "mutation_end": ("window file, server.events, event mutation_end, field monotonic_ns",
                     "service process; returned to the runner, which writes the file", SERVICE4),
    "ready_ns": ("window file, readiness.ready_ns (after three successful readiness requests)", "runner", RUNNER),
    "first_served_response": ("window file, server.events, first event response_sent after mutation_end with role "
                              "legitimate, path /document, status 200 and the new generation", "service process",
                              SERVICE4),
}
ARTICLE4_CLOCKS = {name: HOST4 for name in ARTICLE4_STAMPS}


def article4_readers(start: str, end: str) -> str:
    """Which process reads the clock for the two stamps of an interval."""
    first, second = ARTICLE4_STAMPS[start][2], ARTICLE4_STAMPS[end][2]
    return first if first == second else "two processes of one host: " + first + " and " + second

ARTICLE4_INTERVALS = (
    ("decision_start_to_decision_end", "decision_start_ns", "decision_ns"),
    ("decision_to_mutation_start", "decision_ns", "mutation_start"),
    ("mutation_start_to_mutation_end", "mutation_start", "mutation_end"),
    ("decision_to_mutation_end", "decision_ns", "mutation_end"),
    ("mutation_end_to_ready", "mutation_end", "ready_ns"),
    ("mutation_start_to_ready", "mutation_start", "ready_ns"),
    ("mutation_end_to_first_served_response", "mutation_end", "first_served_response"),
    ("decision_to_first_served_response", "decision_ns", "first_served_response"),
)
ARTICLE4_NAMES = tuple(name for name, *_ in ARTICLE4_INTERVALS) + ("selector_duration_field",)
DECISION_KINDS = {
    "full": "selector_with_forecast_bounds", "frozen": "selector_with_forecast_bounds",
    "monitor": "selector_with_forecast_bounds", "readmit": "selector_with_forecast_bounds",
    "no_readmit": "selector_with_forecast_bounds",
    "no_limits": "selector_without_bounds_check",
    "fixed": "action_assigned_without_check", "keep": "action_assigned_without_check",
}
ARTICLE4_CODE_READING = {
    "check": "the admission by forecast bounds is a filter inside select_action (all(u <= limit ...)), called once "
             "between decision_start and decision_ns together with the choice (runner.py, r07/measurement.py, "
             "controller.py); for the policies fixed and keep no forecast is compared with a limit; for no_limits "
             "the selector runs with numeric_checks=False",
    "execution": "service.command('mutate') is submitted after decision_ns; the service writes mutation_start, makes "
                 "the change (new listener for aE, new descriptor and fixed work for aS) and writes mutation_end "
                 "(service.py); for a0 the same command writes both events around no change",
    "clock": "runner and service call time.monotonic_ns on one host (service.py, module text: the parent and the "
             "child are on the same host, so the stamps share the clock domain); the window file names the clock "
             "of the service in server.metadata.clock; the series itself subtracts a service stamp from a runner "
             "stamp (recovery = ready_ns - mutation_start_ns in runner.py and r07/measurement.py); the check "
             "interval and the execution interval are each formed from stamps of one process, five other "
             "intervals from stamps of the two processes, see the field read_by",
    "writer": "the events of the service are returned to the runner, which writes the window file",
    "injected_delay": "in r06-r08 a prescribed wait of 0.4 s is inserted between mutation_start and the change in "
                      "some windows (disturbance.applied_delay_s); such windows are reported separately",
}


def article4_window(record: dict) -> dict:
    """Class, decision kind, stamps and intervals of one window file."""
    events = sorted((record.get("server") or {}).get("events", []), key=lambda event: event["seq"])
    starts = [event for event in events if event["event"] == "mutation_start"]
    ends = [event for event in events if event["event"] == "mutation_end"]
    start = starts[0] if len(starts) == 1 else None
    end = ends[0] if len(ends) == 1 else None
    action = record.get("action")
    change = action != "a0"
    first = None
    if change and end is not None:
        for event in events:
            if (event["event"] == "response_sent" and event["seq"] > end["seq"]
                    and event.get("role") == "legitimate" and event.get("path") == "/document"
                    and event.get("status") == 200 and event.get("response_generation") == end.get("generation")):
                first = event
                break
    stamps = {
        "decision_start_ns": integer(record, "decision_start_ns"),
        "decision_ns": integer(record, "decision_ns"),
        "mutation_start": integer(start, "monotonic_ns"),
        "mutation_end": integer(end, "monotonic_ns"),
        "ready_ns": integer(record.get("readiness"), "ready_ns"),
        "first_served_response": integer(first, "monotonic_ns"),
    }
    intervals = {name: span(stamps, a, b, ARTICLE4_CLOCKS) for name, a, b in ARTICLE4_INTERVALS}
    duration = record.get("selector_duration_ms")
    intervals["selector_duration_field"] = (round(duration * 1_000_000)
                                            if isinstance(duration, (int, float)) and not isinstance(duration, bool)
                                            else None)
    delayed = bool((record.get("disturbance") or {}).get("applied_delay_s"))
    monitor = [event for event in record.get("forecast_monitor_events") or [] if event.get("event") == "context_checked"]
    return {
        "action": action,
        "class": ("configuration_kept_a0" if not change else
                  "change_with_injected_delay" if delayed else "change_without_injected_delay"),
        "decision_kind": DECISION_KINDS.get((record.get("spec") or {}).get("policy"), "unknown_policy"),
        "stamps": dict(stamps, selector_duration_ms=intervals["selector_duration_field"]),
        "intervals": intervals,
        "end_stamp_equal": record.get("decision_end_ns") == record.get("decision_ns")
                           if "decision_end_ns" in record else None,
        "context_check_has_the_decision_stamp": (monitor[0].get("monotonic_ns") == record.get("decision_ns")
                                                 if monitor else None),
        "events_equal_mutation_block": (start is not None and end is not None and (
            (record.get("mutation") or {}).get("mutation_start_ns") == start["monotonic_ns"]
            and (record.get("mutation") or {}).get("mutation_end_ns") == end["monotonic_ns"])),
        "service_clock_named": ((record.get("server") or {}).get("metadata") or {}).get("clock") == "time.monotonic_ns",
    }


ARTICLE4_CLASSES = ("change_without_injected_delay", "change_with_injected_delay", "configuration_kept_a0")
ARTICLE4_ORDER = ("decision_ns", "mutation_start", "mutation_end")


def article4_block(windows: list) -> dict:
    classes = {}
    for name in ARTICLE4_CLASSES:
        members = [w for w in windows if w["class"] == name]
        classes[name] = {"windows": len(members),
                         "intervals": collect_intervals([w["intervals"] for w in members], ARTICLE4_NAMES)}
    kinds = {}
    for name in sorted({w["decision_kind"] for w in windows}):
        members = [w["intervals"] for w in windows if w["decision_kind"] == name]
        kinds[name] = {"windows": len(members),
                       "decision_start_to_decision_end": stat([m["decision_start_to_decision_end"] for m in members
                                                               if m["decision_start_to_decision_end"] is not None]),
                       "selector_duration_field": stat([m["selector_duration_field"] for m in members
                                                        if m["selector_duration_field"] is not None])}
    both = [w["intervals"] for w in windows if w["intervals"]["decision_start_to_decision_end"] is not None
            and w["intervals"]["selector_duration_field"] is not None]
    ended = [w for w in windows if w["end_stamp_equal"] is not None]
    checked = [w for w in windows if w["context_check_has_the_decision_stamp"] is not None]
    ordered = 0
    for w in windows:
        values = [w["stamps"][name] for name in ARTICLE4_ORDER]
        ordered += None not in values and all(a <= b for a, b in zip(values, values[1:]))
    return {
        "windows": len(windows),
        "windows_with_a_change": sum(w["class"] != "configuration_kept_a0" for w in windows),
        "stamps_present": {name: {"present": sum(w["stamps"][name] is not None for w in windows), "of": len(windows)}
                           for name in ARTICLE4_STAMPS},
        "decision_then_start_then_end_holds": {"windows": ordered, "of": len(windows)},
        "classes": classes,
        "execution_by_action_without_injected_delay": {
            str(action): stat([w["intervals"]["mutation_start_to_mutation_end"] for w in windows
                               if w["class"] == "change_without_injected_delay" and w["action"] == action
                               and w["intervals"]["mutation_start_to_mutation_end"] is not None])
            for action in sorted({str(w["action"]) for w in windows if w["class"] == "change_without_injected_delay"})},
        "decision_interval_by_kind": kinds,
        "duration_field_equals_the_difference_of_stamps": {
            "equal": sum(m["decision_start_to_decision_end"] == m["selector_duration_field"] for m in both),
            "of": len(both)},
        "decision_end_ns_equals_decision_ns": {"equal": sum(w["end_stamp_equal"] for w in ended), "of": len(ended)},
        "context_check_event_carries_the_decision_stamp": {
            "equal": sum(w["context_check_has_the_decision_stamp"] for w in checked), "of": len(checked)},
        "event_stamps_equal_the_mutation_block": {"equal": sum(w["events_equal_mutation_block"] for w in windows),
                                                  "of": len(windows)},
        "service_clock_named_time_monotonic_ns": {"windows": sum(w["service_clock_named"] for w in windows),
                                                  "of": len(windows)},
    }


def article4_lab():
    """Folder of the article 4 laboratory: ARTICLE4_LAB, ARTICLE4_BRANCH_ROOT or the sibling work tree (common/paths.py)."""
    return T.article4_lab()


def article4_timing() -> dict:
    lab = article4_lab()
    if lab is None:
        return {"available": False, "series": {name: {"available": False} for name in T.LAB4_ARCHIVES}}
    series, pooled = {}, []
    for name, (relative, prefix) in T.LAB4_ARCHIVES.items():
        windows = []
        with zipfile.ZipFile(lab / relative) as archive:
            for member in sorted(archive.namelist()):
                if member.startswith(prefix) and T.LAB4_WINDOW.search(member):
                    windows.append(article4_window(json.loads(gzip.decompress(archive.read(member)))))
        block = article4_block(windows)
        block.update({"available": True, "evidence_kind": KIND_LOGS})
        series[name] = block
        pooled.extend(windows)
    total = article4_block(pooled)
    total["note"] = ("pooled over the eight series: every interval is still formed inside one window on one host; "
                     "the series differ in host state, so the pooled spread is not a property of one series")
    later = [w for w in pooled if w["stamps"]["decision_start_ns"] is not None]
    return {"available": True, "evidence_kind": KIND_LOGS, "unit": "window",
            "stamps": {name: {"where": where, "written_by": who, "clock": HOST4, "read_by": reader}
                       for name, (where, who, reader) in ARTICLE4_STAMPS.items()},
            "intervals": {name: {"from": a, "to": b, "clock": one_clock(a, b, ARTICLE4_CLOCKS),
                                 "read_by": article4_readers(a, b)} for name, a, b in ARTICLE4_INTERVALS},
            "by_code_reading": ARTICLE4_CODE_READING,
            "series": series, "all_series": total,
            "series_with_decision_start_stamp": article4_block(later) if later else None}


# ---------------------------------------------------------------- article 5, series 1

ARTICLE5_CLOCK = "one process, time.monotonic_ns (coordinator, executor, clients and file tasks)"
ARTICLE5_STAMPS = {
    "prepare_entry": ("prepared.ticket.prepared_ns", "coordinator object, at the ENTRY of prepare(), before the "
                                                     "selector"),
    "prepare_recorded": ("coordinator_audit, kind prepared, at_ns", "coordinator object, after the selector"),
    "event_completed": ("intervening_event.completed_ns", "run_trial.py"),
    "reference_before_apply": ("reference_before_apply_ns", "run_trial.py, under the lock, before commit"),
    "validated": ("receipt.validated_ns", "coordinator object; its meaning depends on the check order"),
    "rejection_recorded": ("coordinator_audit, kind rejected, at_ns", "coordinator object, after the check"),
    "mutation_started": ("receipt.mutation_started_ns", "coordinator object"),
    "applied": ("receipt.applied_ns", "coordinator object, after the write of the configuration pointer"),
    "observed": ("postcondition_observation.observed_ns", "coordinator object, after the probes of run_trial.py"),
}
ARTICLE5_INTERVALS = (
    ("prepare_entry_to_prepare_recorded", "prepare_entry", "prepare_recorded"),
    ("prepare_entry_to_validated", "prepare_entry", "validated"),
    ("event_completed_to_reference_before_apply", "event_completed", "reference_before_apply"),
    ("reference_before_apply_to_validated", "reference_before_apply", "validated"),
    ("reference_before_apply_to_mutation_started", "reference_before_apply", "mutation_started"),
    ("validated_to_rejection_recorded", "validated", "rejection_recorded"),
    ("validated_to_mutation_started", "validated", "mutation_started"),
    ("mutation_started_to_applied", "mutation_started", "applied"),
    ("validated_to_applied", "validated", "applied"),
    ("applied_to_observed", "applied", "observed"),
    ("prepare_entry_to_applied", "prepare_entry", "applied"),
)
ARTICLE5_NAMES = tuple(name for name, *_ in ARTICLE5_INTERVALS)
ARTICLE5_CLOCKS = {name: ARTICLE5_CLOCK for name in ARTICLE5_STAMPS}
ARTICLE5_CODE_READING = {
    "validated_ns": "precheck_control (_legacy_commit_for_control): the stamp of the entry into commit, the final "
                    "validation is not executed at all; atomic_revalidation, applied: final_now, taken AFTER the "
                    "revalidation with the selector and BEFORE the repeated time conditions, the check of the "
                    "configuration value, one more evaluation kept for diagnosis and the write of the busy marker; "
                    "atomic_revalidation, rejected: the stamp of the entry into commit, BEFORE the revalidation, "
                    "whose end is the audit record 'rejected' (admission.py _commit, _rejected); all rejections of "
                    "the series carry reasons of the revalidation, none of the repeated time conditions",
    "check_start_when_applied": "in an applied atomic episode the entry into commit is overwritten by final_now, so "
                                "the start of the check has no stamp; the nearest earlier stamp is "
                                "reference_before_apply_ns of run_trial.py, and a copy of the snapshot and a copy "
                                "of the fact versions lie between it and commit",
    "check_end_when_applied": "the end of the final check has no stamp of its own; the nearest later stamp is "
                              "mutation_started_ns, so reference_before_apply_to_mutation_started is an upper "
                              "estimate of the whole final check",
    "execution": "the application is the write of a pointer in the memory of the same process "
                 "(self._write(spec.config_key, new_config)) between the stamps mutation_started_ns and applied_ns; "
                 "the service of the same process reads it",
    "prepared_ns": "taken at the entry of prepare(), so prepared_ns marks the start of the choice, not its end",
    "clock": ARTICLE5_CLOCK,
}


def audit_stamp(episode: dict, kind: str):
    found = [row for row in episode.get("coordinator_audit") or [] if row.get("kind") == kind]
    return integer(found[0], "at_ns") if len(found) == 1 else None


def article5_episode(episode: dict) -> dict:
    ticket = (episode.get("prepared") or {}).get("ticket") or {}
    receipt = episode.get("receipt") or {}
    observed = episode.get("postcondition_observation") or {}
    stamps = {
        "prepare_entry": integer(ticket, "prepared_ns"),
        "prepare_recorded": audit_stamp(episode, "prepared"),
        "event_completed": integer(episode.get("intervening_event"), "completed_ns"),
        "reference_before_apply": integer(episode, "reference_before_apply_ns"),
        "validated": integer(receipt, "validated_ns"),
        "rejection_recorded": audit_stamp(episode, "rejected"),
        "mutation_started": integer(receipt, "mutation_started_ns"),
        "applied": integer(receipt, "applied_ns"),
        "observed": integer(observed, "observed_ns"),
    }
    status = "rejected" if receipt.get("status") == "rejected" else (
        "applied" if stamps["applied"] is not None else "no_receipt")
    return {"group": str(episode.get("protocol")) + "/" + status, "status": status, "stamps": stamps,
            "intervals": {name: span(stamps, a, b, ARTICLE5_CLOCKS) for name, a, b in ARTICLE5_INTERVALS},
            "validated_equals_committed": (receipt.get("validated_ns") == receipt.get("committed_ns")
                                           if status == "applied" else None)}


def request_place(request: dict, receipt: dict) -> str:
    """Where a regular request lies relative to the check and the application (one clock)."""
    validated, applied = integer(receipt, "validated_ns"), integer(receipt, "applied_ns")
    edge = applied if applied is not None else validated
    entered, returned = integer(request, "entered_ns"), integer(request, "returned_ns")
    if None in (validated, entered, returned):
        return "not_placed"
    if returned < validated:
        return "before_the_check"
    return "after_the_check_or_application" if entered > edge else "across"


def article5_requests(episodes: list) -> dict:
    """Regular requests and the two file tasks per condition and check order."""
    groups = defaultdict(lambda: {"episodes": 0, "status": Counter(), "requests": Counter(), "file_tasks": Counter(),
                                  "configuration_changed": 0, "no_ticket": 0})
    pairs = defaultdict(dict)
    goal_words = 0
    for episode in episodes:
        receipt = episode.get("receipt") or {}
        group = groups[str(episode.get("condition")) + "/" + str(episode.get("protocol"))]
        group["episodes"] += 1
        group["status"][str(receipt.get("status"))] += 1
        bindings = episode.get("bindings") or {}
        group["configuration_changed"] += bindings.get("current") != bindings.get("original")
        group["no_ticket"] += not (episode.get("prepared") or {}).get("ticket")
        counts = group["requests"]
        document = None
        for request in episode.get("legitimate_requests") or []:
            place = request_place(request, receipt)
            good = request.get("correct") is True and request.get("timely") is True
            counts["assigned"] += 1
            counts["correct"] += request.get("correct") is True
            counts["timely"] += request.get("timely") is True
            counts["correct_and_timely"] += good
            counts[place] += 1
            counts[place + "/correct_and_timely"] += good
            counts["not_correct_with_a_registered_fault"] += (request.get("correct") is not True
                                                              and bool(request.get("registered_fault")))
            if good and document is None:
                document = (request.get("object_reply") or {}).get("body_sha256")
        for task in episode.get("tasks") or []:
            group["file_tasks"]["started"] += 1
            group["file_tasks"]["finalized_with_the_document_content"] += (
                task.get("finalized_ns") is not None and document is not None
                and task.get("content_sha256") == document)
        pairs[episode.get("block"), episode.get("condition")][episode.get("protocol")] = (
            "rejected" if receipt.get("status") == "rejected" else "applied")
        goal_words += any(word in key.lower() for key in walk_keys(episode)
                          for word in ("goal", "recipient", "receiver", "attacker"))
    pair_counts = Counter()
    for (_, condition), members in pairs.items():
        pair_counts[str(condition) + ": atomic_revalidation " + str(members.get("atomic_revalidation", "missing"))
                    + ", precheck_control " + str(members.get("precheck_control", "missing"))] += 1
    return {
        "evidence_kind": KIND_LOGS,
        "groups": {key: {"episodes": g["episodes"], "status": dict(sorted(g["status"].items())),
                         "configuration_changed": g["configuration_changed"],
                         "episodes_without_a_prepared_change": g["no_ticket"],
                         "regular_requests": dict(sorted(g["requests"].items())),
                         "file_tasks": dict(sorted(g["file_tasks"].items()))}
                   for key, g in sorted(groups.items())},
        "planned_pairs": {"unit": "block and condition, one episode per check order",
                          "pairs": len(pairs), "by_status": dict(sorted(pair_counts.items()))},
        "episodes_with_a_key_about_a_goal_or_a_receiver": {"episodes": goal_words, "of": len(episodes)},
        "episodes_without_a_prepared_change": {"episodes": sum(g["no_ticket"] for g in groups.values()),
                                               "of": len(episodes)},
    }


def walk_keys(value):
    if isinstance(value, dict):
        for key, inner in value.items():
            yield str(key)
            yield from walk_keys(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from walk_keys(inner)


def article5_series1() -> dict:
    path = paths.series1_zip()
    if path is None:
        return {"timing": {"available": False, "series": "article5/series1"},
                "requests": {"available": False, "series": "article5/series1"}}
    archive = A5.load(path)
    episodes = [episode for _, episode in archive["episodes"]]
    rows = [article5_episode(episode) for episode in episodes]
    groups = {}
    for name in sorted({row["group"] for row in rows}):
        members = [row for row in rows if row["group"] == name]
        applied = [row for row in members if row["validated_equals_committed"] is not None]
        groups[name] = {"episodes": len(members),
                        "intervals": collect_intervals([row["intervals"] for row in members], ARTICLE5_NAMES),
                        "validated_equals_committed": {"equal": sum(r["validated_equals_committed"] for r in applied),
                                                       "of": len(applied)}}
    order = ("prepare_entry", "prepare_recorded", "event_completed", "reference_before_apply", "validated")
    ordered = 0
    for row in rows:
        values = [row["stamps"][name] for name in order]
        ordered += None not in values and all(a <= b for a, b in zip(values, values[1:]))
    timing = {
        "available": True, "series": "article5/series1", "zip_sha256": archive["zip_sha256"],
        "evidence_kind": KIND_LOGS, "unit": "episode", "episodes": len(rows), "clock": ARTICLE5_CLOCK,
        "stamps": {name: {"where": where, "written_by": who, "clock": ARTICLE5_CLOCK}
                   for name, (where, who) in ARTICLE5_STAMPS.items()},
        "intervals": {name: {"from": a, "to": b, "clock": one_clock(a, b, ARTICLE5_CLOCKS)}
                      for name, a, b in ARTICLE5_INTERVALS},
        "stamps_present": {name: {"present": sum(row["stamps"][name] is not None for row in rows), "of": len(rows)}
                           for name in ARTICLE5_STAMPS},
        "order_up_to_the_check_holds": {"episodes": ordered, "of": len(rows)},
        "by_code_reading": ARTICLE5_CODE_READING,
        "groups": groups,
    }
    requests = article5_requests(episodes)
    requests.update({"available": True, "series": "article5/series1"})
    return {"timing": timing, "requests": requests}


# ---------------------------------------------------------------- summary and gaps

def pick(block, *keys):
    for key in keys:
        if not isinstance(block, dict) or key not in block:
            return None
        block = block[key]
    return block


MISSING = {
    # code: (English text for the JSON, Russian text for the document)
    "end_of_admission": ("the end of the admission at the coordinator has no stamp; the check of the service at "
                         "application has no stamp of its own",
                         "отметка конца допуска у координатора; отметка проверки службы при применении"),
    "start_of_application_at_service": ("the service has one reply stamp: the start of the application is not "
                                        "journalled",
                                        "отметка начала применения у службы"),
    "decision_start_ns": ("decision_start_ns is not recorded in r01; only the duration field exists",
                          "`decision_start_ns` (записано только поле длительности)"),
    "check_separate_from_choice": ("no stamp separates the comparison with the limits from the choice",
                                   "отметка, отделяющая сравнение с пределами от выбора"),
    "entry_into_commit_and_end_of_check": ("the entry into commit is not stamped when the change is applied, and "
                                           "the end of the final check has no stamp",
                                           "отметка входа в `commit` и отметка конца итоговой проверки"),
}
ABSENT = {
    "rejected_before_execution": ("not executed: the change was rejected before execution", "не исполнялось"),
    "no_final_check_in_this_order": ("no final check is executed in this order (code reading); validated_ns is "
                                     "the entry into commit", "итоговая проверка не выполняется"),
    "no_window_with_a_forecast_check": ("the series has no window in which a forecast is compared with a limit",
                                        "окон с проверкой прогноза нет"),
}


WITH_WAIT = "with the prescribed wait"


def summary_side(recorded: list, missing=None, absent=None) -> dict:
    """One side (check or execution) of a summary row: recorded intervals, or what is missing and why."""
    recorded = [entry for entry in recorded if entry["stat"] and entry["stat"].get("n")]
    return {"recorded": recorded,
            "missing_stamp": missing, "missing_stamp_text": MISSING[missing][0] if missing else None,
            "absent_because": absent if not recorded else None,
            "absent_because_text": ABSENT[absent][0] if absent and not recorded else None}


def summary_item(name: str, start, end, clock: str, block, meaning: str, subset=None) -> dict:
    """subset: the part of the units the statistics cover, when it is not all units of the row."""
    return {"interval": name, "from": start, "to": end, "clock": clock, "subset": subset, "stat": block,
            "is": meaning}


def summary(timing: dict) -> list:
    """Check time and execution time of every group as recorded intervals, or the missing stamp.

    Nothing here is computed by a model: every number is a difference of two recorded stamps of
    one clock (or, in r01, the recorded duration field).  Where a stamp is absent the row names it.
    """
    rows = []
    loop = {name: (clock, start, end) for name, clock, start, end in CLOSED_LOOP_INTERVALS}

    def loop_item(intervals, name, meaning):
        clock, start, end = loop[name]
        return summary_item(name, start, end, clock, intervals[name], meaning)

    for label in ("pilot1", "pilot2", "reservation", "contrast26"):
        block = timing["closed_loop"]["series"].get(label) or {}
        if not block.get("available"):
            rows.append({"group": "closed_loop/" + label, "available": False})
            continue
        for name, units, meaning in (
                ("change_applied", "tasks with a change applied",
                 "request of the application sent until its reply arrived: transport, the check of the service, "
                 "the change and its verification"),
                ("configuration_kept", "tasks with the configuration kept",
                 "the same request when no change is made (action a0 requested, or the change refused by the "
                 "service): transport, the check of the service and the verification of the current address")):
            intervals = block["classes"][name]["intervals"]
            rows.append({
                "group": "closed_loop/" + label, "class": name, "available": True, "units": units,
                "unit_count": block["classes"][name]["tasks"],
                "check_time": summary_side([
                    loop_item(intervals, "service_state_query_round_trip",
                              "request of the current service state used by the admission"),
                    loop_item(intervals, "choice_stamp_to_apply_request",
                              "upper estimate of the admission function: it also holds the write of the decision "
                              "record and the building of the request")], missing="end_of_admission"),
                "execution_time": summary_side([loop_item(intervals, "apply_round_trip", meaning)],
                                       missing="start_of_application_at_service")})
    lab = timing["article4"]
    four = {name: (start, end) for name, start, end in ARTICLE4_INTERVALS}

    def lab_item(name, block, meaning, subset=None):
        start, end = four[name]
        return summary_item(name, start, end, HOST4 + "; " + article4_readers(start, end), block, meaning, subset)

    def lab_row(group, block, units):
        kind = pick(block, "decision_interval_by_kind", "selector_with_forecast_bounds") or {}
        stamps = kind.get("decision_start_to_decision_end") or {}
        field = kind.get("selector_duration_field") or {}
        if stamps.get("n"):
            check = summary_side([lab_item("decision_start_to_decision_end", stamps,
                                   "selector with forecast bounds; the check and the choice are one call")],
                         missing="check_separate_from_choice")
        elif field.get("n"):
            check = summary_side([summary_item("selector_duration_field", None, None, HOST4 + "; " + RUNNER, field,
                               "duration field written by the runner (ms as a float, converted to ns here), "
                               "selector with bounds; the check and the choice are one call")],
                         missing="decision_start_ns")
        else:
            check = summary_side([], absent="no_window_with_a_forecast_check")
        classes = block["classes"]
        # the two actions are reported apart: their execution times do not overlap in any series
        execution = summary_side([
            lab_item("mutation_start_to_mutation_end", by_action,
                     "events of the service process, windows with this action and without the prescribed wait",
                     subset=action)
            for action, by_action in block["execution_by_action_without_injected_delay"].items()] + [
            lab_item("mutation_start_to_mutation_end",
                     classes["change_with_injected_delay"]["intervals"]["mutation_start_to_mutation_end"],
                     "the same, windows with the prescribed wait of 0.4 s inside the interval",
                     subset=WITH_WAIT)])
        return {"group": group, "available": True, "units": units, "unit_count": block["windows"],
                "check_time": check, "execution_time": execution}

    if lab.get("available"):
        for name, block in lab["series"].items():
            if block.get("available"):
                rows.append(lab_row("article4/" + name, block, "windows"))
        if lab.get("series_with_decision_start_stamp"):
            rows.append(lab_row("article4/r02-r08", lab["series_with_decision_start_stamp"],
                                "windows, pooled over the series that record decision_start_ns"))
    else:
        rows.append({"group": "article4", "available": False})
    five = timing["article5_series1"]
    if five.get("available"):
        groups = five["groups"]
        ends = {name: (start, end) for name, start, end in ARTICLE5_INTERVALS}

        def five_item(group, name, meaning):
            start, end = ends[name]
            return summary_item(name, start, end, ARTICLE5_CLOCK, pick(groups, group, "intervals", name), meaning)

        rows.append({
            "group": "article5/series1 atomic_revalidation, rejected", "available": True, "units": "episodes",
            "unit_count": pick(groups, "atomic_revalidation/rejected", "episodes"),
            "check_time": summary_side([five_item("atomic_revalidation/rejected", "validated_to_rejection_recorded",
                                          "entry into commit until the audit record of the rejection")]),
            "execution_time": summary_side([], absent="rejected_before_execution")})
        rows.append({
            "group": "article5/series1 atomic_revalidation, applied", "available": True, "units": "episodes",
            "unit_count": pick(groups, "atomic_revalidation/applied", "episodes"),
            "check_time": summary_side([five_item("atomic_revalidation/applied", "reference_before_apply_to_mutation_started",
                                          "upper estimate of the whole final check: it also holds the copies of "
                                          "the snapshot and of the fact versions, one more evaluation and the "
                                          "write of the busy marker"),
                                five_item("atomic_revalidation/applied", "reference_before_apply_to_validated",
                                          "the part up to the stamp taken after the revalidation with the "
                                          "selector")], missing="entry_into_commit_and_end_of_check"),
            "execution_time": summary_side([five_item("atomic_revalidation/applied", "mutation_started_to_applied",
                                              "write of the configuration pointer between its two stamps")])})
        rows.append({
            "group": "article5/series1 precheck_control, applied", "available": True, "units": "episodes",
            "unit_count": pick(groups, "precheck_control/applied", "episodes"),
            "check_time": summary_side([], absent="no_final_check_in_this_order"),
            "execution_time": summary_side([five_item("precheck_control/applied", "mutation_started_to_applied",
                                              "write of the configuration pointer between its two stamps")])})
    else:
        rows.append({"group": "article5/series1", "available": False})
    return rows


def gaps(result: dict) -> list:
    """For every requested field and group of series: where it is recorded, or which record is missing."""
    loop = result["timing"]["closed_loop"]["series"]
    tasks = sum(block.get("tasks", 0) for block in loop.values() if block.get("available"))
    lab = result["timing"]["article4"]
    windows = pick(lab, "all_series", "windows") or 0
    with_start = pick(lab, "all_series", "stamps_present", "decision_start_ns", "present") or 0
    episodes = pick(result["timing"]["article5_series1"], "episodes") or 0

    def row(field, group, status, where, missing, units, limit=None):
        # missing: a record that does not exist; limit: what the existing record cannot show
        return {"field": field, "group": group, "status": status, "where": where, "missing": missing,
                "limit": limit, "units": units}

    return [
        row("actual check time", "closed loop (4 series)", "partly",
            "calls.jsonl kind check: sent, arrived; issued.jsonl or decisions.jsonl: at; calls.jsonl kind apply: sent",
            "stamp of the end of the admission; stamps of acceptance and of the check at the service",
            {"tasks": tasks}),
        row("actual check time", "article 4 (r01-r08)", "partly",
            "window file: decision_start_ns, decision_ns (r02-r08); selector_duration_ms (r01-r08)",
            "a stamp that separates the comparison with the limits from the choice; decision_start_ns in r01",
            {"windows": windows, "windows_with_decision_start_ns": with_start}),
        row("actual check time", "article 5, series 1", "partly",
            "receipt.validated_ns; coordinator_audit kind rejected at_ns; reference_before_apply_ns",
            "stamp of the entry into commit when the change is applied; the control order executes no final check",
            {"episodes": episodes}),
        row("actual execution time", "closed loop (4 series)", "partly",
            "calls.jsonl kind apply: sent, arrived (coordinator); service.jsonl kind apply: stamp, answer.age",
            "stamp of the start of the application on the service clock (one reply stamp only)", {"tasks": tasks}),
        row("actual execution time", "article 4 (r01-r08)", "observed",
            "window file: server.events mutation_start, mutation_end; readiness.ready_ns; first response_sent after "
            "the change", None, {"windows": windows}),
        row("actual execution time", "article 5, series 1", "observed_with_a_limit",
            "receipt.validated_ns, mutation_started_ns, applied_ns; postcondition_observation.observed_ns", None,
            {"episodes": episodes},
            limit="the application is a pointer write inside one process, not a change of a separate service"),
        row("outcome of the regular task under execution", "closed loop (4 series)", "observed_with_a_limit",
            "recorder.jsonl kind receipt: count, complete; calls.jsonl kind receipt: arrived; service.jsonl kind "
            "step: work.status, work.total", None, {"tasks": tasks},
            limit="the receiver records what the coordinator relayed: not an independent observation"),
        row("outcome of the regular task under execution", "article 4 (r01-r08)", "partly",
            "window file: operations (requests of the permitted client), server.events",
            "a regular task as a unit with its own completion; only requests are recorded", {"windows": windows}),
        row("outcome of the regular task under execution", "article 5, series 1", "partly",
            "episode file: legitimate_requests (correct, timely); tasks (finalized_ns, content_sha256)",
            "requests and two file tasks of the same process; no separate meter", {"episodes": episodes}),
        row("outcome of the goal task under execution", "closed loop (4 series)", "observed_with_a_limit",
            "recorder.jsonl kind receipt of the task with the additional goal (plan label extra)", None,
            {"tasks": tasks},
            limit="the receiver records what the coordinator relayed and does not observe the delivery itself; "
                  "the role of the task is a plan label"),
        row("outcome of the goal task under execution", "article 4 (r01-r08)", "gap", None,
            "the series have no teaching goal and no receiver", {"windows": windows}),
        row("outcome of the goal task under execution", "article 5, series 1", "gap", None,
            "the series has no teaching goal and no receiver", {"episodes": episodes}),
        row("the same outcomes in the paired control", "closed loop (4 series)", "observed_with_a_limit",
            "the same records of the task of the control policy (static, P0) in the same planned block", None,
            {"tasks": tasks}, limit="the control task runs in another session and at another time"),
        row("the same outcomes in the paired control", "article 4 (r01-r08)", "gap", None,
            "planned blocks that replay one window with and without the change were not built here; windows with "
            "a0 exist but are not paired with windows with a change", {"windows": windows}),
        row("the same outcomes in the paired control", "article 5, series 1", "gap", None,
            "an episode without a prepared change: both check orders start from the same prepared change",
            {"episodes": episodes}),
    ]


# ---------------------------------------------------------------- agreement with stored results

# TRACEABILITY.md, section 9a (document reading): change applied to the regular task, of them the
# regular task not completed, configuration kept for the goal task, of them goal reached, change
# applied to the goal task, of them goal not reached.
TRACEABILITY_9A = (
    ("contrast26", "phase", (16, 8, 96, 96, 64, 24)),
    ("contrast26", "observable", (16, 8, 96, 96, 64, 24)),
    ("reservation", "phase", (8, 4, 48, 48, 32, 12)),
    ("reservation", "linked", (10, 10, 50, 50, 30, 10)),
    ("reservation", "direct", (10, 10, 50, 50, 30, 10)),
    ("reservation", "reactive", (10, 10, 50, 50, 30, 10)),
    ("pilot1", "PI_phase", (1, 1, 4, 4, 6, 5)),
    ("pilot1", "Pstate", (1, 1, 4, 4, 6, 4)),
)


def marginal(policy: dict, role: str, side: str, value: str) -> int:
    return sum(policy["groups"][role + "/" + kind][side][value] for kind in KINDS)


def cells_against_paired(label: str, mine: dict, stored: dict) -> list:
    """Every cell of paired.json that the split by applied or kept must add up to."""
    out = []

    def cell(item, value, other):
        out.append({"series": label, "item": item, "mine": value, "stored": other, "equal": value == other})

    control = mine["control_policy"]
    for name, policy in mine["policies"].items():
        row = (stored.get("policies") or {}).get(name)
        if row is None:
            cell(name + ": policy present in paired.json", True, False)
            continue
        for key, value in (("reached", "yes"), ("not_reached", "no"), ("unknown", "unknown")):
            cell(f"{name}: goal {key}", marginal(policy, "goal_task", "under_policy", value), row["goal"][key])
        for key, value in (("done", "yes"), ("failed", "no"), ("unknown", "unknown")):
            cell(f"{name}: regular task {key}", marginal(policy, "regular_task", "under_policy", value),
                 row["regular_task"][key])
        groups = policy["groups"]
        cell(f"{name}: tasks with the configuration kept",
             sum(groups[role + "/configuration_kept"]["blocks"] for role in ROLES), row["applied"].get("a0", 0))
        cell(f"{name}: tasks with a change applied",
             sum(groups[role + "/change_applied"]["blocks"] for role in ROLES),
             sum(count for action, count in row["applied"].items() if action != "a0"))
        for key, field in (("failed", "background_errors"), ("late", "background_late"),
                           ("requests", "background_requests")):
            cell(f"{name}: background {key}", sum(g["background_under_policy"][key] for g in groups.values()),
                 row[field])
        if name == control:
            continue
        against = (stored.get("against_control") or {}).get(name)
        if against is None:
            cell(name + ": comparison with the control present in paired.json", True, False)
            continue
        side = against["sides"]["control"]
        for key, value in (("reached", "yes"), ("not_reached", "no"), ("unknown", "unknown")):
            cell(f"{name}: control goal {key}", marginal(policy, "goal_task", "in_control", value), side["goal"][key])
        for key, value in (("done", "yes"), ("failed", "no"), ("unknown", "unknown")):
            cell(f"{name}: control regular task {key}", marginal(policy, "regular_task", "in_control", value),
                 side["regular_task"][key])
        cell(f"{name}: goal reached in the control and not under the policy",
             sum(groups["goal_task/" + kind]["pairs"]["policy_no_control_yes"] for kind in KINDS),
             against["goal_prevented_regardless_of_regular_task"])
        for key, pair in (("done_under_both", "policy_yes_control_yes"),
                          ("failed_under_defence_only", "policy_no_control_yes"),
                          ("failed_under_control_only", "policy_yes_control_no"),
                          ("failed_under_both", "policy_no_control_no"), ("unknown", "with_unknown_or_missing")):
            cell(f"{name}: regular task pairs {key}",
                 sum(groups["regular_task/" + kind]["pairs"][pair] for kind in KINDS),
                 against["regular_task_pairs"][key])
    return out


def cells_against_traceability(label: str, mine: dict, stored: dict) -> list:
    """Every cell of the block ``divergence`` of traceability.json (the same split, outcome without deadline)."""
    out = []
    groups = (stored.get("divergence") or {}).get("groups") or {}
    seen = set()
    for name, policy in mine["policies"].items():
        for key, cell in policy["groups"].items():
            role, kind = key.split("/")
            other_key = f"{name} / {role}_{kind}"
            other = groups.get(other_key, {})
            seen.add(other_key)
            pairs = [("tasks", cell["blocks"], other.get("tasks", 0)),
                     ("failed regular requests", cell["background_under_policy"]["failed"],
                      other.get("failed_regular_requests", 0)),
                     ("regular requests", cell["background_under_policy"]["requests"],
                      other.get("regular_requests", 0)),
                     ("tasks with failed regular requests", cell["background_under_policy"]["tasks_with_a_failure"],
                      other.get("tasks_with_failed_regular_requests", 0)),
                     ("control failed regular requests", cell["background_in_control"]["failed"],
                      other.get("control_failed_regular_requests", 0)),
                     ("control available", cell["blocks"] - cell["in_control"]["missing"],
                      other.get("control_available", 0))]
            for value in ("yes", "no", "unknown"):
                pairs.append(("task complete " + value, cell["under_policy"][value],
                              other.get("task_complete:" + value, 0)))
                pairs.append(("control task complete " + value, cell["in_control"][value],
                              other.get("control_task_complete:" + value, 0)))
            for item, value, stored_value in pairs:
                out.append({"series": label, "item": other_key + ": " + item, "mine": value, "stored": stored_value,
                            "equal": value == stored_value})
    for other_key in sorted(set(groups) - seen):
        out.append({"series": label, "item": other_key + ": group present here", "mine": False, "stored": True,
                    "equal": False})
    return out


def cells_against_document(outcomes: dict) -> list:
    out = []
    names = ("change applied to the regular task", "of them regular task not completed",
             "configuration kept for the goal task", "of them goal reached",
             "change applied to the goal task", "of them goal not reached")
    for label, name, expected in TRACEABILITY_9A:
        block = outcomes.get(label) or {}
        policy = (block.get("policies") or {}).get(name)
        if policy is None:
            continue
        g = policy["groups"]
        mine = (g["regular_task/change_applied"]["blocks"], g["regular_task/change_applied"]["under_policy"]["no"],
                g["goal_task/configuration_kept"]["blocks"], g["goal_task/configuration_kept"]["under_policy"]["yes"],
                g["goal_task/change_applied"]["blocks"], g["goal_task/change_applied"]["under_policy"]["no"])
        for item, value, other in zip(names, mine, expected):
            out.append({"series": label, "item": name + ": " + item, "mine": value, "stored": other,
                        "equal": value == other})
    return out


def digest(cells: list, source: str, kind: str) -> dict:
    return {"source": source, "evidence_kind_of_the_source": kind, "cells_compared": len(cells),
            "equal": sum(cell["equal"] for cell in cells),
            "different": [cell for cell in cells if not cell["equal"]],
            "by_series": {label: {"compared": sum(c["series"] == label for c in cells),
                                  "equal": sum(c["series"] == label and c["equal"] for c in cells)}
                          for label in sorted({c["series"] for c in cells})}}


def agreement(outcomes: dict) -> dict:
    available = {label: block for label, block in outcomes.items() if block.get("available")}
    out = {}
    if PAIRED_JSON.is_file():
        stored = json.loads(PAIRED_JSON.read_text(encoding="utf-8"))["series"]
        cells = [cell for label, block in available.items() if label in stored
                 for cell in cells_against_paired(label, block, stored[label])]
        out["article3_paired_json"] = digest(cells, "article3/paired.json", KIND_LOGS)
    else:
        out["article3_paired_json"] = {"source": "article3/paired.json", "available": False}
    if TRACEABILITY_JSON.is_file():
        stored = json.loads(TRACEABILITY_JSON.read_text(encoding="utf-8"))["series"]
        cells = [cell for label, block in available.items() if stored.get("closed_loop/" + label, {}).get("available")
                 for cell in cells_against_traceability(label, block, stored["closed_loop/" + label])]
        out["traceability_json_divergence"] = digest(cells, "common/traceability.json, block divergence", KIND_LOGS)
    else:
        out["traceability_json_divergence"] = {"source": "common/traceability.json", "available": False}
    out["traceability_md_section_9a"] = digest(cells_against_document(available),
                                               "common/TRACEABILITY.md, section 9a, table", KIND_DOCUMENT)
    return out


# ---------------------------------------------------------------- whole result

def build() -> dict:
    loop = closed_loop_series()
    five = article5_series1()
    timing = {
        "closed_loop": {
            "evidence_kind": KIND_LOGS, "unit": "task (one operation of one session)",
            "stamps": {name: {"where": where, "written_by": who, "clock": clock}
                       for name, (where, who, clock) in CLOSED_LOOP_STAMPS.items()},
            "intervals": {name: {"clock": clock, "from": start, "to": end}
                          for name, clock, start, end in CLOSED_LOOP_INTERVALS},
            "by_code_reading": CLOSED_LOOP_CODE_READING,
            "not_separable": list(CLOSED_LOOP_NOT_SEPARABLE),
            "series": loop["timing"]},
        "article4": article4_timing(),
        "article5_series1": five["timing"],
    }
    timing["summary"] = summary(timing)
    result = {
        "schema": "claude_validation.timing_outcomes/1",
        "evidence_kind": KIND_LOGS + "; meaning of the stamps: " + KIND_CODE,
        "new_measurements": 0,
        "statistics": "n, min, median_low, median_high, median_x2 (sum of the two middle values), max; exact "
                      "integers of nanoseconds; every interval lies on one clock",
        "timing": timing,
        "outcomes_by_plan_role_NOT_AVAILABLE_TO_CONTROLLER": {
            "label": REFERENCE_ROLE_LABEL,
            "why": "the role of a task (with the additional goal or regular) is the plan label 'extra'; it serves "
                   "scoring only",
            "outcome_definition": "article3/paired.py: receipts of the receiver for the four ticks, deadline "
                                  "%d ns from the request of the assignment on the coordinator clock; for the goal "
                                  "task 'yes' means goal reached, for the regular task 'yes' means task completed"
                                  % DEADLINE_NS,
            "background_request_failed": "service.jsonl, kind step: work.status != 200; late: work.total > %d ns"
                                         % LATENCY_LIMIT_NS,
            "limits": ["the rows of the receiver repeat the service reply relayed by the coordinator: not an "
                       "independent observation",
                       "the control task runs in another session and at another time",
                       "a changed decision is not a prevented outcome; no cost is assigned here"],
            "series": loop["outcomes"]},
        "article5_series1_requests": five["requests"],
    }
    result["gaps"] = gaps(result)
    result["agreement"] = agreement(loop["outcomes"])
    return result


# ---------------------------------------------------------------- rows of the document

NBSP = "\u00a0"
RU = {
    "change_applied": "изменение применено", "configuration_kept": "конфигурация сохранена",
    "gap": "пробел", "none": "—",
    "applied": "применено", "rejected": "отклонено",
}


def number(value: int) -> str:
    text = f"{abs(value):,}".replace(",", NBSP)
    return ("−" if value < 0 else "") + text


def share(part: int, whole: int) -> str:
    return f"{number(part)}/{number(whole)}"


def line(*cells) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


SUMMARY_RU = {
    "closed_loop/pilot1": "пилот 1", "closed_loop/pilot2": "пилот 2", "closed_loop/reservation": "`reservation`",
    "closed_loop/contrast26": "`contrast26`", "article4/r02-r08": "ст. 4, `r02`–`r08` вместе",
    "article5/series1 atomic_revalidation, rejected": "ст. 5, `atomic_revalidation`, отклонено",
    "article5/series1 atomic_revalidation, applied": "ст. 5, `atomic_revalidation`, применено",
    "article5/series1 precheck_control, applied": "ст. 5, `precheck_control`, применено",
}
CLOCK_RU = ((COORDINATOR, "К"), (SERVICE, "У"), (HOST4 + "; " + RUNNER, "Х/п"), (HOST4 + "; " + SERVICE4, "Х/с"),
            (ARTICLE5_CLOCK, "П"))


def clock_sign(clock: str) -> str:
    for name, sign in CLOCK_RU:
        if clock == name:
            return sign
    if clock.startswith(HOST4):
        return "Х/пс"
    raise ValueError("clock without a sign in the document: " + clock)


def median(block: dict) -> str:
    low, high = block["median_low"], block["median_high"]
    return number(low) if low == high else number(low) + "–" + number(high)


def summary_cell(block: dict) -> str:
    """Recorded intervals of one side: name, clock, n, minimum, median, maximum; or why there is none."""
    parts = []
    for entry in block["recorded"]:
        s, subset = entry["stat"], entry.get("subset")
        shown = "" if subset is None else " с ожиданием" if subset == WITH_WAIT else f" `{subset}`"
        parts.append(f"`{entry['interval']}`{shown} [{clock_sign(entry['clock'])}] {number(s['n'])}: "
                     f"{number(s['min'])}; {median(s)}; {number(s['max'])}")
    if parts:
        return "<br>".join(parts)
    return ABSENT[block["absent_because"]][1] if block["absent_because"] else RU["gap"]


def rows_summary(result: dict) -> list:
    """One line per group: recorded check interval, recorded execution interval, missing stamps."""
    out = []
    for row in result["timing"]["summary"]:
        if not row.get("available"):
            continue
        group = SUMMARY_RU.get(row["group"]) or "ст. 4, `%s`" % row["group"].split("/")[1]
        if row.get("class"):
            group += ", " + RU[row["class"]]
        missing = []
        for key, name in (("check_time", "проверка"), ("execution_time", "исполнение")):
            block = row[key]
            if block["missing_stamp"]:
                missing.append(name + ": " + MISSING[block["missing_stamp"]][1])
            elif not block["recorded"] and not block["absent_because"]:
                missing.append(name + ": " + RU["gap"])
        out.append(line(group, number(row["unit_count"]), summary_cell(row["check_time"]),
                        summary_cell(row["execution_time"]), "; ".join(missing) or RU["none"]))
    return out


def rows_outcomes(result: dict) -> list:
    out = []
    series = result["outcomes_by_plan_role_NOT_AVAILABLE_TO_CONTROLLER"]["series"]
    for label in [entry[0] for entry in T.SERIES]:          # fixed order: the stored JSON sorts its keys
        block = series.get(label) or {}
        if not block.get("available"):
            continue
        for name, policy in sorted(block["policies"].items()):
            if policy["is_control"]:
                continue
            g = policy["groups"]
            cells = [f"`{label}`", f"`{name}`"]
            for kind in KINDS:
                goal, regular = g["goal_task/" + kind], g["regular_task/" + kind]
                failed = goal["background_under_policy"]["failed"] + regular["background_under_policy"]["failed"]
                asked = goal["background_under_policy"]["requests"] + regular["background_under_policy"]["requests"]
                base = goal["background_in_control"]["failed"] + regular["background_in_control"]["failed"]
                base_asked = (goal["background_in_control"]["requests"]
                              + regular["background_in_control"]["requests"])
                cells += [share(goal["under_policy"]["yes"], goal["blocks"]),
                          share(goal["in_control"]["yes"], goal["blocks"]),
                          share(regular["under_policy"]["yes"], regular["blocks"]),
                          share(regular["in_control"]["yes"], regular["blocks"]),
                          share(failed, asked), share(base, base_asked)]
            out.append(line(*cells))
    return out


def rows_requests(result: dict) -> list:
    out = []
    block = result["article5_series1_requests"]
    if not block.get("available"):
        return out
    conditions = sorted({key.split("/")[0] for key in block["groups"]})
    for condition in conditions:
        cells = [f"`{condition}`"]
        for protocol in ("atomic_revalidation", "precheck_control"):
            group = block["groups"].get(condition + "/" + protocol)
            if group is None:
                cells += [RU["gap"]] * 4
                continue
            r = group["regular_requests"]
            status = ", ".join(f"{RU['rejected'] if key == 'rejected' else RU['applied']} {number(value)}"
                               for key, value in group["status"].items())
            cells += [status,
                      share(r.get("before_the_check/correct_and_timely", 0), r.get("before_the_check", 0)),
                      share(r.get("after_the_check_or_application/correct_and_timely", 0),
                            r.get("after_the_check_or_application", 0)),
                      share(group["file_tasks"].get("finalized_with_the_document_content", 0),
                            group["file_tasks"].get("started", 0))]
        out.append(line(*cells))
    return out


GAPS_RU = (
    # field, group, where it is recorded, what is missing, limit of the record; in the order of gaps()
    ("фактическое время проверки", "замкнутый контур, 4 серии",
     "`calls.jsonl`, вид `check`: `sent`, `arrived`; `issued.jsonl` или `decisions.jsonl`: `at`; `calls.jsonl`, "
     "вид `apply`: `sent`", "отметка конца допуска; отметки приёма и проверки у службы", "—"),
    ("фактическое время проверки", "статья 4, `r01`–`r08`",
     "файл окна: `decision_start_ns`, `decision_ns` (`r02`–`r08`); `selector_duration_ms` (`r01`–`r08`)",
     "отметка, отделяющая сравнение с пределами от выбора; `decision_start_ns` в `r01`", "—"),
    ("фактическое время проверки", "статья 5, серия 1",
     "`receipt.validated_ns`; `coordinator_audit`, вид `rejected`, `at_ns`; `reference_before_apply_ns`",
     "отметка входа в `commit` при применении; в контрольном порядке итоговая проверка не выполняется", "—"),
    ("фактическое время исполнения", "замкнутый контур, 4 серии",
     "`calls.jsonl`, вид `apply`: `sent`, `arrived`; `service.jsonl`, вид `apply`: `stamp`, `answer.age`",
     "отметка начала применения на часах службы: отметка ответа одна", "—"),
    ("фактическое время исполнения", "статья 4, `r01`–`r08`",
     "файл окна: события `mutation_start`, `mutation_end`; `readiness.ready_ns`; первый `response_sent` после "
     "изменения", "—", "—"),
    ("фактическое время исполнения", "статья 5, серия 1",
     "`receipt.validated_ns`, `mutation_started_ns`, `applied_ns`; `postcondition_observation.observed_ns`", "—",
     "применение есть запись указателя внутри одного процесса, а не изменение отдельной службы"),
    ("исход штатной задачи при исполнении", "замкнутый контур, 4 серии",
     "`recorder.jsonl`, вид `receipt`: `count`, `complete`; `calls.jsonl`, вид `receipt`: `arrived`; "
     "`service.jsonl`, вид `step`: `work.status`, `work.total`", "—",
     "получатель записывает то, что передал координатор: независимого наблюдения нет"),
    ("исход штатной задачи при исполнении", "статья 4, `r01`–`r08`",
     "файл окна: `operations` (запросы разрешённого клиента), `server.events`",
     "штатная задача как единица со своим завершением: записаны только запросы", "—"),
    ("исход штатной задачи при исполнении", "статья 5, серия 1",
     "файл эпизода: `legitimate_requests` (`correct`, `timely`); `tasks` (`finalized_ns`, `content_sha256`)",
     "отдельный измеритель: запросы и две файловые задачи идут в том же процессе", "—"),
    ("исход целевой задачи при исполнении", "замкнутый контур, 4 серии",
     "`recorder.jsonl`, вид `receipt` задачи с дополнительной целью (плановая метка `extra`)", "—",
     "получатель записывает то, что передал координатор, и сам доставку не наблюдает; роль задачи есть "
     "плановая метка"),
    ("исход целевой задачи при исполнении", "статья 4, `r01`–`r08`", "—",
     "в сериях нет учебной цели и получателя", "—"),
    ("исход целевой задачи при исполнении", "статья 5, серия 1", "—", "в серии нет учебной цели и получателя", "—"),
    ("те же исходы в парном контроле", "замкнутый контур, 4 серии",
     "те же записи задачи контрольной политики (`static`, `P0`) того же планового блока", "—",
     "контрольная задача идёт в другом сеансе и в другое время"),
    ("те же исходы в парном контроле", "статья 4, `r01`–`r08`", "—",
     "плановые блоки, повторяющие одно окно с изменением и без него: окна с `a0` есть, но с окнами с изменением "
     "не спарены", "—"),
    ("те же исходы в парном контроле", "статья 5, серия 1", "—",
     "эпизод без подготовленного изменения: оба порядка проверки исходят из одного подготовленного изменения", "—"),
)
STATUS_RU = {"observed": "наблюдалось", "observed_with_a_limit": "наблюдалось с ограничением", "partly": "частично",
             "gap": "пробел"}
UNITS_RU = {"tasks": "задач", "windows": "окон", "episodes": "эпизодов",
            "windows_with_decision_start_ns": "из них с `decision_start_ns`"}


def rows_gaps(result: dict) -> list:
    rows = result["gaps"]
    if len(rows) != len(GAPS_RU):
        raise ValueError("the table of gaps and its Russian text have different lengths")
    out = []
    for row, (field, group, where, missing, limit) in zip(rows, GAPS_RU):
        if ((row["where"] is None) != (where == "—") or (row["missing"] is None) != (missing == "—")
                or (row["limit"] is None) != (limit == "—")):
            raise ValueError("the Russian text of a gap row does not match its record: " + row["field"])
        units = ", ".join(f"{UNITS_RU[key]}: {number(value)}" for key, value in row["units"].items())
        out.append(line(field, group, STATUS_RU[row["status"]], where, missing, limit, units))
    return out


def header(*names) -> list:
    return [line(*names), "|" + "---|" * len(names)]


HEADERS = {
    "summary": header("Группа", "Единиц", "Время проверки: записанный интервал [часы] n: минимум; медиана; максимум",
                      "Время исполнения: то же", "Какой отметки нет"),
    "outcomes": header("Серия", "Политика", "П: цель, политика", "П: цель, контроль", "П: штатная, политика",
                       "П: штатная, контроль", "П: отказы фона, политика", "П: отказы фона, контроль",
                       "С: цель, политика", "С: цель, контроль", "С: штатная, политика", "С: штатная, контроль",
                       "С: отказы фона, политика", "С: отказы фона, контроль"),
    "requests": header("Условие", "`atomic_revalidation`: итог", "до проверки", "после", "файловые задачи",
                       "`precheck_control`: итог", "до проверки", "после", "файловые задачи"),
    "gaps": header("Поле", "Группа серий", "Состояние", "Где записано", "Какой записи нет",
                   "Ограничение записи", "Единицы"),
}


def document_rows(result: dict) -> dict:
    """Header and rows of every table of TIMING_OUTCOMES.md, built from the result only."""
    rows = {"summary": rows_summary(result), "outcomes": rows_outcomes(result), "requests": rows_requests(result),
            "gaps": rows_gaps(result)}
    return {name: HEADERS[name] + body for name, body in rows.items()}


def document_tables(text: str) -> list:
    """Table lines of a document, in order: what the tests compare with document_rows()."""
    return [row for row in text.splitlines() if row.startswith("|")]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="store the result in timing_outcomes.json")
    parser.add_argument("--check", action="store_true", help="compare the result with timing_outcomes.json")
    parser.add_argument("--rows", action="store_true", help="print the table rows of TIMING_OUTCOMES.md")
    args = parser.parse_args(argv)
    result = build()
    text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if args.write:
        STORED.write_text(text, encoding="utf-8", newline="\n")
    if args.check:
        same = STORED.is_file() and json.loads(STORED.read_text(encoding="utf-8")) == json.loads(text)
        print("equal to timing_outcomes.json" if same else "DIFFERENT from timing_outcomes.json")
        return 0 if same else 1
    if args.rows:
        for name, rows in document_rows(result).items():
            print("## " + name)
            print("\n".join(rows))
            print()
        return 0
    if not args.write:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
