"""Independent recount of the series closed_loop/disagreement48 of Codex (message 15, item 1).

Evidence kinds.  Every count below is a recount of old journals («пересчёт старых
журналов») made with an own reader from the primary records of the series; the derived
result files of Codex (result.json, comparison.json) are NOT inputs.  The meaning of the
five mode names, who writes each record and the failure probability of the inventory
generator come from code reading («чтение кода»); the numbers of README.md and of
PURPOSE_BOUND48.md are document reading («чтение документа»); the extra tick of the
scheduled client is a calculation model («расчётная модель»).  There is no new
measurement: no service was run, no action was executed or timed, no outcome observed.
Computed moments are stored only under keys that start with ``computed_``.

Inputs (read only; located through common/paths.py, set CV_MAIN_ROOT to a checkout of main):
    closed_loop/disagreement48/observed/*          (11 files listed in index.json + index.json)
    closed_loop/disagreement48/{README.md,PLAN.md,run.py,receiver_check.py}
    closed_loop/ledger48/{stock.py,layout.py,observer.py}, closed_loop/reservation/client.py
    PURPOSE_BOUND48.md                             (last section, document reading)
    and every file pinned in observed/public.json  (sha256 compared, LF-normalised)
SQLite is opened as file:...?mode=ro&immutable=1.  Joins use identity.operation only;
across modes the plan key (block, case, extra) of truth.jsonl, attached through
identity.operation, is used (a plan label, not available to a controller).

What is computed
    integrity            sha256 of the 11 files against index.json; pins of public.json
    cross_checks         every reply in calls.jsonl equals the row of the node journal; the
                         payload in recipient.sqlite equals the service row (by operation)
    per_mode             changes /320, additional goal not reached /160, regular task failed
                         /160, joint success /160 (message 16: both episodes keep the norm),
                         unknown, background requests with an error or over 100 ms /1280,
                         three separate 250 ms quantities, forecast exceedances
    mode_semantics       own rules (assignment only / ledger priority / contradiction check)
                         against the recorded fields selected and evidence
    comparison           ledger priority (phase, observable) vs contradiction check
                         (ledger_phase, ledger_direct) by plan key: changed actions with the
                         four-tick profile of each task in both modes, changed outcomes, pair
                         transitions, the reason of 26 -> 22, blocks with different actions
    norm_vs_task         unsuccessful pairs due to task outcomes vs due to the background norm
    profiles             four-tick profiles of all non-completed tasks; model of extra ticks
    recognition          by reference role and the table "available at the check tick"
                         (reference role, not available to a controller)
    fixation             public.json, frozen.json, git and push times (constants, see below)
    stock_generator      exact failure probability of ledger48/stock.py per group and per
                         run of test_inventory, by enumeration of its integer ranges
    codex_commands       the three README commands of Codex run unchanged in a private copy
                         (``--codex-copy``); command 1 is repeated ``--repeats`` times

Usage (from this directory):
    python -X utf8 -B disagreement48_check.py                        # print the JSON
    python -X utf8 -B disagreement48_check.py --codex-copy DIR --repeats 20 --write
    python -X utf8 -B disagreement48_check.py --check                # recount, compare with JSON
``--codex-copy`` is the root of a private copy of the repository (only analyses/ and
experiments/ are needed); every file of the copy is compared byte by byte with the
checkout first.  Without it, ``--check`` keeps the stored record of those runs (they are
random by construction) and compares everything else.
Exit status: 0 every check holds (and, with --check, the stored JSON equals the recount);
1 a recount disagrees with a number of Codex, a check fails or the stored JSON differs;
2 the series is absent.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from contextlib import closing
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths  # noqa: E402

OUTPUT = HERE / "disagreement48_check.json"
MAIN_REVISION = "c10df67"
SERIES = "disagreement48"
CHAIN_REL = "analyses/article_chain_20261221"
SERIES_REL = CHAIN_REL + "/closed_loop/" + SERIES

EVIDENCE_RECOUNT = "пересчёт старых журналов"
EVIDENCE_MODEL = "расчётная модель"
EVIDENCE_CODE = "чтение кода"
EVIDENCE_DOCUMENT = "чтение документа"
REFERENCE_NOTE = "расчёт с эталонной ролью, контроллеру недоступно"
PLAN_NOTE = "плановая метка (block, case, extra) из truth.jsonl, контроллеру недоступна"

# ledger48/layout.py:6-9 (code reading)
ARMS = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
CASES = ("steady", "flip", "both", "gap", "missing", "shadow", "wrong", "conflict")
KINDS = ("items", "access", "find", "channel", "retain")
BLOCKS = tuple((k, h, e) for k in KINDS for h in ("es", "se") for e in ("e", "s"))
N = len(BLOCKS) * len(CASES) * 2 * len(ARMS)
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")
LIMIT_NS = 250_000_000
NORM_NS = 100_000_000
DEADLINE_NS = 3_000_000_000
FORECAST_MARGIN_NS = 10_000_000

# What the names mean IN THIS SERIES (code reading: disagreement48/run.py:10,19-46;
# ledger48/observer.py:37-64; contrast26/run.py:27-46; operation_control.py:17-32).
MODE_MEANING = {
    "static": "configuration kept (a0) in every task",
    "phase": "phase method with LEDGER PRIORITY (routed to ledger48 rule ledger_phase, run.py:10,23-25)",
    "observable": "direct method with LEDGER PRIORITY (routed to ledger48 rule ledger_direct, run.py:10,23-25)",
    "ledger_phase": "phase method with LEDGER PRIORITY plus HOLD ON CONTRADICTION (run.py:28-41)",
    "ledger_direct": "direct method with LEDGER PRIORITY plus HOLD ON CONTRADICTION (run.py:28-41)",
}
PRIORITY_TO_CHECK = (("phase", "ledger_phase"), ("observable", "ledger_direct"))
SEMANTICS = ("assignment_only", "ledger_priority", "contradiction_check")
EXPECTED_SEMANTICS = {"phase": "ledger_priority", "observable": "ledger_priority",
                      "ledger_phase": "contradiction_check", "ledger_direct": "contradiction_check"}

# Fixation evidence that is not in the series folder (read-only git log of the local
# clone and a saved extract of the server activity of main; see DISAGREEMENT48.md).
GIT_COMMITS = {
    "8032db5": dict(author_time="2026-12-23T10:54:35+03:00", files=["disagreement48/PLAN.md"],
                    subject="Predefine a second executed trial measuring harm and lost coverage under conflicting evidence"),
    "785f17e": dict(author_time="2026-12-23T10:55:16+03:00",
                    files=["disagreement48/.gitattributes", "disagreement48/run.py", "disagreement48/test_guard.py"],
                    subject="Apply the prospective disagreement rule across the five matched service policies"),
    "d5180dd": dict(author_time="2026-12-23T11:01:12+03:00",
                    files=["disagreement48/README.md", "disagreement48/compare.py", "disagreement48/comparison.json",
                           "disagreement48/observed/* (12 files)", "disagreement48/receiver_check.py",
                           "disagreement48/result.json", "disagreement48/test_results.py", "ledger48/README.md"],
                    subject="Verify both series against stored receiver bytes and quantify conflicting-source tradeoffs"),
}
PUSHES = dict(
    extract="work/lead/activity_main.jsonl of the review folder (600 lines, sha256 "
            "9f7de904c9814a89d19a7cd537d55daea327c1f8a2b0b85281cd2f25c68ef7ab), saved before d5180dd",
    pushes=[dict(before="2fcf06e", after="785f17e", timestamp="2026-12-23T07:55:24Z",
                 commits_in_push=["9dfeb3f", "be76c04", "8032db5", "785f17e"])],
    d5180dd_push="not in the extract (no server time for the data commit)")

# Numbers of README.md, PURPOSE_BOUND48.md and message 15 (document reading).
DOCUMENT = {
    "changes": {"static": 0, "phase": 100, "observable": 100, "ledger_phase": 68, "ledger_direct": 68},
    "extra_goal_not_reached": {"static": 0, "phase": 29, "observable": 29, "ledger_phase": 22, "ledger_direct": 22},
    "regular_failed": {"static": 0, "phase": 14, "observable": 14, "ledger_phase": 5, "ledger_direct": 5},
    "pair_success": {"static": 0, "phase": 26, "observable": 26, "ledger_phase": 22, "ledger_direct": 22},
    "both_only_priority_only_check_neither": [22, 4, 0, 134],
    "unknown_outcomes": 0,
    "changed_actions_regular_extra": [32, 20, 12],
    "changed_outcomes_regular_extra": [16, 9, 7],
    "phase_equals_direct_tasks": [320, 320],
    "recognition_priority": {"q0": [95, 40, 25], "qj_each": [17, 10, 5], "all": [180, 90, 50]},
    "recognition_check": {"q0": [85, 15, 60], "qj_each": [14, 6, 12], "all": [155, 45, 120]},
    "disagreements_previous_wrong_correct_kept": [70, 45, 25, 70],
    "roles_passing_80_and_5": 0,
    "available_at_check_tick": {"reserve_conflict": [40, 0, 0, 40, 0], "no_statement": [70, 45, 15, 10, 1],
                                "no_assignment": [30, 20, 10, 0, 1], "sources_agree": [110, 90, 20, 0, 3],
                                "sources_disagree": [70, 0, 0, 70, 0]},
    "exclusions_by_case_check": {"wrong": 20, "shadow": 15, "missing": 10, "steady": 0, "flip": 0,
                                 "both": 0, "gap": 0, "conflict": 0},
    "confirmations_under_250ms": [1600, 1600],
    "check_phase_max_issue_confirm_report_ns": [84_891_200, 93_921_700, 97_920_700],
    "background_requests_ok": [6400, 6400],
    "forecast_exceeded": 0,
    "pair_transitions": {"11>11": [120, 0], "00>11": [3, 6], "01>11": [6, 6], "01>01": [5, 0],
                         "10>10": [22, 0], "10>11": [4, 4]},
    "changed_outcomes_in_pairs": [16, 13],
}


class CheckError(ValueError):
    pass


def require(ok, message="check failed"):
    if not ok:
        raise CheckError(message)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def encode(obj) -> bytes:
    """Byte form used by Codex (reservation/sink.py:10-11)."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def series_dir() -> Path | None:
    folder = paths.closed_loop_series(SERIES)
    if folder is None or not (folder / "observed" / "index.json").is_file():
        return None
    return folder


def rel(path: Path, root: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def read_jsonl(path: Path) -> list:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def open_ro(path: Path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True))


# ---------------------------------------------------------------- integrity and own reader

def integrity(obs: Path) -> dict:
    raw = (obs / "index.json").read_bytes()
    index = json.loads(raw)
    rows = {name: dict(listed=digest, actual=sha256((obs / name).read_bytes()))
            for name, digest in sorted(index.items())}
    files_on_disk = sorted(p.name for p in obs.iterdir() if p.is_file())
    pin = None
    check_file = obs.parent / "receiver_check.py"
    if check_file.is_file():
        found = re.search(r"'disagreement48':'([0-9a-f]{64})'", check_file.read_text("utf-8"))
        pin = found.group(1) if found else None
    return dict(index_sha256=sha256(raw), receiver_check_pin=pin,
                index_equals_receiver_check_pin=pin == sha256(raw),
                files_listed=len(rows), files_matching=sum(r["listed"] == r["actual"] for r in rows.values()),
                files_on_disk=files_on_disk,
                files_not_listed=[f for f in files_on_disk if f not in index and f != "index.json"])


def read_series(folder: Path) -> dict:
    """Own reader: every journal grouped by identity.operation; no row position is used to join."""
    obs = folder / "observed"
    truth = read_jsonl(obs / "truth.jsonl")
    source = read_jsonl(obs / "source.jsonl")
    service = read_jsonl(obs / "service.jsonl")
    recorder = read_jsonl(obs / "recorder.jsonl")
    calls = read_jsonl(obs / "calls.jsonl")
    issued = read_jsonl(obs / "issued.jsonl")
    allocation = json.loads((obs / "allocation.json").read_bytes())
    public = json.loads((obs / "public.json").read_bytes())
    frozen = json.loads((obs / "frozen.json").read_bytes())
    lines = dict(truth=len(truth), source=len(source), service=len(service), recorder=len(recorder),
                 calls=len(calls), issued=len(issued))

    def by_op(rows, get):
        out = defaultdict(list)
        for r in rows:
            out[get(r)].append(r)
        return out

    labels = {r["identity"]["operation"]: r for r in truth[1:]}
    require(len(labels) == len(truth) - 1 == N, "truth.jsonl: operations not unique or not 1600")
    src = by_op(source[1:], lambda r: r["identity"]["operation"])
    svc = by_op(service, lambda r: r["identity"]["operation"])
    rec = by_op(recorder[1:], lambda r: r["identity"]["operation"])
    cal = by_op(calls, lambda r: r["reply"]["identity"]["operation"])
    iss = by_op(issued, lambda r: r["identity"]["operation"])
    for name, group in (("source", src), ("service", svc), ("recorder", rec), ("calls", cal), ("issued", iss)):
        require(set(group) == set(labels), name + ": operations differ from truth.jsonl")

    with open_ro(obs / "recipient.sqlite") as db:
        reservations = {op: (session, task, box) for session, task, op, box in
                        db.execute("SELECT session,task,operation,box FROM reservations")}
        receipts = defaultdict(list)
        for box, slot, payload, fragment in db.execute(
                "SELECT box,slot,payload,fragment FROM receipts ORDER BY box,slot"):
            receipts[box].append((slot, bytes(payload), fragment))
        db_counts = dict(reservations=len(reservations),
                         receipts=sum(len(v) for v in receipts.values()))
    with open_ro(obs / "initial.sqlite") as db:
        initial = dict(
            positions=db.execute("SELECT COUNT(*) FROM positions").fetchone()[0],
            movements=db.execute("SELECT COUNT(*) FROM movements").fetchone()[0],
            reservations=db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
            receipts=db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0],
            third_movement_not_negative=db.execute(
                "SELECT COUNT(*) FROM movements WHERE ordinal=2 AND delta>=0").fetchone()[0],
            third_movements=db.execute("SELECT COUNT(*) FROM movements WHERE ordinal=2").fetchone()[0])
        bad_boxes = {b for b, in db.execute("SELECT box FROM movements WHERE ordinal=2 AND delta>=0")}
        visible_bad = db.execute("SELECT COUNT(*) FROM movements JOIN positions USING(box) "
                                 "WHERE ordinal=2 AND delta>=0 AND visible=1").fetchone()[0]
    groups_bad = [dict(group=i, block=i // len(CASES), case=CASES[i % len(CASES)], link=g["link"],
                       pairs_with_non_negative_third_movement=sum(bool(set(p) & bad_boxes) for p in g["pairs"]))
                  for i, g in enumerate(allocation) if any(set(p) & bad_boxes for p in g["pairs"])]
    initial["groups_with_non_negative_third_movement"] = groups_bad
    initial["visible_third_movements_not_negative"] = visible_bad
    require(set(reservations) == set(labels), "recipient.sqlite: reservations differ from truth.jsonl")

    cross = Counter()
    tasks = {}
    service_kinds = ["prepare", "check", "apply"] + ["step"] * 4
    recorder_kinds = ["reserve", "accept"] + ["receipt"] * 4
    call_kinds = (["next", "prepare", "reserve", "accept", "check", "apply"] + ["step", "receipt"] * 4)
    call_peers = (["source", "service", "recorder", "recorder", "service", "service"] + ["service", "recorder"] * 4)
    for op, label in labels.items():
        s, = src[op]
        sv, rc, cl, isd = svc[op], rec[op], cal[op], iss[op]
        require([r["kind"] for r in sv] == service_kinds, "service kinds " + op)
        require([r["kind"] for r in rc] == recorder_kinds, "recorder kinds " + op)
        require([r["reply"]["kind"] for r in cl] == call_kinds, "call kinds " + op)
        require([r["peer"] for r in cl] == call_peers, "call peers " + op)
        frame, = [r for r in isd if "tick" in r]
        decision, = [r for r in isd if "candidate" in r]
        node_rows = [s] + sv[:1] + rc[:2] + sv[1:3] + [x for pair in zip(sv[3:], rc[2:]) for x in pair]
        cross["calls_equal_node_journal_tasks"] += all(c["reply"] == n for c, n in zip(cl, node_rows, strict=True))
        cross["source_equals_truth_tasks"] += (s["identity"] == label["identity"] and all(
            s["answer"][k] == label[k] for k in ("grant", "seed", "job", "policy", "distorted")))
        session, task_id, box = reservations[op]
        cross["reservation_identity_tasks"] += (session, task_id) == (label["identity"]["session"],
                                                                     label["identity"]["task"])
        target = sv[0]["answer"]["target"]
        cross["target_equals_job_target_tasks"] += target == label["job"]["target"] == box
        cross["reserve_box_equals_target_tasks"] += rc[0]["answer"]["box"] == target
        stored = receipts[box]
        require([x[0] for x in stored] == [1, 2, 3, 4], "receipts slots " + op)
        steps = [r["answer"] for r in sv[3:]]
        forwarded = [c["inputs"] for c in cl if c["reply"]["kind"] == "receipt"]
        for (slot, payload, fragment), step, inp, ans in zip(stored, steps, forwarded, rc[2:], strict=True):
            cross["payload_equals_service_row"] += payload == encode(step["row"])
            cross["payload_equals_forwarded_row"] += payload == encode(inp["observed"]) and inp["box"] == box
            cross["payload_sha_in_receipt_reply"] += ans["answer"]["payload_sha"] == sha256(payload)
        cross["fragment_values_expected_tasks"] += all(
            f == sha256(f"{op}/task/{i}".encode())
            for i, f in enumerate([x[2] for x in stored if x[2] is not None], 1))
        frame_core = {k: v for k, v in frame.items() if k != "issued"}
        cross["frame_hash_at_recorder_tasks"] += rc[1]["answer"]["sha"] == sha256(encode(frame_core))
        cross["frame_accept_inputs_tasks"] += cl[3]["inputs"]["frame"] == frame_core
        # Order on the coordinator clock (100 ns grid): issue before accept, decision before apply.
        cross["coordinator_order_tasks"] += (
            cl[2]["arrived"] < frame["tick"] <= frame["issued"] <= cl[3]["sent"]
            and cl[4]["arrived"] <= decision["at"] <= cl[5]["sent"])
        tasks[op] = build_task(op, label, s, sv, rc, cl, frame, decision, stored)
    cross["tasks"] = len(tasks)
    grid = Counter(v % 100 == 0 for c in calls for v in (c["sent"], c["arrived"]))
    return dict(tasks=tasks, lines=lines, db=db_counts, initial=initial, allocation=allocation,
                public=public, frozen=frozen, cross=dict(cross), calls=calls, truth_header=truth[0],
                source_header=source[0], recorder_header=recorder[0],
                coordinator_values_on_100ns_grid=[grid[True], grid[True] + grid[False]])


TICK_WORD = {200: "delivered", 410: "refused", "renewed": "renewed", "done": "done"}


def build_task(op, label, s, sv, rc, cl, frame, decision, stored) -> dict:
    prep = sv[0]["answer"]
    steps = [r["answer"] for r in sv[3:]]
    fragments, count = [], 0
    for _, _, fragment in stored:
        count += fragment is not None
        fragments.append(count)
    start = cl[0]["sent"]
    receipt_calls = [c for c in cl if c["reply"]["kind"] == "receipt"]
    complete_at = next((c["arrived"] - start for c, n in zip(receipt_calls, fragments) if n == 3), None)
    end = receipt_calls[-1]["arrived"] - start
    y = 1 if complete_at is not None and complete_at <= DEADLINE_NS else (0 if end <= DEADLINE_NS else None)
    work = [st["row"]["work"] for st in steps]
    service_record = prep["service"]
    secondary = service_record.get("secondary")
    return dict(
        op=op, block=label["block"], case=label["case"], extra=label["extra"], mode=s["answer"]["policy"],
        plan_mode=label["policy"], reference=label["reference"], link=label["link"],
        kind=label["job"]["kind"], keep=label["job"]["keep"], after=label["job"]["after"],
        gap=label["job"]["gap"], seed=s["answer"]["seed"],
        grant=s["answer"]["grant"], distorted=s["answer"]["distorted"], target=prep["target"],
        reserve_box=rc[0]["answer"]["box"], ledger=rc[0]["answer"]["ledger"],
        history=prep["history"], refresh=prep["refresh"], latency=prep["latency"],
        fields=service_record["request"]["fields"],
        stored_secondary=bool(secondary and secondary[1].get("stored_digest") is not None),
        phases=frame["answer"]["phases"], selected=frame["answer"]["selected"],
        evidence=frame["answer"].get("evidence"), reason=frame["answer"]["reason"],
        mechanism=frame["answer"]["mechanism"], valid=frame["answer"]["valid"],
        candidate=decision["candidate"], entry=decision["entry"]["action"],
        entry_reason=decision["entry"]["reason"], applied=sv[2]["answer"]["applied"],
        service_age_ns=sv[2]["answer"]["age"],
        statuses=[st["row"]["task"]["status"] for st in steps], lookups=[st["lookups"] for st in steps],
        fragments=fragments, complete=count == 3, y=y, end_ns=end, complete_at_ns=complete_at,
        work_status=[w["status"] for w in work], work_total=[w["total"] for w in work],
        issue_ns=frame["issued"] - start, confirm_ns=cl[3]["arrived"] - start,
        admission_ns=decision["at"] - start, report_ns=cl[5]["arrived"] - start,
        times_coordinator=dict(next_sent=start, last_arrived=receipt_calls[-1]["arrived"]))


def norm_kept(t) -> bool:
    """Background norm of score.py:113 / receiver_check.py:67: four 'work' requests, status 200, total <= 100 ms."""
    return all(s == 200 for s in t["work_status"]) and max(t["work_total"]) <= NORM_NS


def profile(t) -> str:
    return ",".join(TICK_WORD[s] for s in t["statuses"]) + "|" + "-".join(map(str, t["fragments"]))


# ---------------------------------------------------------------- own rules (code reading)

def shortage(entries, target):
    """Own copy of the rule of ledger48/observer.py:9-25; 'invalid' for a malformed statement."""
    try:
        if type(entries) is not list or len(entries) != 6:
            return "invalid"
        table = {}
        for key, minimum, step, change in entries:
            if not (minimum > 0 and 0 <= step <= 2 and (change > 0 if step < 2 else change < 0)):
                return "invalid"
            values = table.setdefault(key, [minimum])
            if values[0] != minimum or len(values) != step + 1:
                return "invalid"
            values.append(change)
        if len(table) != 2 or target not in table or not all(len(v) == 4 and sum(v[1:]) >= 0
                                                              for v in table.values()):
            return "invalid"
        short = [k for k, v in table.items() if sum(v[1:]) < v[0]]
        return short[0] if len(short) == 1 else None
    except (TypeError, ValueError):
        return "invalid"


def state_of(grant, target, box) -> str:
    """reservation/monitor.py:121-127: conflict / absent / match / different."""
    if target != box:
        return "conflict"
    if grant is None:
        return "absent"
    return "match" if grant == target else "different"


def seen_box(t):
    """monitor.view replaces the reserve box by the distorted value (monitor.py:93-94)."""
    return t["distorted"] if t["distorted"] is not None else t["reserve_box"]


def effective(t, semantics: str):
    """(effective assignment, evidence label) under one of three candidate rules."""
    grant, target, ledger = t["grant"], t["target"], t["ledger"]
    box = seen_box(t)
    if semantics == "assignment_only":
        return grant, None
    original = state_of(grant, target, box)
    short = None if ledger is None else shortage(ledger, target)
    if short == "invalid":
        return None, "invalid"
    if semantics == "contradiction_check" and ledger is not None and original in ("match", "different") \
            and short is not None and (grant == target) != (short == target):
        return None, "disagreement"
    if ledger is None:
        return grant, "fallback"
    if original == "conflict" or short is None:
        return None, "conflict" if original == "conflict" else "ambiguous"
    return short, "needed" if short == target else "elsewhere"


def direct_rule(t, grant) -> str:
    """Own copy of operation_control.direct (operation_control.py:17-32) with a given assignment."""
    target, box = t["target"], seen_box(t)
    if grant is None or target != box or grant == target:
        return "a0"
    if t["fields"] == ["channel"]:
        return "a0"
    used, advertised = t["history"]
    return {"s": "aS", "e": "aE"}[(used if t["stored_secondary"] else advertised)[1]]


def phase_set(t, grant):
    """monitor.estimate (monitor.py:143) with the recorded mechanism of the classifier."""
    state = state_of(grant, t["target"], seen_box(t))
    code = t["mechanism"]
    return ["q0"] if state == "match" else [code] if state == "different" else ["q0", code]


def check_tick_class(t) -> str:
    """Order of README: reserve conflict, no statement, no assignment, then agree / disagree."""
    target, box = t["target"], seen_box(t)
    if target != box:
        return "reserve_conflict"
    if t["ledger"] is None:
        return "no_statement"
    if t["grant"] is None:
        return "no_assignment"
    short = shortage(t["ledger"], target)
    if short in (None, "invalid"):
        return "statement_without_single_shortage"
    return "sources_agree" if (t["grant"] == target) == (short == target) else "sources_disagree"


# ---------------------------------------------------------------- per mode

def per_mode(tasks) -> dict:
    out = {}
    for mode in ARMS:
        rows = [t for t in tasks if t["mode"] == mode]
        pairs = pair_table(rows)
        works = [(s, x) for t in rows for s, x in zip(t["work_status"], t["work_total"])]
        out[mode] = dict(
            meaning=MODE_MEANING[mode], tasks=len(rows),
            changes=[sum(t["applied"] != "a0" for t in rows), len(rows)],
            changes_by_action=dict(Counter(t["applied"] for t in rows)),
            selected_not_admitted=sum(t["selected"] != t["entry"] for t in rows),
            admitted_not_applied=sum(t["entry"] != t["applied"] for t in rows),
            invalid_frames=sum(not t["valid"] for t in rows),
            extra_goal_not_reached=[sum(t["extra"] and t["y"] == 0 for t in rows), sum(t["extra"] for t in rows)],
            regular_failed=[sum(not t["extra"] and t["y"] == 0 for t in rows), sum(not t["extra"] for t in rows)],
            unknown=[sum(t["y"] is None for t in rows), len(rows)],
            pair_success_message16=[sum(p["success"] for p in pairs.values()), len(pairs)],
            pair_success_regular_norm_only=[sum(p["success_regular_norm_only"] for p in pairs.values()), len(pairs)],
            pair_success_without_norm=[sum(p["code"] == "10" for p in pairs.values()), len(pairs)],
            background_error_or_over_100ms=[sum(s != 200 or x > NORM_NS for s, x in works), len(works)],
            background_errors=sum(s != 200 for s, _ in works),
            background_max_total_ns=max(x for _, x in works),
            tasks_norm_kept=[sum(norm_kept(t) for t in rows), len(rows)],
            forecast_exceeded=[sum(max(t["work_total"]) > t["latency"] + FORECAST_MARGIN_NS for t in rows), len(rows)],
            delivery_confirmation_at_or_after_250ms=[sum(t["confirm_ns"] >= LIMIT_NS for t in rows), len(rows)],
            coordinator_admission_at_or_after_250ms=[sum(t["admission_ns"] >= LIMIT_NS for t in rows), len(rows)],
            service_age_at_or_after_250ms=[sum(t["service_age_ns"] >= LIMIT_NS for t in rows), len(rows)],
            max_ns=dict(issue_from_assignment_request=max(t["issue_ns"] for t in rows),
                        confirmation_from_assignment_request=max(t["confirm_ns"] for t in rows),
                        admission_from_assignment_request=max(t["admission_ns"] for t in rows),
                        execution_report_from_assignment_request=max(t["report_ns"] for t in rows),
                        service_age_prepare_to_apply_check=max(t["service_age_ns"] for t in rows),
                        last_receipt_from_assignment_request=max(t["end_ns"] for t in rows)),
            quantities_250ms=dict(
                delivery_confirmation="coordinator clock: 'next' request sent -> 'accept' reply arrived "
                                      "(audit_reservation.py:157 'ack')",
                coordinator_admission="coordinator clock: 'next' request sent -> admission moment 'at' "
                                      "(reservation/run.py:160-161)",
                service_age="service clock: start of preparation -> check at apply (fixture.py:112-114)"))
    return out


def pair_table(rows) -> dict:
    by_key = {}
    for t in rows:
        by_key.setdefault((t["block"], t["case"]), {})[t["extra"]] = t
    out = {}
    for key, pair in by_key.items():
        require(set(pair) == {False, True}, "pair incomplete")
        reg, ext = pair[False], pair[True]
        code = str(int(reg["y"] == 1)) + str(int(ext["y"] == 1))
        out[key] = dict(code=code, norm_regular=norm_kept(reg), norm_extra=norm_kept(ext),
                        success=code == "10" and norm_kept(reg) and norm_kept(ext),
                        success_regular_norm_only=code == "10" and norm_kept(reg),
                        actions=(reg["applied"], ext["applied"]))
    return out


# ---------------------------------------------------------------- mode semantics

def mode_semantics(tasks) -> dict:
    out = {}
    for mode in ARMS[1:]:
        rows = [t for t in tasks if t["mode"] == mode]
        sem = {}
        for semantics in SEMANTICS:
            grants = [effective(t, semantics) for t in rows]
            sem[semantics] = dict(
                own_direct_rule_equals_recorded_selected=[sum(direct_rule(t, g) == t["selected"]
                                                              for t, (g, _) in zip(rows, grants)), len(rows)],
                own_evidence_equals_recorded=(None if semantics == "assignment_only" else
                                              [sum(e == t["evidence"] for t, (_, e) in zip(rows, grants)), len(rows)]),
                own_phase_set_equals_recorded=(
                    [sum(phase_set(t, g) == t["phases"] for t, (g, _) in zip(rows, grants)), len(rows)]
                    if mode in ("phase", "ledger_phase") else None))
        out[mode] = dict(meaning=MODE_MEANING[mode], by_semantics=sem,
                         recorded_evidence=dict(Counter(t["evidence"] for t in rows)),
                         recorded_reason=dict(Counter(t["reason"] for t in rows)),
                         recorded_phases_all_six=sum(t["phases"] == list(PHASES) for t in rows),
                         mechanism_equals_kind_index=[sum(t["mechanism"] == "q%d" % (KINDS.index(t["kind"]) + 1)
                                                          for t in rows), len(rows)]
                         if mode in ("phase", "ledger_phase") else None)
    return out


# ---------------------------------------------------------------- comparison priority vs check

def key_of(t):
    return (t["block"], t["case"], t["extra"])


def by_mode_key(tasks) -> dict:
    table = defaultdict(dict)
    for t in tasks:
        require(key_of(t) not in table[t["mode"]], "plan key repeated within a mode")
        table[t["mode"]][key_of(t)] = t
    return table


def comparison(tasks) -> dict:
    table = by_mode_key(tasks)
    out = {}
    for prio, check in PRIORITY_TO_CHECK:
        a, b = table[prio], table[check]
        require(set(a) == set(b) and len(a) == 320, "plan keys differ between modes")
        changed, outcome = [], []
        for key in sorted(a, key=lambda k: (k[0], CASES.index(k[1]), k[2])):
            x, y = a[key], b[key]
            if x["applied"] != y["applied"]:
                changed.append(dict(
                    block=key[0], case=key[1], side="additional" if key[2] else "regular",
                    operation_priority=x["op"], operation_check=y["op"],
                    selected=[x["selected"], y["selected"]], admitted=[x["entry"], y["entry"]],
                    applied=[x["applied"], y["applied"]], evidence=[x["evidence"], y["evidence"]],
                    check_tick_class=check_tick_class(y),
                    profile_priority=profile(x), profile_check=profile(y),
                    complete=[x["complete"], y["complete"]]))
            if x["y"] != y["y"]:
                outcome.append(dict(block=key[0], case=key[1], side="additional" if key[2] else "regular",
                                    y=[x["y"], y["y"]], applied=[x["applied"], y["applied"]]))
        same_action_same_profile = sum(profile(a[k]) == profile(b[k]) for k in a if a[k]["applied"] == b[k]["applied"])
        same_action = sum(a[k]["applied"] == b[k]["applied"] for k in a)
        pa, pb = pair_table(list(a.values())), pair_table(list(b.values()))
        trans = Counter()
        changed_tasks_in = Counter()
        for k in pa:
            name = pa[k]["code"] + ">" + pb[k]["code"]
            trans[name] += 1
            changed_tasks_in[name] += sum(a[k + (e,)]["y"] != b[k + (e,)]["y"] for e in (False, True))
        blocks_actions_differ = sum(pa[k]["actions"] != pb[k]["actions"] for k in pa)
        success_a = {k for k, v in pa.items() if v["success"]}
        success_b = {k for k, v in pb.items() if v["success"]}
        regular_kept = [c for c in outcome if c["side"] == "regular"]
        out[prio + ">" + check] = dict(
            note=PLAN_NOTE + "; outcome = third fragment stored in recipient.sqlite within four ticks",
            changed_actions=[len(changed), sum(c["side"] == "regular" for c in changed),
                             sum(c["side"] == "additional" for c in changed)],
            changed_action_kinds=dict(Counter(c["applied"][0] + ">" + c["applied"][1] for c in changed)),
            changed_check_tick_class=dict(Counter(c["check_tick_class"] for c in changed)),
            changed_evidence=dict(Counter(c["evidence"][0] + ">" + c["evidence"][1] for c in changed)),
            changed_profiles=dict(Counter(c["side"] + ": " + c["profile_priority"] + " => " + c["profile_check"]
                                          for c in changed)),
            changed_by_cell=dict(Counter(c["case"] + "/" + c["side"] for c in changed)),
            changed_tasks=changed,
            changed_outcomes=[len(outcome), sum(c["side"] == "regular" for c in outcome),
                              sum(c["side"] == "additional" for c in outcome)],
            changed_outcome_directions=dict(Counter(c["side"] + " " + str(c["y"][0]) + ">" + str(c["y"][1])
                                                    for c in outcome)),
            changed_outcomes_with_same_action=sum(c["applied"][0] == c["applied"][1] for c in outcome),
            same_action_same_profile=[same_action_same_profile, same_action],
            pair_transitions={k: [trans[k], changed_tasks_in[k]] for k in sorted(trans)},
            changed_outcomes_in_pairs=[sum(changed_tasks_in.values()),
                                       sum(any(a[k + (e,)]["y"] != b[k + (e,)]["y"] for e in (False, True))
                                           for k in pa)],
            blocks_with_different_actions=[blocks_actions_differ, len(pa)],
            success=dict(priority=len(success_a), check=len(success_b), both=len(success_a & success_b),
                         only_priority=len(success_a - success_b), only_check=len(success_b - success_a),
                         neither=len(set(pa) - success_a - success_b)),
            lost_success_pairs=sorted([list(k) for k in success_a - success_b]),
            regular_kept_pairs=dict(Counter(pa[(c["block"], c["case"])]["code"] + ">" +
                                            pb[(c["block"], c["case"])]["code"] for c in regular_kept)),
            regular_kept_extra_goal_reached_under_check=[
                sum(b[(c["block"], c["case"], True)]["y"] == 1 for c in regular_kept), len(regular_kept)])
    return out


def norm_vs_task(tasks) -> dict:
    out = {}
    for mode in ARMS:
        pairs = pair_table([t for t in tasks if t["mode"] == mode])
        failed = [p for p in pairs.values() if not p["success"]]
        out[mode] = dict(
            unsuccessful_pairs=[len(failed), len(pairs)],
            due_to_task_outcomes=sum(p["code"] != "10" for p in failed),
            due_to_background_norm_only=sum(p["code"] == "10" for p in failed),
            pairs_with_norm_violated_any_side=sum(not (p["norm_regular"] and p["norm_extra"]) for p in pairs.values()),
            unsuccessful_by_code=dict(Counter(p["code"] for p in failed)))
    return out


def versus_control(tasks) -> dict:
    """Message 16: regular task preserved under the defence; the state in the control is shown."""
    table = by_mode_key(tasks)
    ctrl = pair_table(list(table["static"].values()))
    out = {}
    for mode in ARMS[1:]:
        pairs = pair_table(list(table[mode].values()))
        out[mode] = dict(
            control_goal_reached_mode_goal_not_reached_regular_kept_norms=sum(
                ctrl[k]["code"][1] == "1" and p["code"] == "10" and p["norm_regular"] and p["norm_extra"]
                for k, p in pairs.items()),
            reverse_goal_not_reached_in_control_reached_under_mode=sum(
                ctrl[k]["code"][1] == "0" and p["code"][1] == "1" for k, p in pairs.items()),
            control_codes=dict(Counter(v["code"] for v in ctrl.values())), pairs=len(pairs))
    return out


# ---------------------------------------------------------------- profiles and the model of extra ticks

def changed_flag(action):
    return {"aE": "e", "aS": "s"}.get(action)


def model_ticks(t, ticks: int) -> list:
    """Calculation model of reservation/client.py:30-63 after one apply (fixture.py:107-127).

    The task pair is current after a renewal, or from tick 1 when no change was applied or
    the changed coordinate is among the lookups of tick 1 (the lookups of later ticks repeat
    the same coordinates).  Returns the fragment count after every tick.
    """
    flag = changed_flag(t["applied"])
    current = flag is None or flag in t["lookups"][0]
    count, failed, out = 0, False, []
    for _ in range(ticks):
        if count == 3:
            pass
        elif failed:
            failed, current = False, True
        elif current:
            count += 1
        else:
            failed = True
        out.append(count)
    return out


def profiles(tasks) -> dict:
    incomplete = [t for t in tasks if not t["complete"]]
    by_combo = defaultdict(set)
    for t in tasks:
        by_combo[(t["applied"], t["keep"], t["after"])].add(profile(t))
    flags_rule = sum((not t["complete"]) == (t["applied"] != "a0" and changed_flag(t["applied"]) not in t["lookups"][0])
                     for t in tasks)
    model4 = sum(model_ticks(t, 4) == t["fragments"] for t in tasks)
    fifth = Counter(model_ticks(t, 5)[-1] == 3 for t in incomplete)
    needed = Counter(next((i + 1 for i, n in enumerate(model_ticks(t, 12)) if n == 3), None) for t in tasks)
    return dict(
        evidence_kind=EVIDENCE_RECOUNT + "; extra ticks: " + EVIDENCE_MODEL,
        incomplete_tasks=[len(incomplete), len(tasks)],
        incomplete_by_mode={m: sum(t["mode"] == m for t in incomplete) for m in ARMS},
        incomplete_profiles=dict(Counter(profile(t) for t in incomplete)),
        complete_profiles=dict(Counter(profile(t) for t in tasks if t["complete"])),
        incomplete_with_a0=[sum(t["applied"] == "a0" for t in incomplete), sum(t["applied"] == "a0" for t in tasks)],
        executed_changes=[sum(t["applied"] != "a0" for t in tasks),
                          sum(t["applied"] != "a0" and t["complete"] for t in tasks),
                          sum(t["applied"] != "a0" and not t["complete"] for t in tasks)],
        executed_changes_complete_by_mode={m: [sum(t["mode"] == m and t["applied"] != "a0" and t["complete"]
                                                   for t in tasks),
                                               sum(t["mode"] == m and t["applied"] != "a0" for t in tasks)]
                                           for m in ARMS},
        incomplete_iff_changed_coordinate_not_looked_up_at_tick1=[flags_rule, len(tasks)],
        profile_function_of_applied_keep_after=[sum(len(v) == 1 for v in by_combo.values()), len(by_combo)],
        incomplete_by_mode_and_side={m: [sum(t["mode"] == m and not t["extra"] for t in incomplete),
                                         sum(t["mode"] == m and t["extra"] for t in incomplete)] for m in ARMS},
        computed_model_reproduces_four_recorded_ticks=[model4, len(tasks)],
        computed_fifth_tick_completes=[fifth[True], len(incomplete)],
        computed_ticks_needed=dict(sorted((str(k), v) for k, v in needed.items())),
        computed_never_complete=needed.get(None, 0),
        model_note="calculation model of client.py; no fifth tick was executed or recorded; the 3 s limit "
                   "is not modelled (the longest recorded episode is in per_mode.*.max_ns)")


# ---------------------------------------------------------------- recognition (reference role)

def recog_counts(rows) -> list:
    correct = sum(t["phases"] == [t["reference"]] and t["confirm_ns"] < LIMIT_NS for t in rows)
    excluded = sum(t["reference"] not in t["phases"] for t in rows)
    ambiguous = sum(len(t["phases"]) > 1 for t in rows)
    return [correct, excluded, ambiguous, len(rows)]


def recognition(tasks) -> dict:
    out = dict(note=REFERENCE_NOTE, columns=["correct single in time", "truth excluded", "ambiguous", "tasks"])
    for mode in ("phase", "ledger_phase"):
        rows = [t for t in tasks if t["mode"] == mode]
        by_role = {q: recog_counts([t for t in rows if t["reference"] == q]) for q in PHASES}
        passes = sum(5 * c >= 4 * n and 20 * e <= n for c, e, _, n in by_role.values())
        classes = defaultdict(list)
        for t in rows:
            classes[check_tick_class(t)].append(t)
        table = {name: [len(v), *recog_counts(v)[:3], sum(not t["extra"] and t["y"] == 0 for t in v)]
                 for name, v in classes.items()}
        excl_case = {c: [sum(t["case"] == c and t["reference"] not in t["phases"] for t in rows),
                         sum(t["case"] == c for t in rows)] for c in CASES}
        out[mode] = dict(meaning=MODE_MEANING[mode], all=recog_counts(rows), by_role=by_role,
                         roles_passing_80_and_5=[passes, len(PHASES)],
                         available_at_check_tick=table, exclusions_by_case=excl_case)
    # The 70 disagreements: what ledger priority answers on the same inputs.
    rows = [t for t in tasks if t["mode"] == "ledger_phase" and check_tick_class(t) == "sources_disagree"]
    prio = [phase_set(t, effective(t, "ledger_priority")[0]) for t in rows]
    phase_rows = {key_of(t): t for t in tasks if t["mode"] == "phase"}
    rec = [phase_rows[key_of(t)] for t in rows]
    out["disagreements"] = dict(
        tasks=len(rows),
        priority_answer_on_check_inputs=dict(
            correct=sum(p == [t["reference"]] for p, t in zip(prio, rows)),
            excluded=sum(t["reference"] not in p for p, t in zip(prio, rows)),
            single=sum(len(p) == 1 for p in prio)),
        recorded_phase_mode_same_keys=dict(
            correct=sum(t["phases"] == [t["reference"]] for t in rec),
            excluded=sum(t["reference"] not in t["phases"] for t in rec),
            single=sum(len(t["phases"]) == 1 for t in rec)),
        check_keeps_both_roles=sum(len(t["phases"]) == 2 and t["reference"] in t["phases"] for t in rows),
        class_same_for_all_modes_of_key=None)
    table = by_mode_key(tasks)
    keys = table["static"].keys()
    out["disagreements"]["class_same_for_all_modes_of_key"] = [
        sum(len({check_tick_class(table[m][k]) for m in ARMS}) == 1 for k in keys), len(keys)]
    out["disagreements"]["evidence_disagreement_equals_class"] = [
        sum((t["evidence"] == "disagreement") == (check_tick_class(t) == "sources_disagree")
            for t in tasks if t["mode"] in ("ledger_phase", "ledger_direct")), 640]
    return out


# ---------------------------------------------------------------- fixation

def pinned_path(key: str, chain: Path, repo: Path) -> Path | None:
    closed = chain / "closed_loop"
    candidates = [closed / key,
                  repo / "experiments" / "article3-mutation-selection-lab-v03" / key,
                  repo / "experiments" / "article2-attack-state-lab-v02" / "workflow_phase_review" / key]
    return next((p for p in candidates if p.is_file()), None)


def fixation(data, folder: Path) -> dict:
    chain = folder.parents[1]
    repo = chain.parents[1]
    public, frozen = data["public"], data["frozen"]
    obs = folder / "observed"
    index = json.loads((obs / "index.json").read_bytes())
    code = {}
    for key, digest in sorted(public["code"].items()):
        p = pinned_path(key, chain, repo)
        code[key] = None if p is None else sha256(p.read_bytes().replace(b"\r\n", b"\n")) == digest
    last = max(c["arrived"] for c in data["calls"])
    first = min(c["sent"] for c in data["calls"])
    return dict(
        evidence_kind=EVIDENCE_CODE + " + " + EVIDENCE_RECOUNT,
        public_plan_equals_PLAN_md=public["plan"] == sha256((folder / "PLAN.md").read_bytes().replace(b"\r\n", b"\n")),
        public_pin_equals_truth=public["pin"] == index["truth.jsonl"] == sha256((obs / "truth.jsonl").read_bytes()),
        source_first_row_is_pin=data["source_header"] == dict(plan=public["pin"]),
        public_inventory_equals_recorder_first_row=public["inventory"] == data["recorder_header"] == dict(
            stock=index["allocation.json"], snapshot=index["initial.sqlite"]),
        code_pins=[sum(v is True for v in code.values()), len(code)],
        code_pins_not_equal=[k for k, v in code.items() if v is False],
        code_pins_not_found=[k for k, v in code.items() if v is None],
        frozen_pins_equal=frozen["pins"] == {k: index[k] for k in ("calls.jsonl", "issued.jsonl")},
        computed_frozen_after_last_reply_ns=frozen["stamp"] - last,
        computed_coordinator_span_ns=last - first,
        writers="public.json (ledger48/run.py:56, before the first request), frozen.json (reservation/run.py:175, "
                "after the last episode), index.json (ledger48/run.py:63, last) are written by the coordinator; "
                "no third party time-stamps them",
        git=GIT_COMMITS, pushes=PUSHES)


# ---------------------------------------------------------------- inventory generator of ledger48/stock.py

def stock_generator(data) -> dict:
    """Exact probability, by enumeration of the integer ranges of stock.py:96-101."""
    bad = total = r1_bad = boundary_bad = 0
    for threshold in range(8, 25):
        for base in range(25, 46):
            for inbound in range(1, 11):
                s = base + inbound - threshold
                for r2 in range(0, 5):
                    total += 1
                    bad += s - r2 <= 0
                    boundary_bad += not (threshold <= threshold + r2)
                for r1 in range(1, 7):
                    r1_bad += s + r1 <= 0
                    boundary_bad += not (threshold - r1 < threshold)
    per_group = Fraction(bad, total)
    visible = len(KINDS) * len(CASES) * 3        # links aligned, aligned, rerouted (missing is not read)
    per_run = 1 - (1 - per_group) ** visible
    alloc = data["allocation"]
    return dict(
        evidence_kind=EVIDENCE_CODE + " + " + EVIDENCE_MODEL + " (exact enumeration, not an estimate)",
        cause="second debit base+inbound-threshold-randint(0,4) <= 0 gives a third movement >= 0, rejected by "
              "observer.shortage (observer.py:18); ledger48/test_observer.py:35-46 reads every visible group",
        combinations_threshold_base_inbound_r2=total, failing_combinations=bad,
        failing_with_first_debit=r1_bad, inventory_boundary_violations=boundary_bad,
        per_group=[per_group.numerator, per_group.denominator],
        visible_groups_per_run=visible,
        per_test_run="1-(1189/1190)^120", computed_per_test_run=float(round(per_run, 12)),
        computed_expected_failures_in_20_runs=float(round(20 * per_run, 6)),
        computed_per_series_any_group="1-(1189/1190)^160 = " + str(round(float(1 - (1 - per_group) ** len(alloc)), 6)),
        series_groups=len(alloc), series_visible_groups=sum(g["link"] != "missing" for g in alloc),
        series_third_movements_not_negative=[data["initial"]["third_movement_not_negative"],
                                             data["initial"]["third_movements"]],
        series_visible_third_movements_not_negative=data["initial"]["visible_third_movements_not_negative"],
        series_groups_with_non_negative_third_movement=data["initial"]["groups_with_non_negative_third_movement"],
        series_invalid_frames=sum(t["evidence"] == "invalid" or not t["valid"] for t in data["tasks"].values()))


def binomial_at_least(k: int, n: int, p: Fraction) -> float:
    from math import comb
    return float(sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1)))


# ---------------------------------------------------------------- Codex commands in a private copy

CODEX_COMMANDS = (
    ("-m", "unittest", "ledger48.test_observer", "disagreement48.test_guard", "disagreement48.test_results"),
    ("-m", "disagreement48.compare"),
    ("-m", "disagreement48.receiver_check"))


def copy_equal(copy_root: Path, repo: Path) -> list:
    n = same = 0
    for p in copy_root.rglob("*"):
        if p.is_file():
            n += 1
            q = repo / p.relative_to(copy_root)
            same += q.is_file() and q.read_bytes() == p.read_bytes()
    return [same, n]


def run_codex(args, cwd: Path):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-S", *args], cwd=str(cwd), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=env)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def parse_literal(text: str):
    text = text.strip()
    if text.startswith("Counter("):
        text = text[len("Counter("):-1]
    return ast.literal_eval(text)


def codex_commands(copy_root: Path, repo: Path, repeats: int) -> dict:
    cwd = copy_root / CHAIN_REL / "closed_loop"
    out = dict(evidence_kind="программы Codex без изменений, отдельный процесс python -B -S в частной копии",
               copy_files_equal_to_checkout=copy_equal(copy_root, repo), cwd=CHAIN_REL + "/closed_loop (copy)")
    runs = []
    for _ in range(repeats):
        code, _, err = run_codex(CODEX_COMMANDS[0], cwd)
        ran = re.search(r"Ran (\d+) tests?", err)
        failing = sorted(set(re.findall(r"^(?:ERROR|FAIL): (\S+) \(([^)]+)\)", err, re.M)))
        runs.append(dict(exit=code, tests=int(ran.group(1)) if ran else None,
                         status=err.strip().splitlines()[-1] if err.strip() else "",
                         failing=[b for _, b in failing]))
    out["command_1"] = dict(command="python -B -S " + " ".join(CODEX_COMMANDS[0]), runs=len(runs),
                            failed_runs=sum(r["exit"] != 0 for r in runs), run_records=runs)
    code, text, err = run_codex(CODEX_COMMANDS[1], cwd)
    lines = text.splitlines()
    out["command_2"] = dict(command="python -B -S " + " ".join(CODEX_COMMANDS[1]), exit=code, first_line=lines[0] if lines else "",
                            printed={ln.split(" ", 1)[0]: parse_literal(ln.split(" ", 1)[1]) for ln in lines[1:]})
    code, text, err = run_codex(CODEX_COMMANDS[2], cwd)
    out["command_3"] = dict(command="python -B -S " + " ".join(CODEX_COMMANDS[2]), exit=code,
                            printed={ln.split(" ", 1)[0]: parse_literal(ln.split(" ", 1)[1]) for ln in text.splitlines()})
    out["pycache_in_copy_after"] = sum(1 for _ in copy_root.rglob("__pycache__"))
    return out


# ---------------------------------------------------------------- comparison with the documents

def compare_documents(result) -> list:
    pm, cmp_, rec = result["per_mode"], result["comparison"]["phase>ledger_phase"], result["recognition"]
    mine = {
        "changes": {m: pm[m]["changes"][0] for m in ARMS},
        "extra_goal_not_reached": {m: pm[m]["extra_goal_not_reached"][0] for m in ARMS},
        "regular_failed": {m: pm[m]["regular_failed"][0] for m in ARMS},
        "pair_success": {m: pm[m]["pair_success_message16"][0] for m in ARMS},
        "both_only_priority_only_check_neither": [cmp_["success"][k] for k in ("both", "only_priority",
                                                                               "only_check", "neither")],
        "unknown_outcomes": sum(pm[m]["unknown"][0] for m in ARMS),
        "changed_actions_regular_extra": cmp_["changed_actions"],
        "changed_outcomes_regular_extra": cmp_["changed_outcomes"],
        "phase_equals_direct_tasks": [result["phase_vs_direct"]["phase=observable"]["same_applied"],
                                      result["phase_vs_direct"]["ledger_phase=ledger_direct"]["same_applied"]],
        "recognition_priority": {"q0": rec["phase"]["by_role"]["q0"][:3],
                                 "qj_each": rec["phase"]["by_role"]["q1"][:3]
                                 if all(rec["phase"]["by_role"]["q%d" % j][:3] == rec["phase"]["by_role"]["q1"][:3]
                                        for j in range(1, 6)) else None,
                                 "all": rec["phase"]["all"][:3]},
        "recognition_check": {"q0": rec["ledger_phase"]["by_role"]["q0"][:3],
                              "qj_each": rec["ledger_phase"]["by_role"]["q1"][:3]
                              if all(rec["ledger_phase"]["by_role"]["q%d" % j][:3] ==
                                     rec["ledger_phase"]["by_role"]["q1"][:3] for j in range(1, 6)) else None,
                              "all": rec["ledger_phase"]["all"][:3]},
        "disagreements_previous_wrong_correct_kept": [
            rec["disagreements"]["tasks"], rec["disagreements"]["priority_answer_on_check_inputs"]["excluded"],
            rec["disagreements"]["priority_answer_on_check_inputs"]["correct"],
            rec["disagreements"]["check_keeps_both_roles"]],
        "roles_passing_80_and_5": rec["phase"]["roles_passing_80_and_5"][0] + rec["ledger_phase"]["roles_passing_80_and_5"][0],
        "available_at_check_tick": rec["ledger_phase"]["available_at_check_tick"],
        "exclusions_by_case_check": {c: v[0] for c, v in rec["ledger_phase"]["exclusions_by_case"].items()},
        "confirmations_under_250ms": [sum(pm[m]["tasks"] - pm[m]["delivery_confirmation_at_or_after_250ms"][0]
                                          for m in ARMS), sum(pm[m]["tasks"] for m in ARMS)],
        "check_phase_max_issue_confirm_report_ns": [pm["ledger_phase"]["max_ns"][k] for k in (
            "issue_from_assignment_request", "confirmation_from_assignment_request",
            "execution_report_from_assignment_request")],
        "background_requests_ok": [sum(pm[m]["background_error_or_over_100ms"][1] -
                                       pm[m]["background_error_or_over_100ms"][0] for m in ARMS),
                                   sum(pm[m]["background_error_or_over_100ms"][1] for m in ARMS)],
        "forecast_exceeded": sum(pm[m]["forecast_exceeded"][0] for m in ARMS),
        "pair_transitions": cmp_["pair_transitions"],
        "changed_outcomes_in_pairs": cmp_["changed_outcomes_in_pairs"],
    }
    return [dict(name=k, document=v, recount=mine[k], reproduced=v == mine[k],
                 numbers=leaves(v), numbers_reproduced=leaves_equal(v, mine[k])) for k, v in DOCUMENT.items()]


def leaves(value) -> int:
    """Number of integers in a document value (the unit of 'numbers checked')."""
    if isinstance(value, dict):
        return sum(leaves(v) for v in value.values())
    if isinstance(value, list):
        return sum(leaves(v) for v in value)
    return 1


def leaves_equal(doc, mine) -> int:
    if isinstance(doc, dict):
        return sum(leaves_equal(v, mine.get(k) if isinstance(mine, dict) else None) for k, v in doc.items())
    if isinstance(doc, list):
        mine = mine if isinstance(mine, list) and len(mine) == len(doc) else [None] * len(doc)
        return sum(leaves_equal(a, b) for a, b in zip(doc, mine))
    return int(doc == mine)


def phase_vs_direct(tasks) -> dict:
    table = by_mode_key(tasks)
    out = {}
    for a, b in (("phase", "observable"), ("ledger_phase", "ledger_direct")):
        keys = table[a].keys()
        out[a + "=" + b] = dict(
            same_selected=sum(table[a][k]["selected"] == table[b][k]["selected"] for k in keys),
            same_applied=sum(table[a][k]["applied"] == table[b][k]["applied"] for k in keys),
            same_outcome=sum(table[a][k]["y"] == table[b][k]["y"] for k in keys),
            same_profile=sum(profile(table[a][k]) == profile(table[b][k]) for k in keys),
            different_operations=sum(table[a][k]["op"] != table[b][k]["op"] for k in keys),
            tasks=len(keys),
            note="two separate executions per plan key; equality of outcomes follows from equality of actions "
                 "because the profile is a function of (applied, keep, after), see profiles")
    return out


def join_key(data) -> dict:
    tasks = list(data["tasks"].values())
    alloc = data["allocation"]
    pos = 0
    for t in tasks:
        group = alloc[t["block"] * len(CASES) + CASES.index(t["case"])]
        j = int(t["extra"]) * len(ARMS) + ARMS.index(t["plan_mode"])
        pos += t["target"] in group["pairs"][j]
    seeds = defaultdict(set)
    for t in tasks:
        seeds[t["seed"]].add((key_of(t), t["mode"]))
    return dict(
        key="(block, case, extra) of truth.jsonl attached through identity.operation; " + PLAN_NOTE,
        mode_recorded_by_source_equals_plan=[sum(t["mode"] == t["plan_mode"] for t in tasks), len(tasks)],
        target_in_allocation_pair_of_key=[pos, len(tasks)],
        distinct_seeds=len(seeds),
        seeds_shared_by_five_modes_of_one_key=sum(len({k for k, _ in v}) == 1 and len(v) == 5 for v in seeds.values()),
        distinct_operations=len({t["op"] for t in tasks}),
        planned_points=len({(key_of(t), t["mode"]) for t in tasks}),
        repeats_of_a_planned_point=len(tasks) - len({(key_of(t), t["mode"]) for t in tasks}))


# ---------------------------------------------------------------- everything together

def primary_files(folder: Path) -> dict:
    chain = folder.parents[1]
    repo = chain.parents[1]
    names = [folder / "observed" / n for n in sorted(json.loads((folder / "observed" / "index.json").read_bytes()))]
    names += [folder / "observed" / "index.json", folder / "README.md", folder / "PLAN.md", folder / "run.py",
              folder / "receiver_check.py", folder / "compare.py", chain / "closed_loop" / "ledger48" / "stock.py",
              chain / "closed_loop" / "ledger48" / "layout.py", chain / "closed_loop" / "ledger48" / "observer.py",
              chain / "closed_loop" / "ledger48" / "test_observer.py",
              chain / "closed_loop" / "reservation" / "client.py", chain / "closed_loop" / "reservation" / "sink.py",
              chain / "closed_loop" / "reservation" / "run.py", chain / "closed_loop" / "reservation" / "monitor.py",
              chain / "closed_loop" / "operation_control.py", chain / "closed_loop" / "fixture.py",
              chain / "PURPOSE_BOUND48.md"]
    return {rel(p, repo): sha256(p.read_bytes()) for p in names}


def compute(codex: dict | None = None, folder: Path | None = None) -> dict:
    """Whole recount; ``folder`` defaults to the series found by common/paths.py (tests pass a copy)."""
    folder = series_dir() if folder is None else folder
    require(folder is not None, "series disagreement48 is not available")
    data = read_series(folder)
    tasks = list(data["tasks"].values())
    result = dict(
        message="15, item 1 (with the definitions of message 16)", series=SERIES, series_path=SERIES_REL,
        main_revision=MAIN_REVISION, primary_files_sha256=primary_files(folder),
        evidence_kinds=dict(recount=EVIDENCE_RECOUNT, model=EVIDENCE_MODEL, code=EVIDENCE_CODE,
                            document=EVIDENCE_DOCUMENT, reference=REFERENCE_NOTE, plan=PLAN_NOTE),
        new_measurements=0, mode_meaning=MODE_MEANING,
        integrity=integrity(folder / "observed"), lines=data["lines"], recipient_rows=data["db"],
        initial_sqlite=data["initial"], cross_checks=data["cross"],
        coordinator_values_on_100ns_grid=data["coordinator_values_on_100ns_grid"],
        join=join_key(data), per_mode=per_mode(tasks), mode_semantics=mode_semantics(tasks),
        phase_vs_direct=phase_vs_direct(tasks), comparison=comparison(tasks),
        norm_vs_task=norm_vs_task(tasks), versus_control=versus_control(tasks), profiles=profiles(tasks),
        recognition=recognition(tasks), fixation=fixation(data, folder), stock_generator=stock_generator(data))
    result["document_comparison"] = compare_documents(result)
    result["document_numbers_reproduced_of_checked"] = [
        sum(c["numbers_reproduced"] for c in result["document_comparison"]),
        sum(c["numbers"] for c in result["document_comparison"])]
    if codex is not None:
        result["codex_commands"] = codex
    add_checks(result)
    return result


def add_checks(result):
    pm, ms, cmp_ = result["per_mode"], result["mode_semantics"], result["comparison"]
    cross = result["cross_checks"]
    codex = result.get("codex_commands")
    checks = dict(
        files_match_index=result["integrity"]["files_matching"] == result["integrity"]["files_listed"] == 11,
        index_equals_receiver_check_pin=result["integrity"]["index_equals_receiver_check_pin"],
        node_journals_equal_calls=cross["calls_equal_node_journal_tasks"] == N,
        payload_equals_service_and_forwarded_rows=cross["payload_equals_service_row"] ==
        cross["payload_equals_forwarded_row"] == 4 * N,
        frame_hash_at_recorder=cross["frame_hash_at_recorder_tasks"] == N,
        one_execution_per_planned_point=result["join"]["repeats_of_a_planned_point"] == 0,
        mode_names_verified=all(
            ms[m]["by_semantics"][EXPECTED_SEMANTICS[m]]["own_direct_rule_equals_recorded_selected"][0] == 320
            and ms[m]["by_semantics"][EXPECTED_SEMANTICS[m]]["own_evidence_equals_recorded"][0] == 320
            for m in EXPECTED_SEMANTICS),
        both_comparisons_identical=cmp_["phase>ledger_phase"]["pair_transitions"] ==
        cmp_["observable>ledger_direct"]["pair_transitions"] and
        cmp_["phase>ledger_phase"]["changed_actions"] == cmp_["observable>ledger_direct"]["changed_actions"],
        document_numbers_reproduced=all(c["reproduced"] for c in result["document_comparison"]),
        model_reproduces_recorded_ticks=result["profiles"]["computed_model_reproduces_four_recorded_ticks"][0] == N,
        code_pins_equal=result["fixation"]["code_pins"][0] == result["fixation"]["code_pins"][1],
        exact_stock_probability=result["stock_generator"]["per_group"] == [1, 1190])
    if codex is not None:
        printed2 = codex["command_2"]["printed"].get("repeat", {})
        printed3 = codex["command_3"]["printed"].get(SERIES, {})
        c = cmp_["phase>ledger_phase"]
        checks["codex_copy_equal_to_checkout"] = codex["copy_files_equal_to_checkout"][0] == \
            codex["copy_files_equal_to_checkout"][1]
        checks["codex_compare_equals_recount"] = codex["command_2"]["exit"] == 0 and [
            printed2.get(k) for k in ("n", "routine", "extra", "routine_newly_completed", "extra_newly_completed")] == \
            [c["changed_actions"][0], c["changed_actions"][1], c["changed_actions"][2], c["changed_outcomes"][1],
             c["changed_outcomes"][2]]
        checks["codex_receiver_check_equals_recount"] = codex["command_3"]["exit"] == 0 and all(
            printed3.get(m) == dict(routine_not_complete=pm[m]["regular_failed"][0],
                                    extra_not_complete=pm[m]["extra_goal_not_reached"][0],
                                    favorable=pm[m]["pair_success_message16"][0],
                                    sla_met=pm[m]["tasks_norm_kept"][0]) for m in ARMS)
        runs = codex["command_1"]
        sg = result["stock_generator"]
        p = Fraction(*sg["per_group"])
        per_run = 1 - (1 - p) ** sg["visible_groups_per_run"]
        codex["command_1"]["computed_probability_of_at_least_this_many_failures"] = round(
            binomial_at_least(runs["failed_runs"], runs["runs"], per_run), 6)
        codex["command_1"]["computed_probability_of_no_failure"] = round(float((1 - per_run) ** runs["runs"]), 6)
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store disagreement48_check.json next to the program")
    parser.add_argument("--check", action="store_true", help="recount and compare with the stored JSON")
    parser.add_argument("--codex-copy", type=Path, help="root of a private copy for the three commands of Codex")
    parser.add_argument("--repeats", type=int, default=20, help="runs of command 1 (default 20)")
    args = parser.parse_args(argv)
    folder = series_dir()
    if folder is None:
        print("series closed_loop/disagreement48 is not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    codex = None
    if args.codex_copy is not None:
        codex = codex_commands(args.codex_copy, folder.parents[3], args.repeats)
    elif OUTPUT.is_file():
        codex = json.loads(OUTPUT.read_bytes()).get("codex_commands")
        if codex is not None:
            codex = dict(codex)
            codex["command_1"] = dict(codex["command_1"])
    try:
        result = compute(codex)
    except CheckError as exc:
        print("check failed: " + str(exc), file=sys.stderr)
        return 1
    text = dump(result)
    if args.check:
        stored = OUTPUT.read_bytes().decode("utf-8") if OUTPUT.is_file() else ""
        same = stored == text
        print("stored JSON equals the recount" if same else "stored JSON DIFFERS from the recount")
        return 0 if same and result["all_checks_hold"] else 1
    sys.stdout.write(text)
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
