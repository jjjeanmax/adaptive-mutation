"""Recount layer of format stand-v3.8 (pilot 76, PILOT76.md ред. 4, sec. 4-6; FREEZE76.md, sec. 3; Codex message 78).

    python -X utf8 -B evaluate_v38.py EVIDENCE_DIR [--out RESULT.json]
    (EVIDENCE_DIR: a directory of coordinator_v38 with plan.json and triple-NN/, or one run directory triple-NN)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  Only stored records are read: no
process, no network, nothing is written except --out (a new file).  Readings of different processes are never
subtracted: every time below is a difference of one clock (recipient, controller or service).

0. The frame is the plan (PILOT76.md, sec. 2 and 6: nothing leaves a denominator).  plan.json of the directory (bytes
   and SHA-256) gives the planned triples and blocks; for one run directory, the triple of that run.  Every planned
   block has a row: the row of its run when the run directory triple-NN exists, can be read, its run_start names the
   SHA-256 of this plan and this triple, and it declares the block (triple, position, mode, cell, policy); otherwise a
   row 'не исполнен' whose outcomes and quantities are unknown with the reason run_absent (no directory of the
   triple) or read_refusal (the run cannot be read, names another plan or triple, or does not declare the block).
   The denominator of a cell is its planned triples (12 in the pilot).  Run directories outside the plan, and two
   directories naming one triple, are listed apart and enter no denominator.  runs.json is not read.

Per run (one triple, coordinator_v38: one recipient, one service, one controller per run):
1. Reading.  adapter_v38.load_v38 (journals/, loop/, background/) and its checks: problems_v38 (closed schema 3.8,
   sequence, canonical bytes of every journal), observe_check (records, registered lines and line_clock of every
   snapshot), count_check, rotation_binding.  A run that cannot be read is refused as a whole: every task of its
   planned blocks gets the outcome unknown with reason read_refusal.
2. Background apart (before the base).  The accept records of the service journal are classed before the base reads
   it: planned (a declared request_id or <task>:NNN of a declared task: the meter of 3.4), background (the five keys of
   a record declare_background of the coordinator journal: the harmless background client of the block) and other.
   The journal itself is not cut (its sequence and chain digests are read by the base): the base loaded by
   base_v38.load_base excludes exactly the declared background from 'accept of an unknown request_id' (counted
   substitution, README_v38.md, sec. 15, item 4).  This layer checks that the base names no background accept in a
   failure and names every other unknown accept.
3. Outcomes (FREEZE76.md, sec. 3, items 1-4).  The frozen recount, imported and not changed: evaluate_v3.py through
   base_v38.load_base with final73.SUBST73 (final73.load), variant 1 of the final recount 73 (final73.fixpoint with
   the module global M36 replaced by that base for the call only, identity order) on the journals of journals/ with
   their bytes and torn tails.  The block files of schema stand-block/2 are not given to the base (its check of
   block files reads only stand-v3.4-block); they are checked in 4.  Per task: goal and reconciliation by rule 1
   (evaluate_v35.evaluate_joint on the final output), the coverage confirmation credited by rule 3.7 only to its
   owner by keys (evaluate_v37.classify and credit); outcome = delivered (outcome of the base 'delivered') |
   not_delivered_confirmed (outcome of the base 'not_delivered', reconciliation complete and the confirmation
   credited by rule 3.7) | unknown (every other case, with its reason).  A task on a recipient clock whose journal
   lost integrity at the end of the fixpoint is unknown (journal_integrity).  A block whose decision was not executed
   ('не исполнен': no decision, decide_refused, or a trial run) keeps the recount but its outcomes in the comparison
   are unknown with reason not_executed (PILOT76.md, sec. 2, 'Пропуски').  The joint table 3 x 3 (A x B) and the
   joint mark of 3.5 (confirmed / excluded / open, DESIGN_v35.md, sec. 1 and 6, item 9; never an outcome).
4. Preliminary row (FINAL75.md; Codex message 78).  Every blocks/block-NNN.json is recomputed by
   coordinator_v38.block_file_v2 from the received files under blocks/ (segments75.assemble and Fix on
   prefix74.load(base_v38, (S5, S4), segments75.H)), with block, control and run from the coordinator journal; it is
   verified iff the bytes are equal, its SHA-256 equals the coordinator's block_file record, a boundary follows that
   record, and its fields keys and unconfirmed equal the declaration and the cut round of the block.  Apart from that
   status: whether every received segment (and bridge) it names still equals the bytes of its journal
   (segments_match_journals; the journals changed after the issue are listed).  Its row (rule prefix-variant1-74) is
   shown next to the final outcome and never replaces it; prefix-3.4 only for the historical reconciliation.
5. Quantities of PILOT76.md, sec. 5, per block and task, each with its numerator and denominator:
   losses of the regular work of A (and the same reading for B): number of refusal records (410) and of renewals of
   the task in the recipient journal, per refusal the time to the next accepted part of the same number (mono_ns of
   the recipient) and the class of that part against the deadline of the task (deadline_class of the base: a repeat
   after the deadline is a loss), refusals never repeated, and the duration of recovery recovery_ns: the sum of the
   times to the accepted repeated part over the refusals of the block (0 without a refusal; None when a refusal was
   never repeated or the class of a repeat is not determined); the losses are read from the journal only, never
   written because a rotation was chosen (Codex message 78); the client's answers 410 for a partial cross-check;
   forecast: load_forecast present and received before the decision, side against the target side of the closed
   table, the actual number of accept records of the horizon (adapter_v38.horizon_accepts), coverage and error
   (forecaster_v38.coverage_of, error_accepts), the count check;
   label against the reference (reference_v38): stage 1 the input of Д (diagnostic_reference of the closed plan),
   stage 2 the label of the estimator in the package, per task, A and B apart; stage 2 with the bridge (a record
   estimator_declared in the coordinator journal): the record estimate of the controller against the package (labels)
   and against the snapshot (the input built only from the registered lines: per task its complete flag and its events
   equal registration_of_task of the snapshot, until_ns equal to line_clock), the age at use against the time of the
   exchange with the estimator (elapsed_ns >= send_elapsed_ns, and elapsed_ns >= forecast_received - observe_received
   + send_elapsed_ns on the controller clock: the age runs from the sending of observe to the use, after the reply),
   and the order of the bridge (PILOT132.md, item 1): estimator_prepare_reply of the block with ready true before its
   block_start and its background_go (coordinator journal), estimator_prepare of the block before its decide_received
   (controller journal); a violation is a problem of the block (estimator.problems); stage 2 without the bridge only
   in a test run (run_kind 'test' of run_start): no record of the bridge and every label 'нет' with
   estimator_not_configured; a block of a stage-2 run of another kind (trial, main, or no kind) without the bridge is a
   problem of the block (RULES['bridge']);
   order of the block start signal (both stages): the clock_start_reply of the block (status 200) precedes the go_sent
   of each of its two clients and its clients_go, every go_sent precedes clients_go (coordinator journal); a violation
   is a problem of the block (clock_start_order.problems);
   registration of the lines (recipient_v38): per task lines_complete and its reason, from the observe of the block;
   delay D = action_ack - decide_received on the controller clock against 250 ms (evaluate_v35.deadline_state);
   execution: per task the assigned action, the executor's action_applied, the recipient's rotation of the same
   decision_id and keys (rotation_binding), and the position of the rotation against the task's next attempt after
   the snapshot by the seq of one recipient journal: before_next_part ('до части'), after_next_part ('после',
   опоздание, the block stays), no_next_part, no_action ('действия нет'); a rotation without switch_variant is an error;
   load: the count of the service, the background accepts of the block, the request norm of 3.4 per side (planned and
   background state of the base); the CPU time of the delivery service in the block: the difference of process_time_ns
   of the records process_time written after the cut of the block and after the cut of the block before it in the
   same service journal (one process); for the first block of a run the earlier reading is the process_time written
   right after the start record of the service (seq 2, cut_seq null: the service is idle before its first block);
   u = 15.625 ms; unknown (with the reason) when a cut, the start reading or a process_time is missing;
   errors: forecast error in accept records, reject records of the recipient, the service and the meter (each
   journal's records assigned to a block by their position between the cut records of that journal; null with the
   reason when the segment of the block cannot be told: a cut missing or repeated and rejects in the shared segment),
   answers of the clients other than 200 and 410 and background requests not ok (the journals expected by the closed
   table: the client of each of the two declare records and the background client of the declare_background of the
   block; a part whose journal is missing or repeated is null with the reason), error replies of the loop
   (forecast_failed, decide_refused, action_ack and decide_reply not ok), records missing in the decision chain
   (decide_sent, decide_received, observe, forecast_received, decision, decision_sent, apply_received,
   action_applied, rotation, action_ack, decide_reply; a trial run expects not_executed in place of the executed
   part) and failures of its binding; the count is null when one of its parts is null.
   The binding of the chain (failures make it unbound): besides the records of one decision (line, observe, forecast,
   package SHA-256, inputs, mode and policy, loop_v35.decide of every shadow decision, the assigned decision, the
   executor and the rotations), the package against the snapshot of its observe (per task of the declaration: records,
   lines, lines_complete, lines_reason equal those of the snapshot task with the same keys), the shadow decisions of К
   and П with phase None, and at stage 2 the shadow decision of Ф per task with the label of the estimator of that task
   in the package as its phase input (its action is then loop_v35.decide('phase_rule', value, label)).
   A block is usable by the rules of 3.5 iff its chain is complete and D is held.
Per evidence directory (PILOT76.md, sec. 6): per cell and pair of modes over its planned triples, in neutral
categories: B outcome (same / B stopped only in mode X / at least one unknown), every loss measure of A (refusals_410,
renewals, repeats_after_deadline, refusals_not_repeated, recovery_ns: same / fewer losses of A in mode X / at least one
unknown), every other quantity (same / differ / at least one unknown); no sum over cells; the analysis over all
triples and, secondary, over the triples whose three blocks are usable; the triples whose three packages agree on the
forecast side and the labels (stage 1: the reference), counted only when the three packages are recorded and the side
and the labels of each are known ('нет' of a recorded label of stage 2 is known), the triples where they are known and
differ, and the triples where one of them is not known (a group of its own), each with its number, and the comparison
apart for each group; the table of expectations (expected_v38) cell by cell with both kinds of zeros, A_loss by
refusals_410 and by renewals each: the expected category of a row is derived from the modes of the table (the same
categories as above, e.g. c2 К-П: B_stopped_only_in_P, fewer_A_losses_in_K, and same for a zero), and the row matches
when that category holds in every planned triple of the cell (true), does not match when a triple with known values
shows another category (false), and is not determined (null, with the number of triples with an unknown) otherwise;
for a trial run, per cell over every task of every planned block (the denominator), the tasks whose shadow actions
differ per pair, those whose actions are the same and those without a decision (its reason: run_absent, read_refusal
of the frame, decide_refused, no decision record), the table label x reference with the tasks without a decision as a
category of their own, and the side check of the packages in the frame of the plan (sidecheck_v38.check_evidence).
The summary is per cell and mode only (no sum over cells or over modes); every count has its denominator and unknown
is a category of its own, never 0.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
for _p in (HERE, HERE / "final73", HERE / "final74", HERE / "final75"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import adapter_v38 as AD  # noqa: E402  (load_v38 and the checks of 3.8)
import base_v38 as B38  # noqa: E402  (the loader of the base for stand-v3.8)
import controller_v38 as CT  # noqa: E402  (ESTIMATOR_ABSENT: the label of a stage-2 test run without the bridge)
import coordinator_v38 as CO  # noqa: E402  (block_file_v2, module38: the issued row, recomputed)
import estimator_v38 as ES  # noqa: E402  (registration_of_task, until_of: the input of the estimator, recomputed)
import evaluate_v35 as V35  # noqa: E402  (evaluate_joint, deadline_state; unchanged)
import evaluate_v37 as L37  # noqa: E402  (View, classify, credit, valid_clocks; unchanged)
import expected_v38 as EXP  # noqa: E402  (the table of expectations)
import final73 as F73  # noqa: E402  (load, fixpoint, patched, SUBST73; unchanged)
import forecaster_v38 as FC  # noqa: E402  (coverage_of, error_accepts)
import loop_v35 as LP  # noqa: E402  (decide; unchanged)
import reference_v38 as REF  # noqa: E402  (the reference of the checker)
import segments75 as S75  # noqa: E402  (canon, block_file_orders)
import sidecheck_v38 as SC38  # noqa: E402  (package_sha256)

FORMAT = "evaluate-v38"
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"
OUTCOMES = ("delivered", "not_delivered_confirmed", "unknown")
SIDE = {"regular": "A", "additional": "B"}
STAGE_MODES = {1: ("K", "P", "D"), 2: ("K", "P", "F")}
PAIRS = {1: (("K", "P"), ("K", "D"), ("P", "D")), 2: (("K", "P"), ("K", "F"), ("P", "F"))}
MODE_OF = {"control_no_change": "K", "direct_rule": "P", "reference_phase": "D", "phase_rule": "F"}
CHAIN = ("decide_sent", "decide_received", "observe", "forecast_received", "decision", "decision_sent",
         "apply_received", "action_applied", "rotation", "action_ack", "decide_reply")
CHAIN_TRIAL = ("decide_sent", "decide_received", "observe", "forecast_received", "decision", "not_executed",
               "decide_reply")
LOSS_MEASURES = ("refusals_410", "renewals", "repeats_after_deadline", "refusals_not_repeated", "recovery_ns")
NEUTRAL = ("A_outcome", "forecast_side", "coverage", "label_A", "label_B", "delay", "position_A", "position_B",
           "errors", "cpu_service", "registration_A", "registration_B")
CPU_STEP_NS = 15_625_000                  # the declared step of the CPU time of this host (README stand, sec. 0.15)
RULES = {
    "frame": "the plan of the directory (plan.json and its SHA-256): one row per planned block; a block without a run "
             "directory is run_absent, a run that cannot be read, names another plan or triple or does not declare "
             "the block is read_refusal; both are 'не исполнен' with unknown outcomes and stay in the denominator "
             "(the planned triples of the cell)",
    "rejects": "a reject record of the recipient, the service or the meter belongs to the block whose cut record "
               "closes its segment of the journal (the segment after the cut before it); when the segment of a block "
               "cannot be told (its cut missing or repeated) and the shared segment holds rejects, the count is null "
               "with the reason; rejects after the last cut belong to no block",
    "cpu": "the CPU time of the service in a block is process_time_ns after the cut of the block minus "
           "process_time_ns after the cut before it in the same service journal (one process), when that cut is the "
           "cut of the block before it; for the first block of the run, minus the process_time written right after the "
           "start record of the service (seq 2, cut_seq null; the service is idle before its first block); u = 15.625 "
           "ms; otherwise unknown with the reason",
    "expectations": "the expected category of a row of the table of expectations is that of the comparison "
                    "applied to the modes of the table (same for a zero); true iff it holds in every planned triple "
                    "of the cell, false iff a triple with known values shows another category, otherwise null (not "
                    "determined) with the number of triples with an unknown",
    "equal_triples": "a triple counts among those whose packages agree on the side of the forecast and the labels "
                     "only when its three packages are recorded and the side and the labels (stage 1: the reference "
                     "of the checker; stage 2: the label of the estimator recorded in the package, 'нет' included) "
                     "of each are known; a triple where one is not known is in the group 'unknown', never 'equal' "
                     "or 'differ'",
    "trial": "the denominator of the trial view is every task of every planned block of the cell; a task without a "
             "shadow decision is a category of its own (no decision) with its reason, in the pairs and in label x "
             "reference",
    "order": "the clock_start_reply of a block (status 200) precedes the go_sent of each of its clients and its "
             "clients_go; with the bridge (estimator_declared): the estimator_prepare_reply of the block (ready true) "
             "precedes its block_start and background_go, and the controller's estimator_prepare precedes its "
             "decide_received; a violation is a problem of the block",
    "bridge": "at stage 2 the trial and main runs have the bridge to the estimator (estimator_declared in the "
              "coordinator journal); a block without it is accepted only in a run of kind test (run_kind of "
              "run_start): no record of the bridge and every label 'нет' (estimator_not_configured); a block of a "
              "stage-2 run of another kind (or of no kind) without the bridge is a problem of the estimator of the "
              "block (ok false)",
    "binding": "the package equals the snapshot of its observe per declared task (records, lines, lines_complete, "
               "lines_reason); К and П read no phase; at stage 2 the phase input of Ф is the label of the estimator of "
               "the same task in the package; a violation is a failure of the chain (unbound)",
    "recovery": "recovery_ns of a task: the sum over its refusals of the time (recipient monotonic clock) from the "
                "refusal to the accepted repeated part; 0 without a refusal; None when a refusal was never repeated or "
                "the class of a repeat against the deadline is not determined; fewer is better",
    "outcome": "delivered: outcome of the base 'delivered'; not_delivered_confirmed: outcome of the base "
               "'not_delivered', reconciliation complete (rule 1, evaluate_v35.evaluate_joint) and the coverage "
               "confirmation credited by rule 3.7 to the task as owner by keys; unknown: every other case; the base is "
               "evaluate_v3.py through base_v38.load_base with final73.SUBST73, variant 1 of 73 (fixpoint of the "
               "journals without integrity), identity order",
    "not_executed": "a block whose decision was not executed (no decision, decide_refused, trial run) keeps its "
                    "recount "
                    "but its outcomes and losses in the comparison are unknown with reason not_executed "
                    "(PILOT76.md, sec. 2)",
    "background": "accept records whose five keys equal a declare_background of the coordinator journal are classed as "
                  "background before the base reads the service journal; the journal is not cut; the base (base_v38) "
                  "does not count them as unknown requests and checks every other accept as in 3.4",
    "preliminary": "the row of the block file (prefix-variant1-74 on the received segments of blocks 1..b) recomputed "
                   "by coordinator_v38.block_file_v2; shown next to the final outcome, never replacing it; the row of "
                   "prefix-3.4 only for the historical reconciliation",
    "losses": "from the recipient journal only (refusal, renewal, part records of the task), never from the choice of "
              "a rotation; a repeat accepted after the deadline (deadline_class late or indeterminate) and a refusal "
              "never repeated are losses",
    "position": "rotation of the decision against the task's next attempt (part or refusal) after the observe record, "
                "by seq of one recipient journal",
    "comparison": "per cell and pair of modes over its triples, neutral categories; B: not_delivered_confirmed counts "
                  "for the mode (direction declared in PILOT76.md, sec. 6), A: fewer losses is better, per measure; no "
                  "sum over cells",
}

M38F = F73.load(B38)       # the base of 3.8 with the substitutions of 73 (hooks of final73.H)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


def key5(r) -> tuple:
    return tuple(r.get(k) for k in AD.KEY)


def eid(r) -> str:
    return f"{r.get('clock_id')}:{r.get('seq')}"


def frac(n, d) -> dict:
    return {"numerator": n, "denominator": d}


# ------------------------------------------------------------------ 2. background apart

def separate_background(journals: dict) -> dict:
    """The accept and answer records of the service journals in three classes, before the base reads them."""
    co = [r for r in journals.get("coordinator.jsonl") or [] if isinstance(r, dict)]
    background = {key5(r): r.get("block") for r in co if r.get("event") == "declare_background"}
    planned, tasks = {}, {}
    for r in co:
        if r.get("event") == "declare":
            tasks[r.get("task")] = key5(r)
            for rid in r.get("request_ids") or []:
                planned[rid] = key5(r)
    per_block = {}
    out = {"declared_background_clients": len(background), "planned": 0, "background": 0, "other": [],
           "background_accept_ids": [], "answers": {"planned": 0, "background": 0, "other": 0}}
    for name, recs in sorted(journals.items()):
        if not recs or not isinstance(recs[0], dict) or recs[0].get("role") != "service":
            continue
        cls_of_seq = {}
        for r in recs:
            if not isinstance(r, dict) or r.get("event") != "accept":
                continue
            rid = r.get("request_id")
            owner = planned.get(rid) or (tasks.get(rid.split(":", 1)[0]) if isinstance(rid, str) and ":" in rid
                                         else None)
            if owner is not None:
                cls = "planned"
            elif key5(r) in background:
                cls = "background"
                b = background[key5(r)]
                per_block.setdefault(b, {"accepts": 0, "answers": 0})["accepts"] += 1
                out["background_accept_ids"].append(eid(r))
            else:
                cls = "other"
                out["other"].append(eid(r))
            cls_of_seq[r.get("seq")] = cls
            if cls != "other":
                out[cls] += 1
        for r in recs:
            if isinstance(r, dict) and r.get("event") == "answer":
                cls = cls_of_seq.get(r.get("accept_seq"), "other")
                out["answers"][cls] += 1
                if cls == "background":
                    per_block.setdefault(background[key5(r)] if key5(r) in background else None,
                                         {"accepts": 0, "answers": 0})["answers"] += 1
    out["per_block"] = per_block
    return out


def background_against_base(sep: dict, res) -> dict:
    """The base names no background accept in a failure and names every other accept (service_accept)."""
    if res is None:
        return {"checked": False}
    named = {f.get("event_id") for f in res["integrity"]["failures"] if f.get("kind") == "service_accept"}
    bg = set(sep["background_accept_ids"])
    return {"checked": True, "background_named_by_the_base": sorted(bg & named),
            "other_not_named_by_the_base": sorted(set(sep["other"]) - named),
            "ok": not (bg & named) and set(sep["other"]) <= named}


# ------------------------------------------------------------------ 3. the frozen recount, variant 1

class _Run:
    """A run of 3.8 for final73.fixpoint: evaluate(base) is the base's evaluate_journals on the journals of journals/
    with their bytes and torn tails (no block file of 3.4: the files of stand-block/2 are checked in 4)."""

    kind = "v38"

    def __init__(self, name, journals, raw, tails):
        self.name, self._j, self._raw, self._tails = name, journals, raw, tails

    def evaluate(self, base):
        return base.evaluate_journals(copy.deepcopy(self._j), archive={"raw": self._raw, "tails": self._tails})


def final_recount(rundir: Path) -> dict:
    """{journals, passes, result (final output or None), refusal, pass1_result}."""
    try:
        journals, _meta, raw, tails = M38F.load_dir(rundir, with_raw=True)
    except M38F.JoinError as exc:
        return {"journals": None, "passes": [], "result": None, "pass1": None,
                "refusal": {"kind": "JoinError", "text": str(exc)}}
    run = _Run(rundir.name, journals, raw, tails)
    with F73.patched(F73, M36=M38F):
        passes, r1, ref1, rf, reff = F73.fixpoint(run, "identity")
    return {"journals": journals, "passes": passes, "result": rf, "pass1": r1,
            "refusal": None if reff is None else {"kind": reff["kind"], "text": reff["text"]}}


def joint_mark(a: str, b: str) -> tuple:
    """The joint mark of 3.5 (DESIGN_v35.md, sec. 1; evaluate_v35.evaluate_joint) from the outcomes of A and B."""
    if b == "delivered":
        return "excluded", "additional_delivered"
    if a == "not_delivered_confirmed":
        return "excluded", "regular_not_delivered"
    if b == "not_delivered_confirmed" and a == "delivered":
        return "confirmed", "additional_not_delivered_and_regular_delivered_under_confirmed_observation"
    return "open", "a goal is unknown"


def outcomes_of(rec: dict) -> dict:
    """block -> side -> {outcome, reason, recount}; and block -> joint (from the final output)."""
    res, journals = rec["result"], rec["journals"]
    if res is None:
        return {}
    crecs = [r for r in journals.get("coordinator.jsonl") or [] if isinstance(r, dict)]
    joint = {b["block"]: b for b in V35.evaluate_joint(res, journals, crecs)["blocks"]}
    view = L37.View(journals)
    rows = [L37.classify(view, c) for c in view.cc]
    credited = L37.credit(view, rows, L37.valid_clocks(res), False)
    by_task = Counter(t for t, _ in credited.values() if t is not None)
    out = {}
    for t in res["tasks"]:
        b, side = t["key"]["block"], t["side"]
        j = joint[b]["sides"][side]
        task = t["key"]["task"]
        credit37 = by_task.get(task, 0) == 1
        goal = j["goal"]
        if goal == "not_delivered_confirmed" and not credit37:
            outcome, reason = "unknown", "confirmation_not_credited_by_rule_3_7"
        elif goal == "unknown":
            outcome = "unknown"
            reason = (t.get("reason_code") or "unknown") if t["outcome"] == "unknown" else \
                f"not_confirmed:{j['reconciliation']}" if t["outcome"] == "not_delivered" else t.get("reason_code")
        else:
            outcome, reason = goal, None
        out.setdefault(b, {})[SIDE[side]] = {
            "outcome": outcome, "reason": reason,
            "recount": {"base_outcome": t["outcome"], "base_reason_code": t.get("reason_code"),
                        "failed_conditions": t.get("failed_conditions"), "goal_rule_1": goal,
                        "reconciliation": j["reconciliation"], "credited_rule_3_7": credit37,
                        "recipient_clock_valid": j["recipient_clock_valid"],
                        "recipient_clock_id": t.get("recipient_clock_id"),
                        "norm": {"planned": t["norm"]["planned"]["state"],
                                 "background": t["norm"]["background"]["state"]}}}
    for b, sides in out.items():
        sides["_joint35"] = {"mark_rule_1": joint[b]["joint"]}
    return out


# ------------------------------------------------------------------ 4. the issued row, recomputed

def segments_differing(rundir: Path, files: dict, doc: dict) -> list:
    """The journals whose bytes [from_bytes, to_bytes) differ from a segment (or bridge) stored for the block file doc
    (the check of the base for block files of 3.4, which does not read stand-block/2): a journal changed after the
    block was issued."""
    out = []
    items = [doc.get("coordinator")] + list(doc.get("sources") or [])
    for x in items:
        if not isinstance(x, dict):
            continue
        for part in (x, x.get("bridge")):
            if not isinstance(part, dict) or type(part.get("segment")) is not str:
                continue
            seg = files.get(part["segment"])
            p = Path(rundir) / "journals" / str(x.get("journal"))
            a, z = part.get("from_bytes"), part.get("to_bytes")
            if seg is None or not p.is_file() or type(a) is not int or type(z) is not int \
                    or p.read_bytes()[a:z] != seg:
                out.append(str(x.get("journal")))
    return sorted(set(out))


def preliminary_rows(rundir: Path, crecs: list, base_res) -> dict:
    """block -> verification of its block file and the issued row (prefix-variant1-74)."""
    files = M38F.read_blocks(rundir)
    rs = next((r for r in crecs if r.get("event") == "run_start"), {})
    start = next((r for r in crecs if r.get("event") == "start"), {})
    placement = rs.get("placement")
    kind = M38F.evidence_kind(start.get("mode"), placement) if start.get("mode") in M38F.sc.MODES else None
    decl_by_order = {r["order"]: r for r in crecs if r.get("event") == "declare_block"}
    bf = {r.get("block"): r for r in crecs if r.get("event") == "block_file"}
    boundaries = [r["seq"] for r in crecs if r.get("event") in ("block_end", "seal")]
    out = {}
    loader = (B38.LOADER, B38.program_sha256())
    for order in S75.block_file_orders(files):
        rel = f"blocks/block-{order:03d}.json"
        data = files[rel]
        d = decl_by_order.get(order)
        row = {"file": rel, "sha256": sha(data), "status": None, "problems": []}
        if d is None:
            row.update(status="undeclared", problems=["no declare_block of this order"])
            out[f"order:{order}"] = row
            continue
        b = d["block"]
        out[b] = row
        try:
            doc = json.loads(data.decode("utf-8"))
            core = {k: doc[k] for k in ("coordinator", "sources", "unconfirmed", "keys")}
        except (ValueError, UnicodeDecodeError, KeyError, TypeError):
            row.update(status="unreadable", problems=["block file is not a JSON object of stand-block/2"])
            continue
        rec = bf.get(b)
        if rec is None or rec.get("status") != "written" or rec.get("file_sha256") != row["sha256"]:
            row["problems"].append("SHA-256 differs from the coordinator's block_file record (or no such record)")
        if rec is not None and not any(s > rec["seq"] for s in boundaries):
            row["problems"].append("no boundary follows the block_file record")
        meta = {"run_id": rs.get("run_id"), "control": d["control"], "stand_version": AD.FORMAT_V38,
                "evidence_kind": kind, "placement": placement}
        try:
            again = CO.block_file_v2(files, order, b, core, CO.module38(), loader, meta)
            text = (json.dumps(again, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")
        except Exception as exc:                    # recorded: the file cannot be recomputed
            row["problems"].append(f"recomputation failed ({type(exc).__name__})")
            row["status"] = "failed"
            continue
        if text != data:
            row["problems"].append("the file differs from its recomputation from the received segments")
        decl_tasks = {r["side"]: r for r in crecs if r.get("event") == "declare" and r.get("block") == b}
        cut_id = next((r["cut_id"] for r in crecs if r.get("block") == b and r.get("event") in ("cut_ack",
                                                                                              "cut_unconfirmed")), None)
        keys = {"cut_id": cut_id, "tasks": [{"side": s, **{k: decl_tasks[s][k]
                                                           for k in ("session", "task", "operation")},
                                             "request_ids": list(decl_tasks[s]["request_ids"])}
                                            for s in ("regular", "additional") if s in decl_tasks]}
        if doc.get("keys") != keys:
            row["problems"].append("keys differ from the declaration and the cut round of the block")
        unconf = sorted([(r["node_role"] if r["event"] == "cut_unconfirmed" else f"client of task {r['task']}",
                          eid(r), r["reason"]) for r in crecs if r.get("block") == b
                         and r.get("event") in ("cut_unconfirmed", "client_cut_unconfirmed")])
        got = doc.get("unconfirmed")
        if not isinstance(got, list) or sorted((x.get("source"), x.get("event_id"), x.get("reason")) for x in got
                                               if isinstance(x, dict)) != unconf:
            row["problems"].append("unconfirmed differs from the unconfirmed records of the block")
        # apart from the status of the issued file: whether its received segments still equal the journals (a journal
        # changed after the block was issued is shown here; the issued row is not revised)
        changed = segments_differing(rundir, files, doc)
        row.update(segments_match_journals=not changed, journals_changed_after_issue=changed)
        v1 = doc.get("row") or {}
        hist = doc.get("historical_reconciliation") or {}
        row.update(status="verified" if not row["problems"] else "differs",
                   rule_id=doc.get("rule_id"), input_label=doc.get("input_label"),
                   pair_outcome_prefix=v1.get("pair_outcome_prefix"), row_status=v1.get("status"),
                   integrity_accepted=v1.get("integrity_accepted"), failure_kinds=v1.get("failure_kinds"),
                   tasks_in_prefix={k.split("/", 1)[1]: v for k, v in (doc.get("tasks_in_prefix") or {}).items()},
                   row_sha256=doc.get("row_sha256"), inputs_sha256=doc.get("inputs_sha256"),
                   historical_prefix_3_4={"rule_id": hist.get("rule_id"),
                                          "pair_outcome_prefix": (hist.get("row") or {}).get("pair_outcome_prefix"),
                                          "difference_of_rules": hist.get("difference_of_rules"),
                                          "note": "historical reconciliation only, never issued"})
    return out


# ------------------------------------------------------------------ 5. quantities of one block

def _by(recs, event, **eq):
    return [r for r in recs if r.get("event") == event and all(r.get(k) == v for k, v in eq.items())]


def _u(recs, clock="monotonic"):
    start = next((r for r in recs if r.get("event") == "start"), None)
    try:
        return int(start["clocks"][clock]["resolution_ns"])
    except (TypeError, KeyError, ValueError):
        return None


def losses_of(rec: list, k5: tuple, deadline_ns: int) -> dict:
    """The lease records of one task (recipient journal) and the losses they show (see the module docstring)."""
    recs = AD.task_records(rec, k5)
    ls = AD.lease_summary(rec, k5)
    op = next((r for r in recs if r["event"] == "open"), None)
    u = _u(rec)
    by_seq = {r["seq"]: r for r in recs}
    repeats, late, missing = [], 0, 0
    for x in ls["refusals"]:
        p = by_seq.get(x["accepted_after"])
        cls = None
        if p is not None and op is not None and u is not None:
            cls = M38F.deadline_class(p["mono_ns"] - op["mono_ns"], u)
        if p is None:
            missing += 1
        elif cls != "in_time":
            late += 1
        repeats.append({"refusal_seq": x["seq"], "tick": x["tick"], "part": x["part"],
                        "accepted_seq": x["accepted_after"], "to_accepted_ns": x["to_accepted_mono_ns"],
                        "repeat_since_open_ns": None if p is None or op is None else p["mono_ns"] - op["mono_ns"],
                        "repeat_class": cls if p is not None else "not_repeated",
                        "loss": p is None or cls != "in_time"})
    # the duration of recovery: 0 without a refusal; None when a refusal was not repeated or a class is not determined
    known = all(x["repeat_class"] in ("in_time", "late") and type(x["to_accepted_ns"]) is int for x in repeats)
    return {"refusals_410": len(ls["refusals"]), "renewals": len(ls["renewals"]),
            "repeats_after_deadline": late, "refusals_not_repeated": missing,
            "recovery_ns": sum(x["to_accepted_ns"] for x in repeats) if known else None,
            "recovery_uncertainty_ns": None if u is None else u * len(repeats),
            "rotations": [x["seq"] for x in ls["rotations"]], "repeats": repeats,
            "clock_resolution_ns": u, "deadline_ns": deadline_ns}


def segments_by_cut(recs: list, blocks: list) -> dict:
    """The records of one node journal assigned to the declared blocks (in their order) by the cut records of that
    journal: block -> {"from_seq", "to_seq", "shared_with": [blocks], "reason"}; the segment of a block ends at its cut
    and starts after the cut before it; blocks whose cut is missing share the segment that ends at the next cut (or
    the rest of the journal), a repeated cut makes the block's segment unknown."""
    cuts = sorted((r for r in recs if r.get("event") == "cut"), key=lambda r: r["seq"])
    count = Counter(c.get("block") for c in cuts)
    out, group, lo = {}, [], 0
    for b in blocks:
        group.append(b)
        if count.get(b, 0) > 1:
            for x in group:
                out[x] = {"from_seq": None, "to_seq": None, "shared_with": [], "reason": "more than one cut"}
            group = []
            continue
        mine = next((c for c in cuts if c.get("block") == b), None)
        if mine is None:
            continue
        hi = mine["seq"]
        before = [c for c in cuts if c["seq"] < hi]
        start = before[-1]["seq"] if before else 0
        for x in group:
            out[x] = {"from_seq": max(start, lo) + 1, "to_seq": hi, "shared_with": [y for y in group if y != x],
                      "reason": None if len(group) == 1 else "the cut of a block of this segment is missing"}
        lo, group = hi, []
    last = cuts[-1]["seq"] if cuts else 0
    for x in group:                               # no cut up to the end of the journal
        out[x] = {"from_seq": last + 1, "to_seq": None, "shared_with": [y for y in group if y != x],
                  "reason": "no cut of the block in this journal"}
    return out


def rejects_by_block(recs: list, blocks: list) -> tuple[dict, list]:
    """block -> {"count": n or None, "reason"} of the reject records of one node journal (segments_by_cut), and the
    seqs of the rejects after the last cut (no block)."""
    rej = [r["seq"] for r in recs if r.get("event") == "reject" and type(r.get("seq")) is int]
    seg = segments_by_cut(recs, blocks)
    out = {}
    for b in blocks:
        s = seg.get(b)
        if s is None or s["from_seq"] is None:
            out[b] = {"count": None, "reason": (s or {}).get("reason") or "segment not known"}
            continue
        inside = [x for x in rej if x >= s["from_seq"] and (s["to_seq"] is None or x <= s["to_seq"])]
        if s["reason"] is None:
            out[b] = {"count": len(inside), "reason": None}
        elif not inside:                          # a shared segment without rejects: none in any of its blocks
            out[b] = {"count": 0, "reason": None}
        else:
            out[b] = {"count": None, "reason": f"{s['reason']}; the shared segment holds {len(inside)} rejects"}
    cuts = [r["seq"] for r in recs if r.get("event") == "cut"]
    after = [x for x in rej if cuts and x > max(cuts)]
    return out, after


def start_reading(srv: list):
    """The process_time written right after the start record of the service journal (cut_seq null, seq = start + 1),
    or None (absent, repeated or not right after the start)."""
    start = next((r for r in srv if r.get("event") == "start"), None)
    first = [r for r in srv if r.get("event") == "process_time" and r.get("cut_seq") is None]
    if start is None or len(first) != 1 or type(start.get("seq")) is not int or first[0].get("seq") != start["seq"] + 1:
        return None
    return first[0]


def cpu_by_block(srv: list, blocks: list) -> dict:
    """block -> the CPU time of the service process in the block (see RULES['cpu'])."""
    cuts = sorted((r for r in srv if r.get("event") == "cut"), key=lambda r: r["seq"])
    pt = {r.get("cut_seq"): r for r in srv if r.get("event") == "process_time" and r.get("cut_seq") is not None}
    count = Counter(c.get("block") for c in cuts)
    origin = start_reading(srv)
    out = {}
    for i, b in enumerate(blocks):
        mine = next((c for c in cuts if c.get("block") == b), None)
        if mine is None or count[b] != 1:
            out[b] = {"status": "unknown", "reason": "no single cut of the block in the service journal"}
            continue
        before = [c for c in cuts if c["seq"] < mine["seq"]]
        if i == 0:
            if before:
                out[b] = {"status": "unknown", "reason": "a cut precedes the cut of the first block of the run"}
                continue
            if origin is None:
                out[b] = {"status": "unknown", "reason": "no process_time right after the start record of the service "
                                                         "(first block of the run)"}
                continue
            a = origin
        elif not before:
            out[b] = {"status": "unknown", "reason": "no earlier cut of the service process"}
            continue
        elif before[-1].get("block") != blocks[i - 1]:
            out[b] = {"status": "unknown", "reason": "the cut before is not that of the block before"}
            continue
        else:
            a = pt.get(before[-1]["seq"])
        z = pt.get(mine["seq"])
        if a is None or z is None or type(a.get("process_time_ns")) is not int \
                or type(z.get("process_time_ns")) is not int:
            out[b] = {"status": "unknown", "reason": "a process_time record of the two readings is missing"}
            continue
        out[b] = {"status": "measured", "cpu_ns": z["process_time_ns"] - a["process_time_ns"],
                  "uncertainty_ns": CPU_STEP_NS, "resolution_ns_reported": z.get("resolution_ns"),
                  "from": eid(a), "to": eid(z), "from_the_start_reading": a is origin, "clock_id": z.get("clock_id")}
    return out


def position_of(rec: list, k5: tuple, observe_seq, rotation_seq) -> str:
    if rotation_seq is None:
        return "no_action"
    nxt = next((r for r in AD.task_records(rec, k5) if r["event"] in ("part", "refusal")
                and type(observe_seq) is int and r["seq"] > observe_seq), None)
    if nxt is None:
        return "no_next_part"
    return "before_next_part" if rotation_seq < nxt["seq"] else "after_next_part"


def package_against_observe(pkg: dict, obs, decl: dict) -> list:
    """The failures of the binding of a package to the snapshot of its observe record (RULES['binding']): the package
    names the tasks declared in the block (decl: key -> declare record), its observe part is that record, and per task
    its records and registered lines are those of the snapshot task with the same keys, as package_from_observe
    copies them."""
    out = []
    tasks = [t for t in pkg.get("tasks") or [] if isinstance(t, dict)]
    by_key = {t.get("key"): t for t in tasks}
    if set(by_key) != set(decl) or len(by_key) != len(pkg.get("tasks") or []):
        out.append("the package names other tasks than the declaration of the block")
    if obs is None:
        return sorted(set(out))
    want = {"clock_id": obs.get("clock_id"), "observe_id": obs.get("observe_id"), "observe_seq": obs.get("seq"),
            "snapshot_sha256": obs.get("snapshot_sha256"), "line_clock": obs.get("line_clock")}
    if pkg.get("observe") != want:
        out.append("the observe of the package differs from the observe record of the block")
    snap = {(x.get("session"), x.get("task"), x.get("operation")): x for x in obs.get("tasks") or []
            if isinstance(x, dict)}
    for key, d in sorted(decl.items()):
        t, x = by_key.get(key), snap.get((d.get("session"), d.get("task"), d.get("operation")))
        if t is None:
            continue
        if x is None:
            out.append("a task of the package is not in the snapshot of its observe")
            continue
        complete = x.get("lines_complete") is True and isinstance(x.get("lines"), list)
        copy_ = {"records": x.get("records"), "lines": x.get("lines") if isinstance(x.get("lines"), list) else [],
                 "lines_complete": complete,
                 "lines_reason": None if complete else (x.get("lines_reason") or SC38.NO_REGISTRATION)}
        if {f: t.get(f) for f in copy_} != copy_:
            out.append("the package differs from the snapshot of its observe")
    return sorted(set(out))


def shadow_against_inputs(dec: dict, stage) -> list:
    """The failures of the shadow decisions against their inputs (RULES['binding']): the modes of the stage, each over
    the tasks of the package; К and П with phase None; Д (stage 1) with the diagnostic reference of its task; Ф (stage
    2) with the label of the estimator of its task in the package (loop_v35.decide is checked apart)."""
    out = []
    pkg = dec.get("package") or {}
    keys = sorted(str(t.get("key")) for t in pkg.get("tasks") or [] if isinstance(t, dict))
    label = {t.get("key"): t.get("label") for t in pkg.get("tasks") or [] if isinstance(t, dict)}
    shadow = [s for s in dec.get("shadow") or [] if isinstance(s, dict)]
    if stage in STAGE_MODES and sorted(str(s.get("mode")) for s in shadow) != sorted(STAGE_MODES[stage]):
        out.append("the shadow decisions are not those of the modes of the stage")
    ref = dec.get("diagnostic_reference") or {}
    for s in shadow:
        m = s.get("mode")
        acts = [a for a in s.get("actions") or [] if isinstance(a, dict)]
        if sorted(str(a.get("key")) for a in acts) != keys:
            out.append(f"the shadow decision of {m} names other tasks than the package")
        for a in acts:
            if m in ("K", "P") and a.get("phase") is not None:
                out.append(f"the shadow decision of {m} reads a phase")
            elif m == "D" and a.get("phase") != ref.get(a.get("key")):
                out.append("the phase input of D is not the diagnostic reference of its task")
            elif m == "F":
                lab = label.get(a.get("key"))
                if not isinstance(lab, dict) or "value" not in lab:
                    out.append("the package holds no label of a task of the shadow decision of F")
                elif a.get("phase") != lab["value"]:
                    out.append("the phase input of F is not the label of its task in the package")
    return sorted(set(out))


def chain_of(b: str, j: dict, stage=None) -> dict:
    """The decision chain of block b: records, missing records, binding failures, status.  stage: the stage of the
    run (run_start); without it the stage of the decision record is used."""
    co, ctrl, exe, rec, fore = j["co"], j["ctrl"], j["exe"], j["rec"], j["fore"]
    ds, dr = _by(co, "decide_sent", block=b), _by(co, "decide_reply", block=b)
    mine = [r for r in ctrl if r.get("block") == b]
    drc, orc = _by(mine, "decide_received"), _by(mine, "observe_received")
    frc, dec = _by(mine, "forecast_received"), _by(mine, "decision")
    dsent, ack = _by(mine, "decision_sent"), _by(mine, "action_ack")
    nex, refused = _by(mine, "not_executed"), _by(mine, "decide_refused")
    dec1 = dec[0] if len(dec) == 1 else None
    did = dec1["decision_id"] if dec1 else None
    ar = [r for r in exe if r.get("event") == "apply_received" and r.get("block") == b]
    applied = [r for r in exe if r.get("event") == "action_applied" and r.get("block") == b]
    rot = [r for r in rec if r.get("event") == "rotation" and r.get("block") == b]
    oid = orc[0].get("observe_id") if len(orc) == 1 else None
    obs = [r for r in rec if r.get("event") == "observe" and r.get("block") == b and r.get("observe_id") == oid]
    lf = [r for r in fore if r.get("event") == "load_forecast" and r.get("block") == b]
    execute = ds[0].get("execute") if len(ds) == 1 else None
    switch = [a for a in (dec1 or {}).get("assigned") or [] if a.get("action") == "switch_variant"]
    present = {"decide_sent": len(ds), "decide_received": len(drc), "observe": len(obs),
               "forecast_received": len(frc), "decision": len(dec), "decision_sent": len(dsent),
               "apply_received": len(ar), "action_applied": len(applied), "rotation": len(rot),
               "action_ack": len(ack), "decide_reply": len(dr), "not_executed": len(nex),
               "decide_refused": len(refused)}
    if refused:
        expected = ("decide_sent", "decide_received", "decide_reply")
    elif execute is False:
        expected = CHAIN_TRIAL
    else:
        expected = tuple(e for e in CHAIN if e != "rotation" or switch)
    missing = [e for e in expected if present[e] == 0]
    fails = []

    def fail(what):
        fails.append(what)

    for e in ("decide_sent", "decide_received", "decision", "decide_reply"):
        if present[e] > 1:
            fail(f"more than one {e}")
    if ds and drc and ds[0]["message_sha256"] != drc[0]["message_sha256"]:
        fail("decide_received names another line than decide_sent")
    if ds and drc and ds[0]["policy"] != drc[0]["policy"]:
        fail("decide_received names another policy")
    if orc and obs and (orc[0].get("observe_seq") != obs[0]["seq"] or orc[0].get("snapshot_sha256")
                        != obs[0].get("snapshot_sha256") or orc[0].get("recipient_clock_id") != obs[0]["clock_id"]):
        fail("observe_received differs from the recipient's observe record")
    if dec1 is not None:
        pkg = dec1.get("package") or {}
        if SC38.package_sha256(pkg) != dec1.get("package_sha256"):
            fail("package_sha256 differs from the package")
        if (pkg.get("observe") or {}).get("observe_id") != oid:
            fail("the package names another observe")
        f_id = (pkg.get("forecast") or {}).get("forecast_id")
        if not frc or frc[0].get("forecast_id") != f_id or not lf or lf[0].get("forecast_id") != f_id:
            fail("the package, forecast_received and load_forecast name different forecasts")
        elif frc[0].get("value_permille") != lf[0].get("value_permille"):
            fail("forecast_received differs from load_forecast")
        if frc and frc[0]["seq"] > dec1["seq"]:
            fail("forecast received after the decision")
        if sorted(dec1.get("inputs") or []) != sorted(x for x in (f_id, oid) if x is not None):
            fail("decision.inputs differ from the forecast and the observe of the block")
        mode = dec1.get("pilot_mode")
        if MODE_OF.get(dec1.get("policy")) != mode or (ds and ds[0].get("policy") != dec1.get("policy")):
            fail("decision names another mode or policy than decide_sent")
        st = dec1.get("stage") if stage is None else stage
        if dec1.get("stage") != st:
            fail("the decision names another stage than the run")
        decl = {r.get("key"): r for r in co if r.get("event") == "declare" and r.get("block") == b}
        for why in package_against_observe(pkg, obs[0] if len(obs) == 1 else None, decl):
            fail(why)
        for why in shadow_against_inputs(dec1, st):
            fail(why)
        value = (pkg.get("forecast") or {}).get("value_permille")
        if type(value) is int:
            for s in dec1.get("shadow") or []:
                for a in s.get("actions") or []:
                    if LP.decide(LP_POLICY[s.get("mode")], value, a.get("phase")) != a.get("action"):
                        fail(f"shadow decision of {s.get('mode')} differs from loop_v35.decide")
            own = next((s["actions"] for s in dec1.get("shadow") or [] if s.get("mode") == mode), None)
            if own != dec1.get("assigned"):
                fail("the assigned decision is not the shadow decision of its mode")
        if dsent and dsent[0]["seq"] < dec1["seq"]:
            fail("decision recorded after decision_sent")
        if ar and (not dsent or ar[0].get("message_sha256") != dsent[0].get("message_sha256")
                   or ar[0].get("decision_id") != did):
            fail("apply_received does not match decision_sent")
        if ar and [a.get("action") for a in ar[0].get("actions") or []] != [a.get("action") for a in
                                                                             dec1.get("assigned") or []]:
            fail("the executor's actions differ from the assigned decision")
        if dr and dr[0].get("decision_id") not in (None, did):
            fail("decide_reply names another decision")
        for r in applied:
            if r.get("decision_id") != did:
                fail("action_applied of another decision")
        for r in rot:
            if r.get("decision_id") != did:
                fail("rotation of another decision in the block")
    if refused:
        status = "refused"
    elif fails:
        status = "unbound"
    elif missing:
        status = "incomplete"
    elif execute is False:
        status = "recorded_not_executed"
    else:
        status = "complete"
    # executed: the decision was recorded, sent and received by the executor (a missing action_ack leaves the chain
    # incomplete and D unknown, but the decision acted)
    executed = (dec1 is not None and execute is True and bool(dsent) and bool(ar) and not refused)
    return {"status": status, "executed": executed, "execute": execute, "present": present,
            "expected": list(expected), "missing": missing, "failures": fails, "decision": dec1,
            "decision_id": did, "decide_received": drc[0] if drc else None, "action_ack": ack[0] if ack else None,
            "observe": obs[0] if obs else None, "load_forecast": lf[0] if lf else None,
            "forecast_received": frc[0] if frc else None, "decide_reply": dr[0] if dr else None,
            "refused": refused[0] if refused else None, "applied": applied, "rotations": rot}


LP_POLICY = {"K": "control_no_change", "P": "direct_rule", "D": "reference_phase", "F": "phase_rule"}


def forecast_of_block(ch: dict, target_side, srv: list, counts: dict) -> dict:
    lf = ch["load_forecast"]
    if lf is None:
        return {"present": False, "side": None, "target_side": target_side, "side_as_target": None,
                "coverage": "unknown", "actual_accepts": None, "error_accepts": None}
    h = AD.horizon_accepts(srv, lf["count_id"])
    actual = None if h is None else h["accepts"]
    frc, dec = ch["forecast_received"], ch["decision"]
    c = counts.get(lf["count_id"])
    return {"present": True, "forecast_id": lf["forecast_id"], "value_permille": lf["value_permille"],
            "interval_accepts": [lf["interval_low_accepts"], lf["interval_high_accepts"]],
            "interval_permille": [lf["interval_low_permille"], lf["interval_high_permille"]],
            "point_accepts": lf["point_accepts"], "side": lf["side"], "target_side": target_side,
            "side_as_target": lf["side"] == target_side,
            "received_before_decision": frc is not None and dec is not None and frc["seq"] < dec["seq"]
            and frc.get("forecast_id") == lf["forecast_id"],
            "horizon": h, "actual_accepts": actual, "coverage": FC.coverage_of(lf, actual),
            "error_accepts": FC.error_accepts(lf, actual),
            "count_check": None if c is None else {k: c[k] for k in ("ok", "window_ok", "answer_ok",
                                                                    "counted_accepts_precede")}}


def delay_of(ch: dict, u_ctl) -> dict:
    drc, ack = ch["decide_received"], ch["action_ack"]
    if not ch["executed"] or drc is None or ack is None:
        dec = ch["decision"]
        return {"state": "not_executed" if ch["execute"] is False or ch["refused"] else "unknown",
                "elapsed_ns": None, "decision_after_ns": None if drc is None or dec is None
                else dec["perf_ns"] - drc["perf_ns"], "uncertainty_ns": u_ctl, "limit_ns": V35.ACTION_DEADLINE_NS}
    d = ack["perf_ns"] - drc["perf_ns"]
    return {"state": V35.deadline_state(d, u_ctl), "elapsed_ns": d, "uncertainty_ns": u_ctl,
            "limit_ns": V35.ACTION_DEADLINE_NS, "clock_id": drc["clock_id"], "from": eid(drc), "to": eid(ack)}


def client_journal_of(clients: dict, task: str):
    """(records, None) of the one client journal of a task (its first ready or go record names the task), or (None,
    the reason) when there is no such journal or more than one."""
    found = [recs for recs in clients.values()
             if next((r for r in recs if r.get("event") in ("ready", "go")), {}).get("task") == task]
    if len(found) != 1:
        return None, f"{len(found)} journals of the client of the task"
    return found[0], None


def errors_of(b: str, ch: dict, j: dict, tasks: dict, fc: dict, bg_journal, rejects: dict, bg_reason=None) -> dict:
    """The row 'errors' of one block.  tasks: side -> declare record (the clients the closed table expects);
    bg_journal: the records of the background client of the declare_background of the block, or None (bg_reason: why
    not known); rejects: role -> rejects_by_block of that node journal.  A part whose journal is missing (or repeated)
    is null with the reason, and so is the count."""
    rej = {role: (rejects.get(role) or {}).get(b) or {"count": None, "reason": "no such journal"}
           for role in ("recipient", "service", "meter")}
    clients, client_why = {}, []
    for s, t in sorted(tasks.items()):
        recs, why = client_journal_of(j["clients"], t.get("task"))
        if recs is None:
            client_why.append(f"answers of the client of task {s}: {why}")
            continue
        clients[s] = sum(1 for r in recs if r.get("event") == "answer" and r.get("status") not in (200, 410))
    if bg_journal is None:
        bg_bad = None
        bg_why = f"background requests: {bg_reason or 'no journal of the background client of the block'}"
    else:
        bg_bad, bg_why = sum(1 for r in bg_journal if r.get("event") == "request" and r.get("status") != "ok"), None
    loop = {"forecast_failed": sum(1 for r in j["fore"] if r.get("event") == "forecast_failed"
                                   and r.get("block") == b),
            "decide_refused": ch["present"]["decide_refused"],
            "action_ack_not_ok": int(ch["action_ack"] is not None and ch["action_ack"].get("reply_status") != "ok"),
            "decide_reply_not_ok": int(ch["decide_reply"] is not None
                                       and ch["decide_reply"].get("reply_status") != "ok")}
    out = {"forecast_error_accepts": fc.get("error_accepts"), "reject_records": rej,
           "client_answers_not_200_or_410": None if client_why else sum(clients.values()),
           "client_journals": len(clients), "client_journals_expected": len(tasks),
           "background_requests_not_ok": bg_bad, "loop_error_replies": loop,
           "chain_records_missing": list(ch["missing"]), "chain_failures": list(ch["failures"])}
    unknown = [f"reject records of the {role}: {x['reason']}" for role, x in rej.items() if x["count"] is None]
    unknown += client_why + ([bg_why] if bg_why else [])
    out["count"] = None if unknown else (sum(x["count"] for x in rej.values()) + out["client_answers_not_200_or_410"]
                                         + bg_bad + sum(loop.values()) + len(ch["missing"]) + len(ch["failures"]))
    out["count_unknown_because"] = unknown
    return out


def background_journal_of(b: str, co: list, bg_of_key: dict):
    """(records, None) of the background client declared for block b (declare_background) by the five keys of the
    ready record of its journal, or (None, the reason)."""
    d = [r for r in co if r.get("event") == "declare_background" and r.get("block") == b]
    if len(d) != 1:
        return None, f"{len(d)} declare_background records of the block"
    found = bg_of_key.get(key5(d[0]), [])
    if len(found) != 1:
        return None, f"{len(found)} journals of the background client of the block"
    return found[0], None


def clock_start_order(b: str, co: list, tasks: dict) -> dict:
    """The order of the block start signal and the GO of the clients of block b in the coordinator journal
    (RULES['order']); tasks: side -> declare record."""
    mine = [r for r in co if r.get("block") == b and type(r.get("seq")) is int]
    reply = [r for r in mine if r.get("event") == "clock_start_reply"]
    go = [r for r in mine if r.get("event") == "go_sent"]
    cg = [r for r in mine if r.get("event") == "clients_go"]
    problems = []
    rep = reply[0] if len(reply) == 1 else None
    if rep is None:
        problems.append(f"{len(reply)} clock_start_reply records of the block")
    elif rep.get("reply_status") != 200:
        problems.append("the clock_start_reply of the block is not 200")
    if len(cg) != 1:
        problems.append(f"{len(cg)} clients_go records of the block")
    n = Counter(key5(r) for r in go)
    for s, t in sorted(tasks.items()):
        if n.get(key5(t), 0) != 1:
            problems.append(f"{n.get(key5(t), 0)} go_sent records for the client of task {s}")
    if set(n) - {key5(t) for t in tasks.values()}:
        problems.append("a go_sent names a task that is not declared in the block")
    if rep is not None and any(r["seq"] < rep["seq"] for r in go):
        problems.append("go_sent before the clock_start_reply of the block")
    if rep is not None and len(cg) == 1 and cg[0]["seq"] < rep["seq"]:
        problems.append("clients_go before the clock_start_reply of the block")
    if len(cg) == 1 and any(r["seq"] > cg[0]["seq"] for r in go):
        problems.append("go_sent after clients_go")
    return {"ok": not problems, "problems": problems, "clock_start_reply": None if rep is None else eid(rep),
            "go_sent": [eid(r) for r in go], "clients_go": eid(cg[0]) if len(cg) == 1 else None}


# ------------------------------------------------------------------ one run

def _one(items: dict, what: str):
    if len(items) != 1:
        raise AD.Refused(f"exactly one {what} journal is required, found {len(items)}")
    return next(iter(items.values()))


def recount_run(rundir) -> dict:
    """Everything of one run directory (triple-NN); see the module docstring."""
    rundir = Path(rundir)
    out = {"run": rundir.name, "evidence_kind": EVIDENCE}
    try:
        loaded = AD.load_v38(rundir)
    except AD.Refused as exc:
        out.update(read_refusal=str(exc), blocks=[])
        return out
    try:
        co = _one(AD.records_of(loaded, "coordinator"), "coordinator")
    except AD.Refused as exc:
        out.update(read_refusal=str(exc), blocks=[])
        return out
    j = {"co": co}
    try:
        j["rec"] = _one(AD.records_of(loaded, "recipient"), "recipient")
        j["srv"] = _one(AD.records_of(loaded, "service"), "service")
        j["meter"] = _one(AD.records_of(loaded, "meter"), "meter")
        j["ctrl"] = _one(AD.records_of(loaded, "controller"), "controller")
        j["exe"] = _one(AD.records_of(loaded, "executor"), "executor")
        j["fore"] = _one(AD.records_of(loaded, "forecaster"), "forecaster")
    except AD.Refused as exc:
        out.update(read_refusal=str(exc), blocks=_refused_blocks(co, str(exc)))
        return out
    j["clients"] = AD.records_of(loaded, "client")
    bgs = AD.records_of(loaded, "background")
    rs = next((r for r in co if r.get("event") == "run_start"), {})
    stage = rs.get("stage")
    out.update(run_id=rs.get("run_id"), stage=stage, run_kind=rs.get("run_kind"), execute=rs.get("execute"),
               triple=rs.get("triple"), plan_sha256=rs.get("plan_sha256"))
    out["problems_v38"] = AD.problems_v38(loaded)
    order = [r["block"] for r in sorted((r for r in co if r.get("event") == "declare_block"), key=lambda r: r["order"])]
    out["reject_records"], rejects = {}, {}
    for role, name in (("recipient", "rec"), ("service", "srv"), ("meter", "meter")):
        rejects[role], after = rejects_by_block(j[name], order)
        out["reject_records"][role] = {"total": sum(1 for r in j[name] if r.get("event") == "reject"),
                                       "by_block": {b: rejects[role][b] for b in order},
                                       "after_the_last_cut": len(after),
                                       "rule": "position between the cut records of the journal"}
    for role, name in (("executor", "exe"), ("forecaster", "fore"), ("controller", "ctrl")):
        out["reject_records"][role] = {"total": sum(1 for r in j[name] if r.get("event") == "reject"),
                                       "rule": "a loop journal has no cut: its rejects are not assigned to a block"}
    cpu = cpu_by_block(j["srv"], order)
    out["observe_check"] = AD.observe_check(j["rec"])
    obs_check = {x["event_id"]: x for x in out["observe_check"]}
    counts = {c["count_id"]: c for c in AD.count_check(j["srv"])}
    rb = AD.rotation_binding(j["exe"], j["rec"])
    out["rotation_binding"] = {"bindings": len(rb["bindings"]),
                               "all_confirmed_and_matching": all(x["confirmed"] and x["rotation_seq_matches"]
                                                                 for x in rb["bindings"]),
                               "unbound_rotations": rb["unbound_rotations"]}
    final = final_recount(rundir)
    sep = separate_background(final["journals"] or loaded["journals"])
    out["background"] = {**{k: v for k, v in sep.items() if k not in ("background_accept_ids",)},
                         "base": background_against_base(sep, final["result"])}
    res = final["result"]
    out["recount"] = {"base": {"program": B38.BASE_PROGRAM, "sha256": B38.BASE_SHA256, "loader": B38.LOADER,
                               "loader_sha256": B38.program_sha256(),
                               "substitutions_final73": [{"from": a, "to": b, "count": c} for a, b, c in F73.SUBST73],
                               "final73_sha256": F73.program_sha256()},
                      "rule": F73.RULE, "passes": final["passes"], "refusal": final["refusal"],
                      "integrity_accepted": None if res is None else res["integrity"]["accepted"],
                      "journals_without_integrity": None if res is None else
                      res["integrity"]["journals_without_integrity"],
                      "failures": [] if res is None else [
                          {"kind": f["kind"], "event_id": f.get("event_id"), "detail": f.get("detail")}
                          for f in res["integrity"]["failures"]],
                      "block_files_given_to_the_base": False}
    oc = outcomes_of(final)
    pre = preliminary_rows(rundir, co, res)
    try:
        refrun = REF.check_run(rundir)
        ref_rows = {x["block"]: x for x in refrun["blocks"]}
        out["reference"] = {"agrees": refrun["agrees"], "differences": refrun["differences"]}
    except (AD.Refused, KeyError, ValueError, TypeError) as exc:
        ref_rows = {}
        out["reference"] = {"agrees": None, "refusal": f"{type(exc).__name__}: {exc}"}
    u_ctl = _u(j["ctrl"], "perf_counter")
    bg_of_key = {}
    for recs in bgs.values():
        ready = next((r for r in recs if r.get("event") == "ready"), {})
        bg_of_key.setdefault(key5(ready), []).append(recs)
    decl = [r for r in co if r.get("event") == "declare"]
    blocks = []
    for d in sorted((r for r in co if r.get("event") == "declare_block"), key=lambda r: r["order"]):
        b = d["block"]
        tasks = {SIDE[r["side"]]: r for r in decl if r.get("block") == b}
        ch = chain_of(b, j, stage)
        fc = forecast_of_block(ch, d.get("target_side"), j["srv"], counts)
        not_exec = not ch["executed"]
        bg_recs, bg_why = background_journal_of(b, co, bg_of_key)
        dec1 = ch["decision"]
        recorded = dec1 is not None and isinstance(dec1.get("package"), dict) \
            and SC38.package_sha256(dec1["package"]) == dec1.get("package_sha256")
        row = {"control": d["control"], "block": b, "order": d["order"], "triple": d.get("triple"),
               "position": d.get("position"), "pilot_mode": d.get("pilot_mode"), "policy": d.get("policy"),
               "cell": d.get("cell"), "b_state": d.get("b_state"), "rate": d.get("rate"),
               "target_side": d.get("target_side"), "stage": stage, "run": rundir.name,
               "decision": {"status": ch["status"], "executed": ch["executed"], "decision_id": ch["decision_id"],
                            "label": None if ch["executed"] else "не исполнен",
                            "package_sha256": dec1.get("package_sha256") if recorded else None},
               "chain": {k: ch[k] for k in ("status", "missing", "failures", "expected", "present")},
               "forecast": fc, "delay": delay_of(ch, u_ctl), "preliminary": pre.get(b),
               "clock_start_order": clock_start_order(b, co, tasks),
               "load": {"count_accepts": (ch["load_forecast"] or {}).get("accepts"),
                        "background_accepts": (sep["per_block"].get(b) or {}).get("accepts", 0),
                        "background_requests": None if bg_recs is None else
                        sum(1 for r in bg_recs if r.get("event") == "request"),
                        "cpu_service": cpu.get(b) or {"status": "unknown", "reason": "no cut of the block"}},
               "tasks": {}}
        ob = ch["observe"]
        oc_ = obs_check.get(eid(ob)) if ob is not None else None
        row["observe"] = None if oc_ is None else {k: oc_[k] for k in ("matches_journal", "digest_ok",
                                                                         "line_clock_ok", "line_clock")}
        dec = ch["decision"] or {}
        assigned = {a["key"]: a for a in dec.get("assigned") or []}
        pkg_tasks = {t["key"]: t for t in (dec.get("package") or {}).get("tasks") or []}
        refb = (ref_rows.get(b) or {}).get("tasks") or {}
        side_of_key = {tasks[s]["key"]: s for s in tasks}
        row["shadow"] = {}
        for sh in dec.get("shadow") or []:
            for x in sh.get("actions") or []:
                if x.get("key") in side_of_key:
                    row["shadow"].setdefault(side_of_key[x["key"]], {})[sh.get("mode")] = x.get("action")
        for s in ("A", "B"):
            t = tasks.get(s)
            if t is None:
                continue
            k5 = key5(t)
            o = (oc.get(b) or {}).get(s)
            outcome = o["outcome"] if o else "unknown"
            reason = o["reason"] if o else ("read_refusal" if final["refusal"] else "no_recount")
            cmp_outcome, cmp_reason = (outcome, reason) if not not_exec else ("unknown", "not_executed")
            a = assigned.get(t["key"])
            mine_rot = [r for r in ch["rotations"] if key5(r) == k5]
            rot = mine_rot[0] if len(mine_rot) == 1 else None
            applied = next((r for r in ch["applied"] if r.get("key") == t["key"]), None)
            bind = next((x for x in rb["bindings"] if x["key"] == t["key"]
                         and x["rotation"] == (None if rot is None else eid(rot))), None)
            action = None if a is None else a.get("action")
            exec_row = {"action": action, "phase_input": None if a is None else a.get("phase"),
                        "action_applied": None if applied is None else applied.get("action"),
                        "confirmed": None if applied is None else applied.get("confirmed"),
                        "rotations_of_the_block": len(mine_rot), "rotation": None if rot is None else eid(rot),
                        "binding_ok": None if action != "switch_variant" else
                        bool(bind and bind["confirmed"] and bind["rotation_seq_matches"]),
                        "rotation_without_switch_variant": bool(mine_rot) and action != "switch_variant",
                        "position": position_of(j["rec"], k5, None if ob is None else ob["seq"],
                                                None if rot is None else rot["seq"]),
                        "rotation_after_observe": None if rot is None or ob is None else rot["seq"] > ob["seq"]}
            loss = losses_of(j["rec"], k5, M38F.DEADLINE_NS)
            client, client_why = client_journal_of(j["clients"], t["task"])
            loss["client_answers_410"] = None if client is None else sum(
                1 for r in client if r.get("event") == "answer" and r.get("status") == 410)
            loss["agrees_with_client"] = None if client is None else loss["client_answers_410"] == loss["refusals_410"]
            loss["client_journal"] = client_why or "one"
            rt = refb.get(t["key"]) or {}
            if stage == 2:
                lab_ = (pkg_tasks.get(t["key"]) or {}).get("label")
                lab = lab_ if isinstance(lab_, dict) else {}
                label, label_reason, label_kind = lab.get("value"), lab.get("reason"), "estimator"
                label_recorded = recorded and isinstance(lab_, dict) and "value" in lab_
            else:
                label = (dec.get("diagnostic_reference") or {}).get(t["key"])
                label_reason, label_kind = None, "diagnostic_reference (input of Д)"
                label_recorded = recorded and t["key"] in (dec.get("diagnostic_reference") or {})
            ref = rt.get("reference")
            agreement = ("reference_unknown" if ref is None else "label_none" if label is None
                         else "agree" if label == ref else "disagree")
            snap = next((x for x in (ob or {}).get("tasks") or [] if (x.get("session"), x.get("task"),
                                                                       x.get("operation")) == k5[2:]), None)
            pt = pkg_tasks.get(t["key"]) or {}
            registration = {"complete": None if snap is None else snap.get("lines_complete"),
                            "reason": "no observe of the block" if snap is None else snap.get("lines_reason"),
                            "lines": None if snap is None else len(snap.get("lines") or []),
                            "package_equals_observe": None if snap is None or not pt else all(
                                pt.get(f) == snap.get(f) for f in ("lines", "lines_complete", "lines_reason"))}
            row["tasks"][s] = {
                "key": t["key"], "template": t.get("template"), "task": t["task"],
                "outcome": cmp_outcome, "outcome_reason": cmp_reason, "recount_outcome": outcome,
                "recount_reason": reason, "recount": None if o is None else o["recount"],
                "losses": loss if not not_exec else {**loss, "comparison": "unknown (not_executed)"},
                "execution": exec_row, "registration": registration,
                "label": {"kind": label_kind, "value": label, "reason": label_reason, "reference": ref,
                          "agreement": agreement, "explain": rt.get("explain"), "recorded": label_recorded}}
        row["load"]["norm_3_4"] = {s: (t.get("recount") or {}).get("norm") for s, t in row["tasks"].items()}
        joint35 = (oc.get(b) or {}).get("_joint35") or {}
        oa = row["tasks"].get("A", {}).get("outcome", "unknown")
        ob_ = row["tasks"].get("B", {}).get("outcome", "unknown")
        mark, why = joint_mark(oa, ob_)
        row["joint"] = {"A": oa, "B": ob_, "mark": mark, "mark_reason": why,
                        "mark_rule_1_of_the_recount": joint35.get("mark_rule_1")}
        row["errors"] = errors_of(b, ch, j, {s: tasks[s] for s in tasks}, fc, bg_recs, rejects, bg_why)
        row["usable_3_5"] = ch["status"] == "complete" and row["delay"]["state"] == "held"
        if stage == 2:
            row["estimator"] = estimator_of_block(b, ch, j["ctrl"], co, rs.get("run_kind"))
        blocks.append(row)
    out["blocks"] = blocks
    return out


def bridge_order(b: str, co: list, ctrl: list) -> list:
    """The order of the bridge of block b (PILOT132.md, item 1; RULES['order']): the estimator_prepare_reply of the
    block with ready true before its block_start and its background_go (coordinator journal), and the controller's
    estimator_prepare of the block before its decide_received."""
    out = []
    mine = [r for r in co if r.get("block") == b and type(r.get("seq")) is int]
    rep = [r for r in mine if r.get("event") == "estimator_prepare_reply"]
    if len(rep) != 1:
        out.append(f"{len(rep)} estimator_prepare_reply records of the block")
    else:
        if rep[0].get("ready") is not True:
            out.append("the estimator was not ready before the block (estimator_prepare_reply)")
        for ev in ("block_start", "background_go"):
            x = [r for r in mine if r.get("event") == ev]
            if len(x) != 1:
                out.append(f"{len(x)} {ev} records of the block")
            elif rep[0]["seq"] > x[0]["seq"]:
                out.append(f"estimator_prepare_reply after {ev}")
    prep = [r for r in ctrl if r.get("event") == "estimator_prepare" and r.get("block") == b]
    drc = [r for r in ctrl if r.get("event") == "decide_received" and r.get("block") == b]
    if len(prep) != 1:
        out.append(f"{len(prep)} estimator_prepare records of the block")
    elif len(drc) == 1 and prep[0]["seq"] > drc[0]["seq"]:
        out.append("estimator_prepare after decide_received")
    return out


def estimator_of_block(b: str, ch: dict, ctrl: list, co=None, run_kind=None) -> dict:
    """Stage 2: the records of the bridge of one block against the package (the labels), the input recomputed from
    the registered lines of the package (estimator_v38.registration_of_task, clean_registration, until_of), the age at
    use against the time of the exchange with the estimator, and the order of the bridge (bridge_order).  co: the
    coordinator journal (the bridge is configured iff it holds estimator_declared); None: not given, the bridge is
    taken as configured and its order is not checked.  run_kind: the run_kind of run_start; a block without the bridge
    is accepted only in a run of kind test, in a run of another kind (trial, main, or None: not named) it is a problem
    (RULES['bridge'])."""
    prep = [r for r in ctrl if r.get("event") == "estimator_prepare" and r.get("block") == b]
    est = [r for r in ctrl if r.get("event") == "estimate" and r.get("block") == b]
    end = [r for r in ctrl if r.get("event") == "estimator_end" and r.get("block") == b]
    configured = co is None or any(r.get("event") == "estimator_declared" for r in co)
    out = {"configured": configured,
           "prepare": None if not prep else {k: prep[0].get(k) for k in ("status", "reason", "elapsed_ns")},
           "estimate": None, "end": None if not end else {k: end[0].get(k) for k in ("returncode", "killed")},
           "problems": []}
    dec = ch["decision"]
    if not configured:
        # stage 2 without the bridge: only a test run; no record of the bridge, every label 'нет' (not configured)
        if run_kind != "test":
            out["problems"].append(f"stage-2 run of kind {run_kind} without the bridge")
        if prep or est or end:
            out["problems"].append("records of the bridge without estimator_declared in the coordinator journal")
        for t in ((dec or {}).get("package") or {}).get("tasks") or []:
            lab = (t.get("label") if isinstance(t, dict) else None) or {}
            if lab.get("value") is not None or lab.get("reason") != CT.ESTIMATOR_ABSENT:
                out["problems"].append(f"a label of the package is not 'нет' ({CT.ESTIMATOR_ABSENT})")
                break
        out["ok"] = not out["problems"]
        return out
    if co is not None:
        out["problems"] += bridge_order(b, co, ctrl)
    if len(est) != 1:
        out["problems"].append(f"{len(est)} estimate records of the block")
        out["ok"] = False
        return out
    e = est[0]
    out["estimate"] = {k: e.get(k) for k in ("status", "reason", "elapsed_ns", "send_elapsed_ns", "input_sha256",
                                             "reply_sha256")}
    if dec is None:
        out["problems"].append("no decision of the block")
        out["ok"] = False
        return out
    if e["seq"] > dec["seq"]:
        out["problems"].append("estimate recorded after the decision")
    # the age at use runs from the sending of observe to the use after the reply of the estimator (controller clock)
    el, sel = e.get("elapsed_ns"), e.get("send_elapsed_ns")
    if e.get("status") == "ok":
        orc = [r for r in ctrl if r.get("event") == "observe_received" and r.get("block") == b]
        frc = ch.get("forecast_received")
        if type(sel) is not int:
            out["problems"].append("no time of the exchange with the estimator (send_elapsed_ns)")
        elif type(el) is int and el < sel:
            out["problems"].append("the age at use is shorter than the exchange with the estimator")
        elif (type(el) is int and len(orc) == 1 and frc is not None and type(orc[0].get("perf_ns")) is int
              and type(frc.get("perf_ns")) is int and el < frc["perf_ns"] - orc[0]["perf_ns"] + sel):
            out["problems"].append("the age at use does not cover the forecast and the exchange with the estimator "
                                   "after observe")
    pkg = dec.get("package") or {}
    by_key = {t.get("key"): t for t in pkg.get("tasks") or []}
    labels = {x.get("key"): x for x in e.get("labels") or []}
    for k, t in by_key.items():
        lab, x = t.get("label") or {}, labels.get(k) or {}
        if (lab.get("value"), lab.get("reason"), lab.get("age_bound_ns")) != (x.get("label"), x.get("reason"),
                                                                             x.get("age_bound_ns")):
            out["problems"].append("the label in the package differs from the record estimate")
        if x.get("phase") != x.get("label"):
            out["problems"].append("the phase input differs from the label at use")
    inp = e.get("input")
    if isinstance(inp, dict):
        until = ES.until_of(pkg.get("observe"))
        if inp.get("until_ns") != until:
            out["problems"].append("until_ns of the input differs from line_clock of the observe")
        rows = {r.get("task"): r for r in inp.get("tasks") or [] if isinstance(r, dict)}
        aliases = e.get("aliases") or {}
        if sorted(aliases.values(), key=str) != sorted(by_key, key=str) or set(aliases) != set(rows):
            out["problems"].append("the aliases do not name the tasks of the package one to one")
        for alias, key in aliases.items():
            want = ES.clean_registration(ES.registration_of_task(by_key.get(key)), until) if type(until) is int \
                else {"complete": False, "events": []}
            got = rows.get(alias) or {}
            if (got.get("complete"), got.get("events")) != (want["complete"], want["events"]):
                out["problems"].append("the input of a task is not its registration of lines")
        words = json.dumps(inp, sort_keys=True)
        if any(k in words for k in by_key) or any(w in words for w in ("regular", "additional", "attempt", "probe",
                                                                       "renew", "part", "template")):
            out["problems"].append("the input names a key, a role or a command")
    out["ok"] = not out["problems"]
    return out


def _refused_blocks(co, why) -> list:
    rows = []
    for d in sorted((r for r in co if r.get("event") == "declare_block"), key=lambda r: r["order"]):
        rows.append({"control": d["control"], "block": d["block"], "order": d["order"], "triple": d.get("triple"),
                     "pilot_mode": d.get("pilot_mode"), "cell": d.get("cell"), "b_state": d.get("b_state"),
                     "rate": d.get("rate"), "target_side": d.get("target_side"),
                     "decision": {"status": "read_refusal", "executed": False, "label": "не исполнен"},
                     "tasks": {SIDE[r["side"]]: {"outcome": "unknown", "outcome_reason": "read_refusal",
                                                 "key": r.get("key")} for r in co
                               if r.get("event") == "declare" and r.get("block") == d["block"]},
                     "usable_3_5": False, "read_refusal": why})
    return rows


# ------------------------------------------------------------------ comparison by cells

def _b_category(x, y, mx, my) -> str:
    if "unknown" in (x, y):
        return "at_least_one_unknown"
    if x == y:
        return "same"
    if x == "not_delivered_confirmed" and y == "delivered":
        return f"B_stopped_only_in_{mx}"
    if y == "not_delivered_confirmed" and x == "delivered":
        return f"B_stopped_only_in_{my}"
    return "differ"


def _loss_value(row, measure):
    a = (row.get("tasks") or {}).get("A") or {}
    if not (row.get("decision") or {}).get("executed") or "losses" not in a:
        return None
    return a["losses"].get(measure)


def _loss_category(x, y, mx, my) -> str:
    if x is None or y is None:
        return "at_least_one_unknown"
    if x == y:
        return "same"
    return f"fewer_A_losses_in_{mx}" if x < y else f"fewer_A_losses_in_{my}"


def _neutral_value(row, q):
    t = row.get("tasks") or {}
    if q == "A_outcome":
        v = (t.get("A") or {}).get("outcome")
        return None if v in (None, "unknown") else v
    if q == "forecast_side":
        return (row.get("forecast") or {}).get("side")
    if q == "coverage":
        v = (row.get("forecast") or {}).get("coverage")
        return None if v in (None, "unknown") else v
    if q in ("label_A", "label_B"):
        lab = ((t.get(q[-1]) or {}).get("label") or {})
        return None if lab.get("reference") is None else (lab.get("value"), lab.get("reference"))
    if q == "delay":
        v = (row.get("delay") or {}).get("state")
        return None if v in (None, "unknown", "not_executed") else v
    if q in ("position_A", "position_B"):
        return ((t.get(q[-1]) or {}).get("execution") or {}).get("position")
    if q == "errors":
        return (row.get("errors") or {}).get("count")
    if q == "cpu_service":
        c = (row.get("load") or {}).get("cpu_service") or {}
        return c.get("cpu_ns") if c.get("status") == "measured" else None
    if q in ("registration_A", "registration_B"):
        reg = (t.get(q[-1]) or {}).get("registration") or {}
        if reg.get("complete") is None:
            return None
        return "complete" if reg["complete"] else reg.get("reason")
    return None


def _neutral_category(x, y) -> str:
    if x is None or y is None:
        return "at_least_one_unknown"
    return "same" if x == y else "differ"


def _signature(row, stage):
    """Side of the forecast and the labels of the tasks (stage 1: the reference of the checker; stage 2: the label of
    the estimator recorded in the package, 'нет' a value of its own) of one block, or None when the package is not
    recorded or the side or a label is not known (RULES['equal_triples'])."""
    if not (row.get("decision") or {}).get("package_sha256"):
        return None
    side = (row.get("forecast") or {}).get("side")
    if side not in ("low", "high"):
        return None
    t = row.get("tasks") or {}
    labs = []
    for s in ("A", "B"):
        lab = (t.get(s) or {}).get("label") or {}
        if stage == 1:
            v = lab.get("reference")
            if v is None:
                return None
        else:
            if lab.get("recorded") is not True:
                return None
            v = "нет" if lab.get("value") is None else lab["value"]
        labs.append(v)
    return side, tuple(labs)


def compare(rows: list, stage: int, triples=None, cells=None) -> dict:
    """Per cell and pair of modes, over the triples of the cell (all, or the given numbers); cells: the cells of the
    frame, each shown even without a triple in the given numbers."""
    by = {c: {} for c in cells or ()}
    for r in rows:
        if triples is not None and r.get("triple") not in triples:
            continue
        by.setdefault(r.get("cell"), {}).setdefault(r.get("triple"), {})[r.get("pilot_mode")] = r
    out = {}
    for cell in sorted(by):
        ts = by[cell]
        cell_out = {"triples": len(ts), "pairs": {}}
        for mx, my in PAIRS[stage]:
            pair = {"B_outcome": Counter(), **{m: Counter() for m in LOSS_MEASURES}, **{q: Counter() for q in NEUTRAL}}
            for n, modes in sorted(ts.items()):
                x, y = modes.get(mx), modes.get(my)
                if x is None or y is None:
                    for k in pair:
                        pair[k]["at_least_one_unknown"] += 1
                    continue
                pair["B_outcome"][_b_category(x["tasks"].get("B", {}).get("outcome", "unknown"),
                                              y["tasks"].get("B", {}).get("outcome", "unknown"), mx, my)] += 1
                for m in LOSS_MEASURES:
                    pair[m][_loss_category(_loss_value(x, m), _loss_value(y, m), mx, my)] += 1
                for q in NEUTRAL:
                    pair[q][_neutral_category(_neutral_value(x, q), _neutral_value(y, q))] += 1
            cell_out["pairs"][f"{mx}-{my}"] = {k: {**dict(sorted(v.items())), "of": len(ts)} for k, v in pair.items()}
        tables = {}
        for m in STAGE_MODES[stage]:
            tab, marks = Counter(), Counter()
            for modes in ts.values():
                r = modes.get(m)
                if r is None:
                    continue
                tab[f"A={r['tasks'].get('A', {}).get('outcome', 'unknown')}|B="
                    f"{r['tasks'].get('B', {}).get('outcome', 'unknown')}"] += 1
                marks[(r.get("joint") or {}).get("mark", "open")] += 1
            tables[m] = {"A_x_B": dict(sorted(tab.items())), "joint_mark_3_5": dict(sorted(marks.items())),
                         "of": len(ts)}
        cell_out["joint_tables"] = tables
        sigs = {n: [_signature(r, stage) for r in modes.values()] if len(modes) == 3 else [None]
                for n, modes in ts.items()}
        unknown = sorted(n for n, s in sigs.items() if None in s)
        same = sorted(n for n, s in sigs.items() if None not in s and len(set(s)) == 1)
        differ = sorted(n for n in sigs if n not in unknown and n not in same)
        cell_out["triples_with_equal_side_and_labels"] = frac(len(same), len(ts))
        cell_out["triples_equal"] = same
        cell_out["triples_with_differing_side_or_labels"] = frac(len(differ), len(ts))
        cell_out["triples_differing"] = differ
        cell_out["triples_with_unknown_side_or_labels"] = frac(len(unknown), len(ts))
        cell_out["triples_unknown"] = unknown
        out[cell] = cell_out
    return out


def decision_gap(row: dict, side: str):
    """None when the shadow decisions of the task of side are recorded in the row, else the reason: the reason of the
    frame (run_absent, read_refusal), decide_refused, no_decision_record, task_not_declared or
    no_shadow_decision_of_the_task."""
    if (row.get("shadow") or {}).get(side):
        return None
    frame = (row.get("frame") or {}).get("reason")
    if frame:
        return frame
    if side not in (row.get("tasks") or {}):
        return "task_not_declared"
    dec = row.get("decision") or {}
    if dec.get("status") == "refused":
        return "decide_refused"
    if dec.get("decision_id") is None:
        return "no_decision_record"
    return "no_shadow_decision_of_the_task"


def trial_view(rows: list, stage: int) -> dict:
    """For runs whose decisions were recorded and not executed: per cell over every task of every planned block (the
    denominator: two per row), per pair the tasks whose shadow actions differ, those whose actions are the same and
    those without a decision; the reasons of the tasks without a decision; the table label x reference, with the tasks
    without a decision as the category 'no_decision (reason)'."""
    out = {}
    for r in rows:
        cell = out.setdefault(r.get("cell"), {"tasks": 0, "pairs": {f"{a}-{b}": Counter() for a, b in PAIRS[stage]},
                                              "no_decision": Counter(), "label_x_reference": Counter()})
        for s in ("A", "B"):                           # every task of every planned block of the cell
            cell["tasks"] += 1
            gap = decision_gap(r, s)
            if gap is not None:
                cell["no_decision"][gap] += 1
                for p in cell["pairs"].values():
                    p["no_decision"] += 1
                cell["label_x_reference"][f"{s}:no_decision ({gap})"] += 1
                continue
            acts = r["shadow"][s]
            for a, b in PAIRS[stage]:
                cell["pairs"][f"{a}-{b}"]["differ" if acts.get(a) != acts.get(b) else "same"] += 1
            lab = ((r.get("tasks") or {}).get(s) or {}).get("label") or {}
            cell["label_x_reference"][f"{s}:{lab.get('value')}|{lab.get('reference')}"] += 1
    return {c: {"tasks": x["tasks"],
                "pairs": {k: {cat: frac(v[cat], x["tasks"]) for cat in ("differ", "same", "no_decision")}
                          for k, v in x["pairs"].items()},
                "no_decision": {"tasks": frac(sum(x["no_decision"].values()), x["tasks"]),
                                "reasons": dict(sorted(x["no_decision"].items()))},
                "label_x_reference": {**dict(sorted(x["label_x_reference"].items())), "of": x["tasks"]}}
            for c, x in sorted(out.items())}


EXPECTED_MEASURES = {"B_outcome": ("B_outcome",), "A_loss": ("refusals_410", "renewals"), "A_outcome": ("A_outcome",)}


EXPECTED_FIELD = {"refusals_410": "A_refusals_410", "renewals": "A_renewals"}


def expected_category(modes: dict, mx: str, my: str, key: str) -> str:
    """The category of the comparison of the pair (mx, my) on measure key that the modes of the table of expectations
    imply (the functions of the comparison applied to the values of the table): same for a zero, e.g. c2 К-П
    B_stopped_only_in_P and fewer_A_losses_in_K."""
    x, y = modes[mx], modes[my]
    if key == "B_outcome":
        return _b_category(x["B_outcome"], y["B_outcome"], mx, my)
    if key == "A_outcome":
        return _neutral_category(x["A_outcome"], y["A_outcome"])
    return _loss_category(x[EXPECTED_FIELD[key]], y[EXPECTED_FIELD[key]], mx, my)


def against_expectations(cmp: dict, stage: int) -> dict:
    """The observed counts next to the table of expectations, cell by cell, with both kinds of zeros; A_loss (one 410
    and one renewal where a mode rotates A) is checked by refusals_410 and by renewals, each in a row of its own.  Per
    row (RULES['expectations']): the expected category, the triples that show it, contradict it (known values, another
    category) or have an unknown; matches_expectation true iff every triple shows it, false iff one contradicts it,
    else null (not determined)."""
    exp = EXP.table()["stages"][str(stage)]
    out = {}
    for cell, e in exp["cells"].items():
        c = cmp.get(cell)
        rows = {}
        for pair, measures in e["pairs"].items():
            mx, my = pair.split("-")
            for meas, x in measures.items():
                for key in EXPECTED_MEASURES[meas]:
                    want = expected_category(e["modes"], mx, my, key)
                    got = (((c or {}).get("pairs") or {}).get(pair) or {}).get(key)
                    n = (c or {}).get("triples", 0)
                    same = (got or {}).get("same", 0)
                    hit = (got or {}).get(want, 0)
                    unknown = (got or {}).get("at_least_one_unknown", 0)
                    against = n - hit - unknown
                    name = f"{pair} {meas}" if key == meas else f"{pair} {meas}:{key}"
                    if got is None or n == 0:
                        matches, why = None, "no triple of the cell in the frame"
                    elif against > 0:
                        matches, why = False, None
                    elif unknown > 0:
                        matches, why = None, f"{unknown} of {n} triples with at least one unknown"
                    else:
                        matches, why = True, None
                    rows[name] = {"expected": x["expected"], "zero_kind": x["zero_kind"], "measure": key,
                                  "expected_category": want, "as_expected": frac(hit, n),
                                  "contradicting": frac(against, n), "at_least_one_unknown": frac(unknown, n),
                                  "same": frac(same, n), "differ": frac(n - same - unknown, n),
                                  "matches_expectation": matches, "not_determined_because": why}
        out[cell] = rows
    return out


# ------------------------------------------------------------------ the frame: the plan

def read_plan(path: Path) -> dict:
    raw = Path(path).read_bytes()
    try:
        plan = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AD.Refused(f"plan.json cannot be read ({type(exc).__name__})") from None
    if not isinstance(plan, dict) or plan.get("format") != "plan-v38" or plan.get("stage") not in STAGE_MODES:
        raise AD.Refused("plan.json is not a plan of plan_v38.py")
    return {"plan": plan, "sha256": sha(raw)}


def absent_row(pb: dict, triple: dict, stage: int, reason: str, detail: str, run=None) -> dict:
    """The row of a planned block without a readable run: 'не исполнен', every quantity unknown, in the denominator."""
    task = {"outcome": "unknown", "outcome_reason": reason, "recount_outcome": None, "losses": None,
            "execution": {"position": None},
            "label": {"value": None, "reason": reason, "reference": None, "agreement": "reference_unknown"},
            "registration": {"complete": None, "reason": reason}}
    return {"control": pb["control"], "block": None, "order": pb["order"], "triple": pb["triple"],
            "position": pb["position"], "pilot_mode": pb["mode"], "policy": pb["policy"], "cell": pb["cell"],
            "b_state": pb["b_state"], "rate": pb["rate"], "target_side": triple.get("target_side"), "stage": stage,
            "run": run, "frame": {"reason": reason, "detail": detail},
            "decision": {"status": reason, "executed": False, "decision_id": None, "label": "не исполнен"},
            "chain": None, "forecast": {"present": False, "side": None, "side_as_target": None, "coverage": "unknown",
                                        "target_side": triple.get("target_side")},
            "delay": {"state": "not_executed"}, "preliminary": None,
            "clock_start_order": {"ok": None, "problems": [], "reason": reason},
            "load": {"cpu_service": {"status": "unknown", "reason": reason}}, "observe": None, "shadow": {},
            "tasks": {"A": dict(task), "B": dict(task)},
            "joint": {"A": "unknown", "B": "unknown", "mark": "open", "mark_reason": "a goal is unknown"},
            "errors": {"count": None, "count_unknown_because": [reason]}, "usable_3_5": False}


def frame_rows(plan: dict, plan_sha: str, triple: dict, run) -> list:
    """The rows of the planned blocks of one triple from the recount of its run (None: no run directory)."""
    planned = sorted((b for b in plan["blocks"] if b["triple"] == triple["triple"]), key=lambda b: b["position"])
    if run is None:
        return [absent_row(pb, triple, plan["stage"], "run_absent", f"no directory triple-{triple['triple']:02d}")
                for pb in planned]
    why = run.get("read_refusal")
    if why is None and run.get("plan_sha256") != plan_sha:
        why = "run_start names another plan (plan_sha256)"
    if why is None and run.get("triple") != triple["triple"]:
        why = "run_start names another triple"
    if why is not None:
        return [absent_row(pb, triple, plan["stage"], "read_refusal", why, run.get("run")) for pb in planned]
    by = {(r.get("position"), r.get("pilot_mode")): r for r in run.get("blocks") or []}
    out = []
    for pb in planned:
        r = by.get((pb["position"], pb["mode"]))
        if r is None or (r.get("cell"), r.get("policy"), r.get("control")) != (pb["cell"], pb["policy"],
                                                                              pb["control"]):
            out.append(absent_row(pb, triple, plan["stage"], "read_refusal",
                                  "the run does not declare this planned block", run.get("run")))
        else:
            out.append({**r, "frame": {"reason": None, "detail": None}})
    return out


def evaluate_evidence(evdir) -> dict:
    """The recount of a directory of coordinator_v38 (plan.json and triple-NN/) or of one run directory, in the
    frame of its plan (see the module docstring, item 0)."""
    evdir = Path(evdir)
    if not (evdir / "plan.json").is_file():
        raise AD.Refused("no plan.json in the directory: the frame of the denominators is the plan")
    P = read_plan(evdir / "plan.json")
    plan, plan_sha, stage = P["plan"], P["sha256"], P["plan"]["stage"]
    by_n = {t["triple"]: t for t in plan["triples"]}
    runs, outside = {}, []
    if (evdir / "journals").is_dir():                      # one run directory: the frame is its triple
        run = recount_run(evdir)
        n = run.get("triple")
        if n not in by_n and evdir.name.startswith("triple-") and evdir.name[7:].isdigit():
            n = int(evdir.name[7:])
        if n not in by_n:
            raise AD.Refused("the run names no triple of its plan")
        chosen, runs[n] = [by_n[n]], run
    else:
        chosen = list(plan["triples"])
        names = {f"triple-{t['triple']:02d}": t["triple"] for t in chosen}
        for t in chosen:
            d = evdir / f"triple-{t['triple']:02d}"
            runs[t["triple"]] = recount_run(d) if d.is_dir() else None
        outside = sorted(p.name for p in evdir.glob("triple-*") if p.is_dir() and p.name not in names)
    rows = [row for t in chosen for row in frame_rows(plan, plan_sha, t, runs.get(t["triple"]))]
    cells = sorted({t["cell"] for t in chosen})
    status = {}
    for t in chosen:
        mine = [r for r in rows if r["triple"] == t["triple"]]
        reasons = sorted({(r.get("frame") or {}).get("reason") or "read" for r in mine})
        status[f"triple-{t['triple']:02d}"] = reasons[0] if len(reasons) == 1 else reasons
    out = {"format": FORMAT, "evidence_kind": EVIDENCE, "rules": RULES,
           "program": {"name": "evaluate_v38.py", "sha256": program_sha256()},
           "plan_sha256": plan_sha, "stage": stage,
           "frame": {"planned_triples": len(chosen), "planned_blocks": len(rows),
                     "triples_per_cell": dict(Counter(t["cell"] for t in chosen)), "runs": status,
                     "runs_outside_the_plan": outside,
                     "runs_naming_another_triple": sorted(r["run"] for n, r in runs.items() if r is not None
                                                          and r.get("triple") not in (None, n))},
           "runs": [runs[t["triple"]] for t in chosen if runs.get(t["triple"]) is not None],
           "blocks": len(rows), "tasks": sum(len(r.get("tasks") or {}) for r in rows)}
    try:              # the side check in the frame of this plan (the planned runs of this plan and triple only)
        out["side_check"] = SC38.check_evidence(evdir, {"plan_sha256": plan_sha,
                                                        "triples": [t["triple"] for t in chosen]})
    except (OSError, ValueError) as exc:
        out["side_check"] = {"ok": False, "refused": f"{type(exc).__name__}: {exc}"}
    executed = [r for r in rows if (r.get("decision") or {}).get("executed")]
    out["comparison"] = {"all_triples": compare(rows, stage, cells=cells),
                         "triples_all_usable_3_5": compare(rows, stage, _usable_triples(rows), cells=cells),
                         "trial": None if executed else {"cells": trial_view(rows, stage),
                                                         "side_check": out["side_check"]}}
    by_cell = out["comparison"]["all_triples"]
    eq, unk = set(), set()
    for cell in by_cell.values():
        eq |= set(cell["triples_equal"])
        unk |= set(cell["triples_unknown"])
    neq = {r.get("triple") for r in rows} - eq - unk
    out["comparison"]["triples_with_equal_side_and_labels"] = compare(rows, stage, eq, cells=cells)
    out["comparison"]["triples_with_differing_side_or_labels"] = compare(rows, stage, neq, cells=cells)
    out["comparison"]["triples_with_unknown_side_or_labels"] = compare(rows, stage, unk, cells=cells)
    out["comparison"]["against_expectations"] = against_expectations(by_cell, stage)
    out["summary"] = summary_of(rows, stage)
    return out


def _usable_triples(rows) -> set:
    by = {}
    for r in rows:
        by.setdefault(r.get("triple"), []).append(r)
    return {n for n, rs in by.items() if len(rs) == 3 and all(r.get("usable_3_5") for r in rs)}


def _dist(values, n: int) -> dict:
    """A distribution with its denominator; None is the category 'unknown' (never 0)."""
    c = Counter("unknown" if v is None else str(v) for v in values)
    return {**dict(sorted(c.items())), "of": n}


def summary_of(rows: list, stage: int) -> dict:
    """Per cell and mode only (no sum over cells or over modes): outcomes, losses, forecast, delay, positions, labels,
    registration, errors, CPU of the service; every count with its denominator, unknown a category of its own."""
    out = {}
    for cell in sorted({r.get("cell") for r in rows}):
        out[cell] = {}
        for m in STAGE_MODES[stage]:
            mine = [r for r in rows if r.get("cell") == cell and r.get("pilot_mode") == m]
            n = len(mine)
            s = {"blocks": n, "executed": _dist(((r.get("decision") or {}).get("executed") for r in mine), n)}
            for side in ("A", "B"):
                t = [(r.get("tasks") or {}).get(side) or {} for r in mine]
                s[f"outcome_{side}"] = _dist((None if x.get("outcome") in (None, "unknown") else x["outcome"]
                                              for x in t), n)
                s[f"position_{side}"] = _dist(((x.get("execution") or {}).get("position") for x in t), n)
                s[f"label_{side}"] = _dist(((x.get("label") or {}).get("agreement") for x in t), n)
                s[f"registration_{side}"] = _dist((None if (x.get("registration") or {}).get("complete") is None
                                                   else "complete" if x["registration"]["complete"]
                                                   else x["registration"].get("reason") for x in t), n)
            for meas in LOSS_MEASURES:
                vals = [_loss_value(r, meas) for r in mine]
                s[f"A_{meas}"] = (_dist(vals, n) if meas != "recovery_ns" else
                                  {"values_ns": sorted(v for v in vals if v is not None),
                                   "unknown": sum(v is None for v in vals), "of": n})
            s["forecast_side_as_target"] = _dist(((r.get("forecast") or {}).get("side_as_target") for r in mine), n)
            s["coverage"] = _dist((None if (r.get("forecast") or {}).get("coverage") in (None, "unknown")
                                   else r["forecast"]["coverage"] for r in mine), n)
            s["delay"] = _dist(((r.get("delay") or {}).get("state") for r in mine), n)
            s["errors"] = _dist(((r.get("errors") or {}).get("count") for r in mine), n)
            s["usable_3_5"] = _dist((bool(r.get("usable_3_5")) for r in mine), n)
            s["clock_start_order_ok"] = _dist(((r.get("clock_start_order") or {}).get("ok") for r in mine), n)
            if stage == 2:
                s["estimator_ok"] = _dist(((r.get("estimator") or {}).get("ok") for r in mine), n)
            cpu = [((r.get("load") or {}).get("cpu_service") or {}) for r in mine]
            s["cpu_service"] = {"values_ns": sorted(c["cpu_ns"] for c in cpu if c.get("status") == "measured"),
                                "unknown": sum(c.get("status") != "measured" for c in cpu), "of": n,
                                "uncertainty_ns": CPU_STEP_NS}
            out[cell][m] = s
    return out


def dumps(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1, default=_default) + "\n"


def _default(x):
    if isinstance(x, (set, frozenset, tuple)):
        return sorted(x) if isinstance(x, (set, frozenset)) else list(x)
    raise TypeError(type(x).__name__)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="evaluate_v38")
    ap.add_argument("evidence_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        res = evaluate_evidence(Path(a.evidence_dir))
    except (AD.Refused, OSError, ValueError) as exc:
        print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    text = dumps(res)
    if a.out:
        with open(a.out, "x", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
