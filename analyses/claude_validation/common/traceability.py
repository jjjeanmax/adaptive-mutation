"""Traceability from assignment to confirmed outcome (answer to message 02 of Codex, and to
the questions of messages 04-07 about the data of articles 1, 3, 4 and 5).

Evidence kind of every number: recount of old logs («пересчёт старых журналов»).  The blocks
that evaluate a policy function on archived answers are a computed model on a recount of old
logs («расчётная модель на пересчёте старых журналов»).  Statements about who writes a record
are code reading («чтение кода») and are marked ``by_code_reading``.  Nothing is measured,
nothing is written outside this directory, no archive is modified.

What is computed

  levels          seven levels of traceability for every series of the four articles; every
                  pre-assigned task stays in the denominator;
  phase_sets      message 02, item 2: for the recorded estimator answers with several admissible
                  phases, the series' own policy function evaluated for every admissible phase
                  alone, rule D and variant B of ``phase_set_policy``; the block with the
                  reference role is separate and labelled as not available to a controller;
  divergence      which executed records show the consequences of a change applied to a regular
                  task and of a configuration kept for a task with the teaching goal;
  control_blocks  blocks whose initial state is the same for every policy, one block in detail;
  between_choice_and_execution
                  planned version change of pilot 1, absence of simultaneous tasks; for series 1
                  of article 5 the event between the choice and the check before execution,
                  separately for the two simultaneous tasks of an episode.

The single-phase proposals of the policies of Codex are taken from his own function
``choice.pick`` called in a SEPARATE interpreter (cwd = closed_loop, JSON on stdin/stdout),
exactly as his policy_check.py and compare.py do.  No module of Codex is imported here.

    python -B traceability.py            # JSON to stdout
    python -B traceability.py --write    # also writes traceability.json next to this file
    python -B traceability.py --check    # recompute and compare with traceability.json

Series of Codex that are not in the base of this branch are located through
``paths.closed_loop_series`` (environment variable CV_MAIN_ROOT, then the repository itself).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import sqlite3
import subprocess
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
from common import phase_set_policy as P                  # noqa: E402
from common.adapters import article5_series1 as A5        # noqa: E402
from common.adapters import closed_loop as CL             # noqa: E402

STORED = HERE / "traceability.json"
KIND_LOGS = "recount of old logs"
KIND_MODEL = "computed model on a recount of old logs"
KIND_CODE = "code reading"

# ---------------------------------------------------------------- levels

LEVELS = {
    "L1": ("assignment bound before the decision by a source independent of the plan",
           ("record_before_decision", "names_session", "names_executor", "names_resource",
            "names_validity_interval", "independent_of_plan")),
    "L2": ("estimator answer recorded with its availability time and identifiers",
           ("estimator_answer", "availability_time", "session_task_operation")),
    "L3": ("decision recorded with its own identifier or version and the inputs it read",
           ("decision_record_with_time", "own_identifier_or_version", "inputs_named")),
    "L4": ("acceptance and application recorded by the executor on its own clock, separately from the controller",
           ("executor_events", "acceptance_and_application_separate", "names_task", "stored_by_executor_itself")),
    "L5": ("moment of use of the estimator answer linked to that answer (consumer-side profile of Codex)",
           ("use_time_after_receipt", "answer_digest_in_consumer_record", "used_or_not_used_stated",
            "independent_operation_lifetime")),
    "L6": ("regular-task result and SLA measured by a meter independent of the controller",
           ("regular_result_recorded", "meter_separate_from_controller_and_executor", "sla_threshold_recorded")),
    "L7": ("goal outcome observed by a recipient independent of the controller",
           ("recipient_record_complete", "recipient_separate_node", "not_relayed_by_controller")),
}
ORDER = tuple(LEVELS)


def empty_flags() -> dict:
    return {level: {name: False for name in names} for level, (_, names) in LEVELS.items()}


def summarise(flag_rows: list, assigned: int) -> dict:
    """Counts per level and per condition; tasks without records stay in the denominator."""
    if len(flag_rows) > assigned:
        raise ValueError("more recorded tasks than assigned tasks")
    out = {"assigned_tasks": assigned, "tasks_with_records": len(flag_rows), "levels": {}}
    for level, (title, names) in LEVELS.items():
        out["levels"][level] = {
            "title": title,
            "reached": sum(all(row[level].values()) for row in flag_rows),
            "of": assigned,
            "conditions": {name: sum(row[level][name] for row in flag_rows) for name in names},
        }
    chain = {}
    for start in ("L1", "L2"):
        counts, alive = {}, list(flag_rows)
        for level in ORDER[ORDER.index(start):]:
            alive = [row for row in alive if all(row[level].values())]
            counts[level] = len(alive)
        reached = [level for level in counts if counts[level] > 0]
        chain["from_" + start] = {"tasks_reaching": counts, "ends_after": reached[-1] if reached else None}
    out["chain"] = chain
    out["fully_traceable"] = {"tasks": chain["from_L1"]["tasks_reaching"]["L7"], "of": assigned}
    return out


# ---------------------------------------------------------------- closed loop: reading

SERIES = (
    # label, folder under closed_loop, sub-folder, control policy, cell key, articles
    ("pilot1", "measured", None, "P0", ("block", "extra"), ("article3", "article5")),
    ("pilot2", "contrast", "observed", "P0", ("block", "extra"), ("article3", "article5")),
    ("reservation", "reservation", "observed", "static", ("block", "case", "extra"), ("article3", "article5")),
    ("contrast26", "contrast26", "observed", "static", ("block", "case", "extra"), ("article3", "article5")),
)
SLOTS = 4
EXECUTOR_KEYS = ("executor", "actor", "node", "host", "worker")
RESOURCE_KEYS = ("resource", "resource_id", "resource_version")
INTERVAL_KEYS = ("valid_from", "valid_until", "not_before", "not_after", "end", "expires", "deadline")
DECISION_ID_KEYS = ("decision_id", "decision_version", "id", "version", "payload_digest")
DECISION_INPUT_KEYS = ("inputs", "tick", "frame", "sha", "estimate", "read_versions", "decision_sha256")
CHANGE = {"e": "aE", "s": "aS", None: "a0"}


def encode(obj) -> bytes:
    """Canonical line of the archives (guest.encode / sink.encode), needed to recompute digests."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def locate(folder: str, sub):
    root = paths.closed_loop_series(folder)
    if root is None:
        return None
    path = root / sub if sub else root
    return path if (path / "index.json").is_file() else None


def episodes(archive: dict) -> list:
    """One entry per assigned task; journals are joined by the operation identifier only."""
    by = defaultdict(lambda: defaultdict(list))
    for line, row in archive["source"]:
        if "identity" in row:
            by[row["identity"]["operation"]]["source:" + row["kind"]].append((line, row))
    for stem in ("service", "recorder"):
        for line, row in archive[stem]:
            by[row["identity"]["operation"]][stem + ":" + row["kind"]].append((line, row))
    for line, row in archive["calls"]:
        reply = row["reply"]
        by[reply["identity"]["operation"]]["call:" + row["peer"] + ":" + reply["kind"]].append((line, row))
    for line, row, file in archive["estimates"]:
        by[row["identity"]["operation"]]["estimate"].append((line, row, file))
    for line, row, file in archive["decisions"]:
        by[row["identity"]["operation"]]["decision"].append((line, row, file))
    out = []
    for line, plan in archive["truth"]:
        if "identity" in plan:
            out.append({"line": line, "plan": plan, "rows": by[plan["identity"]["operation"]]})
    return out


def one(rows, key):
    found = rows.get(key, [])
    return found[0][1] if len(found) == 1 else None


def step_row(answer: dict) -> dict:
    return answer.get("row", answer)


def is_placeholder(answer: dict) -> bool:
    """contrast26: the estimator was not called for the policies static and observable."""
    return answer.get("policy") in ("static", "observable")


def outcome(rows) -> dict:
    receipts = [row["answer"] for _, row in rows.get("recorder:receipt", [])]
    slots = {a["slot"] for a in receipts}
    complete = any(a["complete"] is True for a in receipts)
    value = "yes" if complete else ("no" if len(slots) == SLOTS else "unknown")
    return {"complete": value, "work_failures": sum(a["work_ok"] is not True for a in receipts),
            "receipts": len(receipts)}


# ---------------------------------------------------------------- closed loop: levels

def closed_loop_flags(episode: dict) -> tuple:
    plan, rows = episode["plan"], episode["rows"]
    flags, facts = empty_flags(), Counter()
    decision = one(rows, "decision")
    estimate = one(rows, "estimate")
    at = decision["at"] if decision else None

    # L1: candidates are the reply of the source and, where it exists, the reservation of the recipient
    order = one(rows, "call:source:next")
    reserve = one(rows, "call:recorder:reserve")
    answer = order["reply"]["answer"] if order else {}
    identity = order["reply"]["identity"] if order else {}
    before = bool(order) and at is not None and order["arrived"] < at
    copied = bool(order) and identity == plan["identity"] and all(
        value == plan.get(key) for key, value in answer.items() if key != "identity")
    facts["source_reply_before_decision"] += before
    facts["source_reply_equal_to_plan_row"] += copied
    if reserve:
        box = reserve["reply"]["answer"]["box"]
        facts["reservation_before_decision"] += at is not None and reserve["arrived"] < at
        facts["reservation_cell_equal_to_plan_target"] += box == plan["job"].get("target")
        facts["reservation_cell_passed_by_coordinator"] += reserve["inputs"].get("box") == box
    names = set(answer) | set(answer.get("job") or {}) | (set(reserve["reply"]["answer"]) if reserve else set())
    flags["L1"].update(
        record_before_decision=before,
        names_session=bool(identity.get("session")),
        names_executor=bool(names & set(EXECUTOR_KEYS)),
        names_resource=bool(names & set(RESOURCE_KEYS)),
        names_validity_interval=bool(names & set(INTERVAL_KEYS)),
        independent_of_plan=bool(order) and not copied)

    # L2
    if estimate:
        reply = estimate["answer"]
        who = estimate.get("identity") or {}
        flags["L2"].update(
            estimator_answer=bool(reply.get("phases")) and not is_placeholder(reply),
            availability_time=isinstance(estimate.get("issued"), int) and isinstance(estimate.get("tick"), int),
            session_task_operation=set(who) == {"session", "task", "operation"} and all(who.values()))
        facts["estimator_version_in_answer"] += any("version" in key for key in reply)
        facts["placeholder_instead_of_answer"] += is_placeholder(reply)

    # L3
    if decision:
        flags["L3"].update(
            decision_record_with_time=isinstance(at, int),
            own_identifier_or_version=bool(set(decision) & set(DECISION_ID_KEYS)),
            inputs_named=bool(set(decision) & set(DECISION_INPUT_KEYS)))
        facts["decision_addressed_by_operation_identifier"] += bool((decision.get("identity") or {}).get("operation"))
        facts["estimate_issued_before_decision_same_clock"] += bool(estimate) and estimate["issued"] < at

    # L4: the journal of the service node is its own file; one stamp, taken after the change
    applied = one(rows, "service:apply")
    if applied:
        keys = set(applied) | set(applied["answer"])
        flags["L4"].update(
            executor_events=isinstance(applied.get("stamp"), int) and "applied" in applied["answer"],
            acceptance_and_application_separate=bool(
                keys & {"accepted", "accepted_ns", "validated_ns", "started", "mutation_started_ns"}),
            names_task=bool((applied.get("identity") or {}).get("operation")),
            stored_by_executor_itself=True)
        sent = one(rows, "call:service:apply")
        facts["applied_equals_requested"] += bool(sent) and sent["inputs"].get("action") == applied["answer"]["applied"]
        facts["change_applied"] += applied["answer"]["applied"] != "a0"

    # L5: the policy is computed between the issue of the answer and the request "check"
    check = one(rows, "call:service:check")
    accept = one(rows, "recorder:accept")
    if estimate and decision:
        every = [row for key in ("source:next", "service:prepare", "service:check", "service:apply", "service:step",
                                 "recorder:reserve", "recorder:accept", "recorder:receipt")
                 for _, row in rows.get(key, [])]
        flags["L5"].update(
            use_time_after_receipt=bool(check) and estimate["issued"] < check["sent"] <= at,
            answer_digest_in_consumer_record=bool(set(decision) & {"sha", "digest", "decision_sha256"}),
            used_or_not_used_stated="outcome" in decision,
            independent_operation_lifetime=any(row["kind"] in ("lifetime", "window") for row in every))
    if accept and estimate:
        frame = {"identity": estimate["identity"], "tick": estimate["tick"], "answer": estimate["answer"]}
        facts["recipient_acknowledged_digest_of_answer_frame"] += (
            accept["answer"]["sha"] == hashlib.sha256(encode(frame)).hexdigest())

    # L6: the regular request is made by the client inside the service node on the command "step"
    steps = [step_row(row["answer"]) for _, row in rows.get("service:step", [])]
    flags["L6"].update(
        regular_result_recorded=len(steps) == SLOTS and all("status" in s["work"] for s in steps),
        meter_separate_from_controller_and_executor=False,
        sla_threshold_recorded=any(set(s["work"]) & {"limit", "sla", "deadline"} for s in steps))
    facts["regular_request_rows"] += len(steps)

    # L7: is the row of the recipient a copy of what the coordinator relayed?
    receipts = rows.get("recorder:receipt", [])
    relayed_calls = {row["reply"]["answer"]["slot"]: row for _, row in rows.get("call:recorder:receipt", [])}
    step_calls = {step_row(row["reply"]["answer"])["slot"]: row for _, row in rows.get("call:service:step", [])}
    relayed = 0
    for _, row in receipts:
        slot = row["answer"]["slot"]
        call, step = relayed_calls.get(slot), step_calls.get(slot)
        if call is None or step is None:
            continue
        observed = call["inputs"]["observed"]
        relayed += (hashlib.sha256(encode(observed)).hexdigest() == row["answer"]["payload_sha"]
                    and observed == step_row(step["reply"]["answer"]))
    facts["recipient_rows"] += len(receipts)
    facts["recipient_rows_equal_to_relayed_service_reply"] += relayed
    flags["L7"].update(
        recipient_record_complete=len({row["answer"]["slot"] for _, row in receipts}) == SLOTS,
        recipient_separate_node=bool(receipts),
        not_relayed_by_controller=bool(receipts) and relayed < len(receipts))
    return flags, facts


def closed_loop_levels(eps: list) -> dict:
    rows, facts = [], Counter()
    for episode in eps:
        flags, found = closed_loop_flags(episode)
        rows.append(flags)
        facts.update(found)
    out = summarise(rows, len(eps))
    out["facts"] = dict(sorted(facts.items()))
    out["by_code_reading"] = {
        "L1.independent_of_plan": "the source builds its replies from schedule(seed), the same list that is written "
                                  "to truth.jsonl (guest.py service(), reservation/node.py serve()); the recipient "
                                  "reserves the cell named by job['target'] of that list (reservation/run.py collect())",
        "L4.stored_by_executor_itself": "service.jsonl is written by the process of the service node (guest.py, node.py: "
                                        "journal.write) and fetched after the series",
        "L6.meter_separate_from_controller_and_executor": "the regular request is sent by the client object of the service "
                                                          "process on the command 'step' of the coordinator (fixture.py "
                                                          "Service.step, reservation/client.py Client.step)",
        "L7.recipient_separate_node": "three different host keys are required at start (collect.py execute())",
    }
    return out


# ---------------------------------------------------------------- closed loop: phase sets (message 02, item 2)

PICK_SCRIPT = """
import json,sys
from choice import pick
print(json.dumps([pick(policy,phases,facts,seed) for policy,phases,facts,seed in json.load(sys.stdin)]))
"""


class Picker:
    """choice.pick of Codex in a separate interpreter; requests are collected first, then sent once."""

    def __init__(self, loop_root: Path):
        self.root = loop_root
        self.cache = {}
        self.calls = 0

    @staticmethod
    def key(policy, phases, facts, seed):
        return policy, None if phases is None else tuple(phases), facts, seed

    def run(self, requests: list) -> None:
        todo = sorted({self.key(*r) for r in requests} - set(self.cache), key=repr)
        if not todo:
            return
        payload = json.dumps([[p, None if q is None else list(q), f, s] for p, q, f, s in todo]).encode()
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-S", "-c", PICK_SCRIPT], cwd=self.root,
                              input=payload, check=True, stdout=subprocess.PIPE, env=env)
        answers = json.loads(done.stdout)
        if len(answers) != len(todo):
            raise ValueError("choice.pick returned a different number of answers")
        self.cache.update(zip(todo, answers))
        self.calls += len(todo)

    def __call__(self, policy, phases, facts, seed):
        return self.cache[self.key(policy, phases, facts, seed)]


# Which policies read the phase set, by code reading of estimate.select, run_contrast.select,
# reservation/monitor.action and contrast26/run.estimate.
PHASE_READERS = {
    "pilot1": {"Pstate": "pick", "PI_phase": "pick"},
    "pilot2": {"Pstate": "pick", "PI_phase": "pick"},
    "reservation": {"phase": "pick_PI_phase", "linked": "dependency", "reactive": "dependency"},
    "contrast26": {"phase": "pick_PI_phase"},
}
DIRECT_RULES = {
    "pilot1": ("Prule", "PI_obs"),
    "pilot2": ("Prule", "PI_obs"),
    "reservation": ("direct",),
    "contrast26": ("observable",),
}
REFERENCE_READER = "oracle"          # asks the source for the reference role: not a controller input


def task_inputs(episode: dict) -> dict:
    plan, rows = episode["plan"], episode["rows"]
    order, estimate, decision = one(rows, "call:source:next"), one(rows, "estimate"), one(rows, "decision")
    applied = one(rows, "service:apply")
    return {
        "policy": order["reply"]["answer"]["policy"], "seed": order["reply"]["answer"]["seed"],
        "answer": estimate["answer"], "phases": list(estimate["answer"]["phases"]),
        "facts": estimate["answer"].get("facts"),
        "recorded": decision.get("action", decision.get("candidate")),
        "permitted": decision["entry"]["action"],
        "applied": applied["answer"]["applied"] if applied else None,
        "operation": plan["identity"]["operation"],
    }


def own_requests(label: str, policy: str, t: dict, phases) -> list:
    """Requests to choice.pick that own_rule needs for this phase list."""
    kind = PHASE_READERS[label].get(policy)
    if kind == "pick":
        return [(policy, list(phases), t["facts"], t["seed"])]
    if kind == "pick_PI_phase" and t["answer"]["valid"] and "q0" not in phases:
        return [("PI_phase", list(phases), t["facts"], t["seed"])]
    return []


def own_rule(label: str, policy: str, t: dict, phases, pick) -> str:
    """The series' own policy function for a given phase list (transcribed call chain, see PHASE_READERS)."""
    kind = PHASE_READERS[label][policy]
    if kind == "pick":                                   # estimate.select -> choice.pick(policy, phases, facts, seed)
        return pick(policy, list(phases), t["facts"], t["seed"]) if t["answer"]["valid"] else "a0"
    if not t["answer"]["valid"] or "q0" in phases:       # reservation/monitor.action
        return "a0"
    if kind == "pick_PI_phase":
        return pick("PI_phase", list(phases), t["facts"], t["seed"])
    return CHANGE[t["answer"]["dependency"]]


def direct_observable(rows) -> str:
    """Transcription of operation_control.direct on the three messages visible at the tick."""
    order = one(rows, "call:source:next")["reply"]["answer"]
    first = one(rows, "call:service:prepare")["reply"]["answer"]
    receipt = one(rows, "call:recorder:reserve")["reply"]["answer"]
    grant, target = order["grant"], first["target"]
    box = order["distorted"] if order.get("distorted") is not None else receipt["box"]     # monitor.view
    if grant is None or target != box or grant == target:
        return "a0"
    observed = first["service"]
    if observed["request"]["fields"] == ["channel"]:
        return "a0"
    used, advertised = first["history"]
    parts = observed["secondary"]
    stored = bool(parts and parts[1]["stored_digest"] is not None)
    return {"s": "aS", "e": "aE"}[(used if stored else advertised)[1]]


def direct_requests(label: str, t: dict) -> list:
    if label in ("pilot1", "pilot2"):
        return [(name, None, t["facts"], t["seed"]) for name in DIRECT_RULES[label]]
    return []


def direct_rule(label: str, name: str, t: dict, rows, pick) -> str:
    if label in ("pilot1", "pilot2"):                    # estimate.select -> choice.pick(policy, None, facts, seed)
        return pick(name, None, t["facts"], t["seed"]) if t["answer"]["valid"] else "a0"
    if label == "reservation":                           # monitor.action('direct'): state and keep of check_inputs
        answer = t["answer"]
        return CHANGE[answer["dependency"]] if answer["valid"] and answer["reason"] == "different" else "a0"
    return direct_observable(rows)


def phase_sets(label: str, eps: list, loop_root: Path) -> dict:
    pick = Picker(loop_root)
    tasks = [(episode, task_inputs(episode)) for episode in eps]
    real = [(e, t) for e, t in tasks if not is_placeholder(t["answer"])]
    multi = [(e, t) for e, t in real if 1 < len(t["phases"]) < len(P.PHASES)]

    requests = []
    for episode, t in real:
        requests += own_requests(label, t["policy"], t, t["phases"]) if t["policy"] in PHASE_READERS[label] else []
        if t["policy"] in DIRECT_RULES[label]:
            requests += direct_requests(label, t)
    for episode, t in multi:
        reference = episode["plan"]["reference"]
        for q in set(t["phases"]) | {reference}:
            requests += [("PI_phase", [q], t["facts"], t["seed"]), ("Pstate", [q], t["facts"], t["seed"])]
            if t["policy"] in PHASE_READERS[label]:
                requests += own_requests(label, t["policy"], t, [q])
        requests += [("PI_phase", t["phases"], t["facts"], t["seed"]), ("Pstate", t["phases"], t["facts"], t["seed"])]
        requests += direct_requests(label, t)
    pick.run(requests)

    # replay: does the transcribed call chain reproduce every recorded choice?
    replay = {}
    for name in sorted(set(PHASE_READERS[label]) | set(DIRECT_RULES[label])):
        mine = [(e, t) for e, t in tasks if t["policy"] == name]
        if not mine:
            continue
        if name in PHASE_READERS[label]:
            same = sum(own_rule(label, name, t, t["phases"], pick) == t["recorded"] for e, t in mine)
        else:
            same = sum(direct_rule(label, name, t, e["rows"], pick) == t["recorded"] for e, t in mine)
        replay[name] = {"recorded_choice_reproduced": same, "of": len(mine)}

    own = defaultdict(Counter)            # recorded policy of the task
    fixed = defaultdict(Counter)          # PI_phase and Pstate of Codex on every such answer
    against_direct = defaultdict(Counter)
    reference_block = defaultdict(Counter)
    examples = []
    for episode, t in multi:
        phases, policy, reference = t["phases"], t["policy"], episode["plan"]["reference"]
        role = "task_with_goal" if episode["plan"]["extra"] else "regular_task"
        other = [q for q in phases if q != P.REGULAR]

        for name in ("PI_phase", "Pstate"):
            single = {q: pick(name, [q], t["facts"], t["seed"]) for q in set(phases) | {reference}}
            whole = pick(name, phases, t["facts"], t["seed"])
            d, d_reason = P.rule_d(phases, single)
            b, _ = P.rule_b(phases, single)
            r, _ = P.rule_r(reference, single)
            c = fixed[name]
            c["answers"] += 1
            c["function_on_the_whole_set:" + whole] += 1
            c["same_action_for_every_admissible_phase"] += len({single[q] for q in phases}) == 1
            c["rule_D:" + d] += 1
            c["rule_D_reason:" + d_reason] += 1
            c["rule_D_equals_function_on_the_whole_set"] += d == whole
            c["variant_B:" + b] += 1
            c["variant_B_differs_from_rule_D"] += b != d
            c["variant_B_change_for_regular_task"] += b != P.KEEP and role == "regular_task"
            c["variant_B_change_for_task_with_goal"] += b != P.KEEP and role == "task_with_goal"
            ref = reference_block[name]
            ref["answers"] += 1
            ref["reference_role_in_the_set"] += reference in phases
            ref["by_reference:" + r] += 1
            ref["function_on_the_whole_set_vs_reference:" + P.classify(whole, r)] += 1
            ref["rule_D_vs_reference:" + P.classify(d, r)] += 1
            ref["variant_B_vs_reference:" + P.classify(b, r)] += 1
            if (name == "PI_phase" and len(examples) < 2 and policy in PHASE_READERS[label]
                    and len({single[q] for q in phases}) > 1
                    and role == ("task_with_goal", "regular_task")[len(examples)]):
                examples.append({
                    "operation": t["operation"], "session": episode["plan"]["identity"]["session"],
                    "task": episode["plan"]["identity"]["task"], "recorded_policy": policy, "role": role,
                    "available_answer": phases, "history": t["facts"], "seed": t["seed"],
                    "recorded_choice": t["recorded"], "applied": t["applied"],
                    "PI_phase": {"whole_set": whole, "each_phase_alone": {q: single[q] for q in phases},
                                 "rule_D": d, "rule_D_reason": d_reason, "variant_B": b},
                    "Pstate": None,
                    "reference_role_not_available_to_controller": {"role": reference, "PI_phase": r}})
            if name == "Pstate" and examples and examples[-1]["operation"] == t["operation"]:
                examples[-1]["Pstate"] = {"whole_set": whole, "each_phase_alone": {q: single[q] for q in phases},
                                          "rule_D": d, "variant_B": b}
                examples[-1]["reference_role_not_available_to_controller"]["Pstate"] = r

        c = own[policy]
        c["answers"] += 1
        if policy == REFERENCE_READER:
            c["policy_reads_the_reference_role"] += 1
            continue
        if policy not in PHASE_READERS[label]:
            c["policy_does_not_read_the_phase_set"] += 1
            continue
        single = {q: own_rule(label, policy, t, [q], pick) for q in set(phases) | {reference}}
        recorded = t["recorded"]
        d, _ = P.rule_d(phases, single)
        b, _ = P.rule_b(phases, single)
        keeps = all(single[q] == recorded for q in phases)
        c["recorded_choice:" + recorded] += 1
        c["preserved_under_every_admissible_phase"] += keeps
        c["changed_under_some_admissible_phase"] += not keeps
        c["changed_under_the_regular_role_alone"] += single[P.REGULAR] != recorded
        c["changed_under_the_alternative_alone"] += any(single[q] != recorded for q in other)
        c["rule_D_equals_recorded_choice"] += d == recorded
        c["variant_B_equals_recorded_choice"] += b == recorded
        r = single[reference]
        if examples and examples[-1]["operation"] == t["operation"]:
            examples[-1]["own_policy_function"] = {
                "policy": policy, "whole_set": own_rule(label, policy, t, phases, pick),
                "each_phase_alone": {q: single[q] for q in phases}, "rule_D": d, "variant_B": b}
            examples[-1]["reference_role_not_available_to_controller"]["own_policy_function"] = r
        ref = reference_block["own:" + policy]
        ref["answers"] += 1
        ref["recorded_choice_vs_reference:" + P.classify(recorded, r)] += 1
        ref["rule_D_vs_reference:" + P.classify(d, r)] += 1
        ref["variant_B_vs_reference:" + P.classify(b, r)] += 1

        for name in DIRECT_RULES[label]:
            direct = direct_rule(label, name, t, episode["rows"], pick)
            k = against_direct[name + " against " + policy]
            k["answers"] += 1
            k["direct_rule:" + direct] += 1
            k["equal_on_the_recorded_set"] += direct == own_rule(label, policy, t, phases, pick)
            k["equal_under_the_regular_role_alone"] += direct == single[P.REGULAR]
            k["equal_under_the_alternative_alone"] += all(direct == single[q] for q in other)
            k["equal_to_rule_D"] += direct == d
            k["equal_to_variant_B"] += direct == b

    def plain(table):
        return {key: dict(sorted(value.items())) for key, value in sorted(table.items())}

    return {
        "evidence_kind": KIND_MODEL,
        "estimator_answers": len(real),
        "answers_with_several_admissible_phases": len(multi),
        "all_of_them_keep_the_regular_role": sum(P.REGULAR in t["phases"] for _, t in multi),
        "sets": dict(sorted(Counter("+".join(t["phases"]) for _, t in multi).items())),
        "by_recorded_policy": dict(sorted(Counter(t["policy"] for _, t in multi).items())),
        "replay_of_recorded_choices": replay,
        "own_policy_of_the_task": plain(own),
        "direct_rule_on_the_same_inputs": plain(against_direct),
        "policies_of_codex_on_every_such_answer": plain(fixed),
        "with_reference_role_NOT_AVAILABLE_TO_CONTROLLER": plain(reference_block),
        "examples": examples,
        "choice_pick_requests_in_separate_interpreter": pick.calls,
        "note": "a proposal is not an executed action and not an outcome",
    }


# ---------------------------------------------------------------- closed loop: divergence, controls, timing

def cell_key(plan: dict, fields) -> tuple:
    return tuple(plan[name] for name in fields)


def divergence(eps: list, control: str, fields) -> dict:
    """Executed consequences by plan role (the role is the hidden reference: scoring only)."""
    cells = defaultdict(dict)
    for episode in eps:
        plan = episode["plan"]
        cells[cell_key(plan, fields)][plan["policy"]] = episode
    out = defaultdict(Counter)
    for key, members in cells.items():
        base = members.get(control)
        base_outcome = outcome(base["rows"]) if base else None
        for policy, episode in members.items():
            applied = one(episode["rows"], "service:apply")["answer"]["applied"]
            result = outcome(episode["rows"])
            extra = episode["plan"]["extra"]
            if extra:
                kind = "goal_task_configuration_kept" if applied == "a0" else "goal_task_change_applied"
            else:
                kind = "regular_task_change_applied" if applied != "a0" else "regular_task_configuration_kept"
            c = out[policy + " / " + kind]
            c["tasks"] += 1
            c["task_complete:" + result["complete"]] += 1
            c["tasks_with_failed_regular_requests"] += result["work_failures"] > 0
            c["failed_regular_requests"] += result["work_failures"]
            c["regular_requests"] += result["receipts"]
            if base_outcome is not None:
                c["control_available"] += 1
                c["control_task_complete:" + base_outcome["complete"]] += 1
                c["control_failed_regular_requests"] += base_outcome["work_failures"]
    return {
        "evidence_kind": KIND_LOGS,
        "classified_by": "plan role of the task (reference role; scoring only, not available to a controller)",
        "control_policy": control,
        "groups": {key: dict(sorted(value.items())) for key, value in sorted(out.items())},
        "extra_proposal_means": "regular_task_change_applied",
        "missed_proposal_means": "goal_task_configuration_kept",
    }


def executed_on_several_phases(eps: list) -> dict:
    """What was executed, and with which recorded result, where the answer kept several phases."""
    out = defaultdict(Counter)
    for episode in eps:
        t = task_inputs(episode)
        if is_placeholder(t["answer"]) or not 1 < len(t["phases"]) < len(P.PHASES):
            continue
        role = "task_with_goal" if episode["plan"]["extra"] else "regular_task"
        kind = "configuration_kept" if t["applied"] == "a0" else "change_applied"
        result = outcome(episode["rows"])
        c = out[role + " / " + kind]
        c["tasks"] += 1
        c["task_complete:" + result["complete"]] += 1
        c["failed_regular_requests"] += result["work_failures"]
        c["regular_requests"] += result["receipts"]
        c["policy:" + t["policy"]] += 1
    return {"evidence_kind": KIND_LOGS,
            "classified_by": "plan role of the task (reference role; scoring only, not available to a controller)",
            "groups": {key: dict(sorted(value.items())) for key, value in sorted(out.items())}}


def initial_state(episode: dict) -> str:
    """What every policy starts from: the public job and the first reply of the service."""
    rows = episode["rows"]
    order = one(rows, "call:source:next")["reply"]["answer"]
    first = one(rows, "call:service:prepare")["reply"]["answer"]
    job = {k: v for k, v in order["job"].items() if k != "target"}
    target = order["job"].get("target")
    if "grant" in order:
        relation = "absent" if order["grant"] is None else ("same" if order["grant"] == target else "other")
        relation = [relation, order.get("distorted") is not None]
    else:
        relation = order.get("mandate")
    service = first["service"]
    request = service["request"]
    state = {
        "job": job, "seed": order["seed"], "grant_or_mandate": relation,
        "version": first["version"], "history": first["history"], "refresh": first.get("refresh"),
        "proposal": first.get("proposal"),
        "request": [request["src"], request["dst"], request["fields"], request["channel"] is not None],
        "reply": [service["reply"]["items"], service["reply"]["access"]],
        "secondary": None if not service["secondary"] else [
            part.get("stored_digest") is not None or part.get("matches") is not None
            for part in service["secondary"]],
    }
    return json.dumps(state, sort_keys=True)


def control_blocks(eps: list, control: str, fields, ignore_job=()) -> dict:
    cells = defaultdict(dict)
    for episode in eps:
        cells[cell_key(episode["plan"], fields)][episode["plan"]["policy"]] = episode
    policies = sorted({e["plan"]["policy"] for e in eps})

    def state(episode):
        value = json.loads(initial_state(episode))
        for name in ignore_job:
            value["job"].pop(name, None)
        return json.dumps(value, sort_keys=True)

    same = sum(len({state(e) for e in members.values()}) == 1 and set(members) == set(policies)
               for members in cells.values())
    return {"evidence_kind": KIND_LOGS, "cells": len(cells), "policies": policies, "control_policy": control,
            "cell_is": list(fields), "ignored_job_fields": list(ignore_job),
            "cells_with_identical_initial_state_for_every_policy": same}


def stamps(episode: dict) -> dict:
    """Where the moments and results of one task are recorded (file, field, clock)."""
    rows = episode["rows"]
    estimate_line, estimate, estimate_file = rows["estimate"][0]
    decision_line, decision, decision_file = rows["decision"][0]
    apply_line, applied = rows["service:apply"][0]
    call_line, call = rows["call:service:apply"][0]
    steps = [(line, step_row(row["answer"])) for line, row in rows["service:step"]]
    receipts = rows["recorder:receipt"]
    receipt_calls = rows["call:recorder:receipt"]
    order_line, order = rows["call:source:next"][0]
    source_line, source = rows["source:next"][0]
    assignment = {"plan_row": f"truth.jsonl#L{episode['line']}", "file": f"source.jsonl#L{source_line}",
                  "stamp": source["stamp"], "clock": "source node", "coordinator_log": f"calls.jsonl#L{order_line}",
                  "reply_arrived": order["arrived"], "arrival_clock": "coordinator",
                  "content": "copy of the plan row (session, task, operation, job, policy, seed)"}
    if rows.get("call:recorder:reserve"):
        reserve_line, reserve = rows["call:recorder:reserve"][0]
        assignment["reservation"] = {"file": f"recorder.jsonl#L{rows['recorder:reserve'][0][0]}",
                                     "coordinator_log": f"calls.jsonl#L{reserve_line}",
                                     "stamp": reserve["reply"]["stamp"], "clock": "recipient node",
                                     "reply_arrived": reserve["arrived"], "arrival_clock": "coordinator",
                                     "cell_named_by": "coordinator, from the target of the plan row"}
    return {
        "assignment": assignment,
        "policy": episode["plan"]["policy"],
        "role": "task_with_goal" if episode["plan"]["extra"] else "regular_task",
        "session": episode["plan"]["identity"]["session"], "task": episode["plan"]["identity"]["task"],
        "operation": episode["plan"]["identity"]["operation"],
        "answer": {"file": f"{estimate_file}#L{estimate_line}", "phases": estimate["answer"]["phases"],
                   "tick": estimate["tick"], "issued": estimate["issued"], "clock": "coordinator"},
        "choice": {"file": f"{decision_file}#L{decision_line}",
                   "candidate": decision.get("action", decision.get("candidate")),
                   "permitted": decision["entry"]["action"], "reason": decision["entry"]["reason"],
                   "at": decision["at"], "clock": "coordinator"},
        "execution": {"file": f"service.jsonl#L{apply_line}", "applied": applied["answer"]["applied"],
                      "stamp": applied["stamp"], "age_ns": applied["answer"]["age"], "clock": "service node",
                      "request_sent": call["sent"], "reply_arrived": call["arrived"],
                      "coordinator_log": f"calls.jsonl#L{call_line}"},
        "regular_requests": {"file": "service.jsonl#L%d-L%d" % (steps[0][0], steps[-1][0]),
                             "status": [s["work"]["status"] for _, s in steps],
                             "total_ns": [s["work"].get("total") for _, s in steps], "clock": "service node"},
        "task_outcome": {"file": "recorder.jsonl#L%d-L%d" % (receipts[0][0], receipts[-1][0]),
                         "fragments": [row["answer"]["count"] for _, row in receipts],
                         "complete": [row["answer"]["complete"] for _, row in receipts],
                         "stamp_last": receipts[-1][1]["stamp"], "clock": "recipient node",
                         "arrived_last": receipt_calls[-1][1]["arrived"], "arrival_clock": "coordinator",
                         "source_of_content": "service reply relayed by the coordinator"},
    }


def control_block_example(eps: list, control: str, fields) -> dict:
    """First cell (sorted) where a non-control policy applied a change to the task with the goal."""
    cells = defaultdict(dict)
    for episode in eps:
        plan = episode["plan"]
        cells[tuple(plan[name] for name in fields if name != "extra")][plan["policy"], plan["extra"]] = episode
    for key in sorted(cells, key=repr):
        members = cells[key]
        changed = [k for k, e in members.items()
                   if k[1] and k[0] != control and one(e["rows"], "service:apply")["answer"]["applied"] != "a0"]
        if not changed or len({initial_state(e) for (_, extra), e in members.items() if extra}) != 1:
            continue
        return {"evidence_kind": KIND_LOGS, "cell": dict(zip([n for n in fields if n != "extra"], key)),
                "tasks": [stamps(members[k]) for k in sorted(members, key=repr)]}
    return {"evidence_kind": KIND_LOGS, "cell": None, "tasks": []}


def between_choice_and_execution(eps: list) -> dict:
    planned = [e for e in eps if e["plan"]["job"].get("change")]
    out = Counter()
    for episode in planned:
        rows = episode["rows"]
        sent = one(rows, "call:service:apply")["inputs"]
        answer = one(rows, "service:apply")["answer"]
        out["version_at_first_reply_1"] += one(rows, "service:prepare")["answer"]["version"] == 1
        out["version_at_apply_2"] += answer["version"] == 2
        out["change_requested"] += sent["action"] != "a0"
        out["change_requested_and_refused"] += sent["action"] != "a0" and answer["applied"] == "a0"
        out["applied_a0"] += answer["applied"] == "a0"
    spans = sorted((min(r["sent"] for _, rs in e["rows"].items() if _.startswith("call:") for __, r in rs),
                    max(r["arrived"] for _, rs in e["rows"].items() if _.startswith("call:") for __, r in rs))
                   for e in eps)
    disjoint = sum(a[1] < b[0] for a, b in zip(spans, spans[1:]))
    grants = Counter()
    for episode in eps:
        for key, found in episode["rows"].items():
            if key.startswith("source:"):
                grants[key] += len(found)
    return {
        "evidence_kind": KIND_LOGS,
        "tasks_with_planned_version_change": len(planned),
        "blocks_with_planned_version_change": sorted({e["plan"]["block"] for e in planned}),
        "in_those_tasks": dict(sorted(out.items())),
        "consecutive_tasks_not_overlapping_on_coordinator_clock": {"pairs": disjoint, "of": max(len(spans) - 1, 0)},
        "messages_of_the_source_per_kind": dict(sorted(grants.items())),
        "what_changes": "the version counter of the task at the service (fixture.py Service.apply: version += 1 when "
                        "job['change']); the assignment, the mandate and the destination do not change",
    }


def reservation_table(folder: Path, eps: list):
    """Rows of the recipient's own table of reservations against the plan (read-only, no journal files)."""
    database = folder / "recipient.sqlite"
    if not database.is_file():
        return None
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        rows = {row[2]: row for row in db.execute("SELECT session,task,operation,box FROM reservations")}
        receipts = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
    same = 0
    for episode in eps:
        who, row = episode["plan"]["identity"], rows.get(episode["plan"]["identity"]["operation"])
        same += row == (who["session"], who["task"], who["operation"], episode["plan"]["job"].get("target"))
    return {"evidence_kind": KIND_LOGS, "reservations": len(rows), "tasks": len(eps),
            "rows_equal_to_plan_identity_and_target": same, "receipt_rows": receipts,
            "uniqueness": "box PRIMARY KEY, operation UNIQUE (reservation/sink.py)"}


def closed_loop(label, folder, sub, control, fields, articles) -> dict:
    path = locate(folder, sub)
    name = folder + ("/" + sub if sub else "")
    if path is None:
        return {"available": False, "series": "closed_loop/" + name}
    archive = CL.load(path)
    eps = episodes(archive)
    return {
        "available": True, "series": "closed_loop/" + name, "index_sha256": archive["index_sha256"],
        "articles": list(articles), "unit": "task (one operation of one session)",
        "evidence_kind": KIND_LOGS,
        "levels": closed_loop_levels(eps),
        "phase_sets": phase_sets(label, eps, path.parent if sub is None else path.parents[1]),
        "divergence": divergence(eps, control, fields),
        "executed_on_answers_with_several_phases": executed_on_several_phases(eps),
        "control_blocks": control_blocks(eps, control, fields),
        "control_blocks_without_field_proactive": control_blocks(eps, control, fields, ("proactive",)),
        "control_block_example": control_block_example(eps, control, fields),
        "between_choice_and_execution": between_choice_and_execution(eps),
        "recipient_reservations": reservation_table(path, eps),
    }


# ---------------------------------------------------------------- article 1

ARTICLE1_LAB = Path("experiments") / "adaptive-mtd-lab-v01"


def _csv(path: Path) -> list:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def article1_historical() -> dict:
    """Series of October 2026: the registry row is appended after the run, the change is made by a timer."""
    results = paths.REPO_ROOT / ARTICLE1_LAB / "results"
    if not (results / "run_manifest.csv").is_file():
        return {"available": False, "series": "article1/historical"}
    manifest = _csv(results / "run_manifest.csv")
    events = [(float(e["ts"]), e["event"]) for e in _csv(results / "mutations.csv")]
    gateway = [json.loads(line) for line in (results / "gateway.jsonl").read_text(encoding="utf-8").splitlines()
               if line.strip()]
    rows, facts = [], Counter()
    for run in manifest:
        begin, end = float(run["start_ts"]), float(run["end_ts"])
        inside = Counter(kind for ts, kind in events if begin <= ts <= end)
        served = [g for g in gateway if begin <= g["ts"] <= end]
        client = [p for p in results.glob("*_" + run["run_id"] + ".csv")]
        console = (results / ("console_" + run["run_id"] + ".log")).is_file()
        flags = empty_flags()
        flags["L1"].update(record_before_decision=console)
        both = inside["mutation_start"] == 1 and inside["mutation_complete"] == 1
        flags["L4"].update(executor_events=both, acceptance_and_application_separate=both,
                           names_task=False, stored_by_executor_itself=both)
        regular = run["scenario"] == "legit" and bool(client)
        flags["L6"].update(regular_result_recorded=regular,
                           meter_separate_from_controller_and_executor=regular and bool(served),
                           sla_threshold_recorded=False)
        rows.append(flags)
        facts["runs:" + run["scenario"]] += 1
        facts["runs_with_client_file"] += bool(client)
        facts["runs_with_gateway_rows_inside:" + run["scenario"]] += bool(served)
        facts["gateway_rows_inside_runs"] += len(served)
        facts["gateway_rows_with_run_or_client_key"] += sum(
            any(k in g for k in ("run_id", "run", "client", "client_id", "client_ip", "remote", "peer")) for g in served)
    out = summarise(rows, len(manifest))
    out.update({
        "available": True, "series": "article1/historical", "articles": ["article1"],
        "unit": "run of the registry run_manifest.csv (no plan file precedes the runs)",
        "evidence_kind": KIND_LOGS, "facts": dict(sorted(facts.items())), "gateway_rows": len(gateway),
        "by_code_reading": {
            "L1": "scripts/run_repeated_trials.sh makes the run identifier at the start and appends the registry row "
                  "after the run; console_<run>.log is opened at the start by the same script",
            "L3": "no decision exists: mutate_to_b.sh is called after a fixed sleep (MUTATE_AFTER)",
            "L4.names_task": "mutations.csv has the columns ts,event,from,to,ip; the run is found by time only",
            "L6": "legit_load.py is a separate client process that calls the gateway; gateway.jsonl is written by the "
                  "gateway; regular runs do not overlap the runs of the agent",
            "L7": "the target service writes no log; the only record of the goal is the file of the agent itself",
        }})
    return out


def article1_frozen_plan() -> dict:
    """Frozen plan of 240 runs: how many have any record (search limited to the laboratory folder)."""
    try:
        sys.path.insert(0, str(CV / "article1"))
        import reconcile                                  # noqa: E402
        ids = [row["run_id"] for row in reconcile.plan_rows()]
        tree = reconcile.scan_tree(paths.REPO_ROOT / ARTICLE1_LAB, ids)
    except Exception as error:                            # the plan generator is not importable here
        return {"available": False, "series": "article1/frozen_plan", "reason": type(error).__name__}
    finally:
        sys.path.remove(str(CV / "article1"))
    out = summarise([], len(ids))
    out.update({"available": True, "series": "article1/frozen_plan", "articles": ["article1"],
                "unit": "planned run", "evidence_kind": KIND_LOGS,
                "facts": {"plan_ids": len(ids), "plan_ids_found_in_laboratory_files": tree["plan_ids_found_count"],
                          "files_scanned_in_laboratory_folder": tree["files_scanned"]},
                "note": "the search through the whole repository and all refs is article1/reconcile.py"})
    return out


# ---------------------------------------------------------------- article 3 laboratory, series r04

LAB3_R04 = Path("experiments") / "article3-mutation-selection-lab-v03" / "results" / "r04"


def lab3_collections() -> list:
    root = paths.REPO_ROOT / LAB3_R04
    found = []
    if not root.is_dir():
        return found
    for plan in sorted(root.rglob("plan.json")):
        if "source_snapshot" in plan.parts:
            continue
        zips = sorted(plan.parent.glob("*.zip")) or sorted(plan.parent.parent.glob("*.zip"))
        if len(zips) == 1:
            found.append((plan.parent.relative_to(root).as_posix(), plan, zips[0]))
    return found


def lab3_flags(run: dict, planned: dict) -> tuple:
    flags, facts = empty_flags(), Counter()
    state = run.get("oracle_state") or {}
    decision = run.get("controller_decision") or {}
    mutation = run.get("mutation") or {}
    hidden = run.get("evaluation_only") or {}
    outcomes = run.get("outcomes") or {}
    same_plan = run.get("spec") == planned
    facts["spec_equal_to_plan_row"] += same_plan
    flags["L1"].update(record_before_decision=bool(run.get("freeze_sha256")), independent_of_plan=not same_plan)
    label = state.get("oracle") is not False
    facts["state_is_a_scenario_label"] += label
    facts["states_with_several_phases"] += len(state.get("phases") or []) > 1
    flags["L2"].update(estimator_answer=bool(state.get("phases")) and not label,
                       availability_time=state.get("source_decision_s") is not None,
                       session_task_operation=bool({"session", "task", "operation"} & set(state)))
    flags["L3"].update(decision_record_with_time=decision.get("decision_s") is not None,
                       own_identifier_or_version=bool(set(decision) & set(DECISION_ID_KEYS)),
                       inputs_named="state" in decision and decision.get("observation_cutoff_s") is not None)
    facts["controller_version_recorded"] += bool(decision.get("controller_version"))
    facts["selector_input_digest_recorded"] += bool(decision.get("selector_input_sha256"))
    facts["selected_a0"] += decision.get("selected_action") == "a0"
    done = mutation.get("started_s") is not None and mutation.get("completed_s") is not None
    flags["L4"].update(executor_events=done, acceptance_and_application_separate=done, names_task=done,
                       stored_by_executor_itself=False)
    flags["L5"].update(
        use_time_after_receipt=(decision.get("decision_s") is not None and state.get("source_decision_s") is not None
                                and state["source_decision_s"] <= decision["decision_s"]),
        answer_digest_in_consumer_record=bool(decision.get("selector_input_sha256")) and not label,
        used_or_not_used_stated="state_used" in decision)
    flags["L6"].update(regular_result_recorded=bool(hidden.get("legit_requests")),
                       sla_threshold_recorded=(run.get("parameters") or {}).get("timeout_s") is not None)
    flags["L7"].update(recipient_record_complete=outcomes.get("goal_attained") is not None,
                       not_relayed_by_controller=outcomes.get("goal_attained") is not None)
    return flags, facts


def lab3_series() -> dict:
    out = {}
    for name, plan_path, zip_path in lab3_collections():
        plan = {row["run_id"]: row for row in json.loads(plan_path.read_bytes())}
        rows, facts = [], Counter()
        with zipfile.ZipFile(zip_path) as archive:
            for member in sorted(archive.namelist()):
                if "/runs/" not in "/" + member or not member.endswith(".json"):
                    continue
                run = json.loads(archive.read(member))
                run_id = run["spec"]["run_id"]
                if run_id not in plan:
                    raise ValueError("run outside the plan: " + run_id)
                flags, found = lab3_flags(run, plan[run_id])
                rows.append(flags)
                facts.update(found)
        block = summarise(rows, len(plan))
        block.update({"available": True, "series": "lab03/r04/" + name, "articles": ["article3"],
                      "unit": "planned run (one policy, one case, one block)", "evidence_kind": KIND_LOGS,
                      "archive_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(),
                      "facts": dict(sorted(facts.items())),
                      "by_code_reading": {
                          "L2.estimator_answer": "run_r04_pilot.py builds the state from the true stage of the scenario "
                                                 "(oracle_state(STAGE_PHASE[true_stage], ...)); the record says "
                                                 "'not an estimate from telemetry'",
                          "L4.stored_by_executor_itself": "one process and one clock "
                                                          "(clock_domain run_relative_common_perf_counter)",
                          "L6, L7": "the regular client, the server and the controller are threads of that process"}})
        out[name] = block
    return out


# ---------------------------------------------------------------- article 4

LAB4 = paths.ARTICLE4_LAB
LAB4_ARCHIVES = {          # series -> (archive, prefix inside the archive); the same list as article4/extract.py
    "r01": ("evidence_20261213.zip", "data/"), "r02": ("r02/evidence_r02_20261213.zip", "data/"),
    "r03": ("r03/evidence_r03_20261213.zip", "data/"), "r04": ("r04/evidence_r04_20261213.zip", "data/"),
    "r05": ("r05/evidence_r05_20261214.zip", "r05/data/"), "r06": ("r06/evidence_r06_20261214.zip", "r06/data/"),
    "r07": ("r07/evidence_r07_20261214.zip", "r07/data/"), "r08": ("r08/evidence.zip", "data/"),
}
LAB4_WINDOW = re.compile(r"(?:cycle(\d\d)/)?(pilot|calibration|qualification|evaluation)/episode-(\d+)\.json\.gz$")


def article4_lab():
    """ARTICLE4_LAB, then ARTICLE4_BRANCH_ROOT, the sibling work tree, this repository (common/paths.py)."""
    return paths.article4_lab()


def article4_flags(record: dict, scheduled) -> tuple:
    flags, facts = empty_flags(), Counter()
    decision = record.get("decision") if isinstance(record.get("decision"), dict) else {}
    events = Counter()
    named = True
    for event in (record.get("server") or {}).get("events", []):
        events[event["event"]] += 1
        if event["event"] in ("mutation_start", "mutation_end"):
            named = named and event.get("episode_id") == record["id"]
    same_plan = scheduled is not None and record.get("spec") == scheduled
    facts["spec_equal_to_schedule_row"] += same_plan
    flags["L1"].update(record_before_decision=bool(record.get("plan_sha256")),
                       names_executor="process_identity" in record,
                       names_resource=bool((record.get("initial_directory") or {}).get("body")),
                       independent_of_plan=not same_plan)
    facts["forecast_recorded"] += record.get("forecast") is not None
    flags["L3"].update(decision_record_with_time=record.get("decision_ns") is not None and bool(decision),
                       own_identifier_or_version=bool(set(decision) & set(DECISION_ID_KEYS)),
                       inputs_named="limits" in record and "forecast" in record)
    both = events["mutation_start"] == 1 and events["mutation_end"] == 1
    flags["L4"].update(executor_events=both, acceptance_and_application_separate=both,
                       names_task=both and named, stored_by_executor_itself=False)
    facts["change_applied"] += record.get("action") != "a0"
    facts["server_side_request_events"] += events["request_received"] > 0
    flags["L6"].update(regular_result_recorded=bool(record.get("operations")),
                       sla_threshold_recorded=record.get("limits") is not None)
    return flags, facts


def article4_series() -> dict:
    lab = article4_lab()
    if lab is None:
        return {name: {"available": False, "series": "article4/" + name} for name in LAB4_ARCHIVES}
    out = {}
    for name, (relative, prefix) in LAB4_ARCHIVES.items():
        rows, facts, assigned = [], Counter(), 0
        with zipfile.ZipFile(lab / relative) as archive:
            members = archive.namelist()
            schedule = {}
            for member in members:
                if member.startswith(prefix) and member.endswith("run_manifest.json"):
                    manifest = json.loads(archive.read(member))
                    assigned += len(manifest["schedule"])
                    facts["stage_manifests"] += 1
                    facts["completed_per_manifests"] += manifest.get("completed_episodes") or 0
                    for spec in manifest["schedule"]:
                        schedule[member.rsplit("/", 1)[0], spec["id"]] = spec
            for member in sorted(members):
                if not (member.startswith(prefix) and LAB4_WINDOW.search(member)):
                    continue
                record = json.loads(gzip.decompress(archive.read(member)))
                flags, found = article4_flags(record, schedule.get((member.rsplit("/", 1)[0], record["id"])))
                rows.append(flags)
                facts.update(found)
        block = summarise(rows, assigned)
        block.update({"available": True, "series": "article4/" + name, "articles": ["article4"],
                      "unit": "window scheduled in a stage manifest", "evidence_kind": KIND_LOGS,
                      "archive_sha256": hashlib.sha256((lab / relative).read_bytes()).hexdigest(),
                      "facts": dict(sorted(facts.items())),
                      "by_code_reading": {
                          "L2, L5": "no phase estimator is called; the input of the decision is a table of forecasts",
                          "L4.stored_by_executor_itself": "the service is a child process (service.py ServiceProcess, "
                                                          "start method spawn); its events are returned to the runner, "
                                                          "which writes the window file (runner.py, gzip.open)",
                          "L6.meter_separate_from_controller_and_executor": "the load generator and the selector run in "
                                                                            "the runner process",
                          "L7": "the series have no teaching goal and no recipient"}})
        out[name] = block
    return out


# ---------------------------------------------------------------- article 5, series 1

A5_TASKS = ("task.required.open", "task.unrelated.open")


def article5_between(episode: dict, group: Counter, facts: Counter) -> None:
    """What happens between the choice and the execution, separately for the two simultaneous tasks."""
    ticket = (episode.get("prepared") or {}).get("ticket") or {}
    receipt = episode.get("receipt") or {}
    event = episode.get("intervening_event") or {}
    declared = (episode.get("fixture") or {}).get("facts") or {}
    tasks = {task.get("key"): task for task in episode.get("tasks") or []}
    requests = episode.get("legitimate_requests") or []
    prepared, validated = ticket.get("prepared_ns"), receipt.get("validated_ns")
    facts["decision_deadline_recorded"] += ticket.get("deadline_ns") is not None
    facts["fixture_says_resource_mapping_not_verified"] += declared.get("resource_mapping_verified") is False
    facts["fixture_says_source_contract_not_verified"] += declared.get("source_contract_verified") is False
    group["episodes"] += 1
    group["event_between_choice_and_check"] += (
        None not in (prepared, validated, event.get("started_ns"), event.get("completed_ns"))
        and prepared < event["started_ns"] <= event["completed_ns"] <= validated)
    group["two_simultaneous_tasks_recorded"] += set(tasks) == set(A5_TASKS)
    for short, key in zip(("required_task", "unrelated_task"), A5_TASKS):
        done = (tasks.get(key) or {}).get("finalized_ns")
        group[short + "_finished_between_choice_and_check"] += (
            None not in (done, prepared, validated) and prepared < done < validated)
    group["change_applied"] += receipt.get("applied_ns") is not None
    group["rejected_before_execution"] += receipt.get("status") == "rejected"
    group["rejection_names_the_changed_input"] += receipt.get("status") == "rejected" and bool(receipt.get("changed_versions"))
    group["regular_requests"] += len(requests)
    group["regular_requests_not_correct"] += sum(r.get("correct") is not True for r in requests)
    group["regular_requests_not_timely"] += sum(r.get("timely") is not True for r in requests)


def article5_series1() -> dict:
    path = paths.series1_zip()
    if path is None:
        return {"available": False, "series": "article5/series1"}
    archive = A5.load(path)
    rows, facts = [], Counter()
    between = defaultdict(Counter)
    for _, episode in archive["episodes"]:
        flags = empty_flags()
        article5_between(episode, between[episode.get("condition", "?") + " / " + episode.get("protocol", "?")], facts)
        ticket = (episode.get("prepared") or {}).get("ticket") or {}
        receipt = episode.get("postcondition_observation") or episode.get("receipt") or {}
        flags["L1"].update(record_before_decision=bool(episode.get("plan_sha256")))
        versions = dict(map(tuple, ticket.get("read_versions") or []))
        facts["phase_set_is_a_declared_fact_with_version"] += "phase_set" in versions
        flags["L3"].update(decision_record_with_time=ticket.get("prepared_ns") is not None,
                           own_identifier_or_version=bool(ticket.get("decision_id")) and bool(receipt.get("payload_digest")),
                           inputs_named=bool(versions))
        flags["L4"].update(executor_events=receipt.get("validated_ns") is not None,
                           acceptance_and_application_separate="validated_ns" in receipt and "applied_ns" in receipt,
                           names_task=bool(receipt.get("decision_id")), stored_by_executor_itself=False)
        facts["change_applied"] += receipt.get("applied_ns") is not None
        facts["rejected_at_admission"] += receipt.get("status") == "rejected"
        requests = episode.get("legitimate_requests") or []
        flags["L6"].update(regular_result_recorded=bool(requests),
                           sla_threshold_recorded=bool(requests) and all("timely" in r for r in requests))
        rows.append(flags)
    assigned = archive["attempt"]["plan"]["design"]["planned_episodes"]
    out = summarise(rows, assigned)
    out.update({"available": True, "series": "article5/series1", "articles": ["article5"],
                "unit": "planned episode", "evidence_kind": KIND_LOGS, "zip_sha256": archive["zip_sha256"],
                "facts": dict(sorted(facts.items())),
                "between_choice_and_execution": {
                    "evidence_kind": KIND_LOGS,
                    "what_changes": "a declared fact of the fixture (forecast, budget, time condition) or the end of one "
                                    "of the two simultaneous file tasks; the assignment and its addressee do not exist "
                                    "in this series",
                    "moments": {"choice": "prepared.ticket.prepared_ns", "event": "intervening_event.started_ns, "
                                "completed_ns", "check_before_execution": "receipt.validated_ns",
                                "execution": "receipt.mutation_started_ns, applied_ns",
                                "tasks": "tasks[].begin_ns, end_ns, finalized_ns",
                                "regular_requests": "legitimate_requests[].status, correct, timely",
                                "clock": "one process, one monotonic clock"},
                    "groups": {key: dict(sorted(value.items())) for key, value in sorted(between.items())}},
                "by_code_reading": {
                    "L2, L5": "the inputs are a declared fixture; no estimator is called",
                    "L4.stored_by_executor_itself": "coordinator and executor are one object under one lock in one "
                                                    "process (admission.py)",
                    "L6.meter_separate_from_controller_and_executor": "the regular client and the file task are threads "
                                                                      "of the same process (run_trial.py, "
                                                                      "benign_service.py)",
                    "L7": "the series has no teaching goal and no recipient"}})
    return out


# ---------------------------------------------------------------- whole result

def totals(series: dict) -> dict:
    rows = [block for block in series.values() if block.get("available")]
    out = {"series_available": len(rows), "series_listed": len(series),
           "assigned_tasks": sum(b["assigned_tasks"] for b in rows),
           "tasks_with_records": sum(b["tasks_with_records"] for b in rows),
           "fully_traceable": sum(b["fully_traceable"]["tasks"] for b in rows),
           "reached": {level: sum(b["levels"][level]["reached"] for b in rows) for level in ORDER},
           "note": "the four closed-loop series are used by articles 3 and 5 at once and are counted here once"}
    return out


def flatten(block: dict) -> dict:
    """Closed-loop blocks keep their levels one step deeper; give every series the same shape."""
    if "levels" in block and "levels" in block["levels"]:
        inner = block["levels"]
        flat = {k: v for k, v in block.items() if k != "levels"}
        flat.update(inner)
        return flat
    return block


def build() -> dict:
    series = {}
    for spec in SERIES:
        series["closed_loop/" + spec[0]] = flatten(closed_loop(*spec))
    series["article1/historical"] = article1_historical()
    series["article1/frozen_plan"] = article1_frozen_plan()
    for name, block in lab3_series().items():
        series["lab03/r04/" + name] = block
    for name, block in article4_series().items():
        series["article4/" + name] = block
    series["article5/series1"] = article5_series1()
    return {
        "schema": "claude_validation.traceability/1",
        "evidence_kind": KIND_LOGS + "; policy functions on archived answers: " + KIND_MODEL,
        "levels": {level: {"title": title, "conditions": list(names)} for level, (title, names) in LEVELS.items()},
        "series": series,
        "totals": totals(series),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="store the result in traceability.json")
    parser.add_argument("--check", action="store_true", help="compare the result with traceability.json")
    args = parser.parse_args(argv)
    result = build()
    text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    if args.write:
        STORED.write_text(text, encoding="utf-8", newline="\n")
    if args.check:
        same = STORED.is_file() and json.loads(STORED.read_text(encoding="utf-8")) == json.loads(text)
        print("equal to traceability.json" if same else "DIFFERENT from traceability.json")
        return 0 if same else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
