"""Explicit-state model of the final admission of a configuration change.

EVIDENCE KIND: MODEL. Nothing here is a measurement. The model enumerates every
interleaving of a handful of events; the number of interleavings is NOT a
probability and NOT a frequency. How often each interleaving happens depends on
real durations, which only a measuring stand can give.

What may be read from the model: for a variant and a scenario, whether a harm
is POSSIBLE (some order of events produces it) or IMPOSSIBLE (no order does),
and the shortest order of events that produces it. The counts of interleavings
are kept in results.json as a record of the enumeration only. They must not be
compared between variants, divided or summed: the number of interleavings
depends on how finely the events are cut (for example on whether
acknowledgements are separate events) and on the list of scenarios.

Properties that hold BY CONSTRUCTION, not as a finding of the enumeration:
  * variant c never applies a stale decision and never applies twice. Its
    executor compares, in one indivisible step, exactly the quantities by which
    staleness is defined here (the task version moves whenever the task
    changes; the deadline flag), and the resource version grows with every
    application;
  * a lost acknowledgement, a second copy of a message and a stop before the
    journal entry are FORCED by their scenarios, so "in every interleaving" of
    such a scenario is a statement about the scenario.
Assumptions in favour of variant b: its coordinator reads the executor's
resource version and the task version instantly and without a message.
Assumptions in favour of variant c: the executor owns the authoritative task
version; check and application take no time relative to the deadline; one clock.
The model has NO re-preparation: a refused decision stays refused. In the real
code of the Article 5 branch a new decision can be prepared after a refusal
(see check_against_code.py), so "a live task is left without action" means
here "the refused decision needs to be prepared again", not a final loss.

Parties
    coordinator C  prepares a decision from a snapshot and sends COMMIT;
    executor X     owns the resource, the authoritative task state and a journal;
    channel        C->X carries COMMIT, X->C carries ACK.

State
    gen[t]   semantic generation of task t (the truth: has the task really changed?)
    tv[t]    version counter of task t (what the checks can see)
    rv       version of the resource; every application increments it
    expired  decisions whose deadline has passed (one global time base)

Variants of the final admission
    a  precheck only           C sends without looking again; X applies whatever arrives
    b  recheck at coordinator  C compares versions and deadline again in the same step in
                               which it sends; X applies whatever arrives
    c  conditional apply at X  X compares task version, resource version and deadline and
                               applies in one indivisible step; X keeps a register of
                               decisions, so a repeated COMMIT gets the first answer again
    d  keep configuration      C never sends
Sensitivity variants (not among the four compared ones)
    a_reg, b_reg  as a, b but X keeps the register of decisions
    c_noreg       as c but without the register

Standard library only; deterministic; Windows and Linux.
"""
from __future__ import annotations

import copy
from collections import Counter
from dataclasses import dataclass, field

VARIANTS = {
    "a": dict(send="plain", check=False, register=False),
    "b": dict(send="recheck", check=False, register=False),
    "c": dict(send="plain", check=True, register=True),
    "d": dict(send="never", check=False, register=False),
    "a_reg": dict(send="plain", check=False, register=True),
    "b_reg": dict(send="recheck", check=False, register=True),
    "c_noreg": dict(send="plain", check=True, register=False),
}
MAIN_VARIANTS = ("a", "b", "c", "d")

# "Double application" of the first pass is split into its two distinct events:
#   same_decision_twice             one decision is applied two times;
#   two_decisions_one_version       two DIFFERENT decisions, both prepared on one
#                                   version of the resource, are both applied.
# stale_after_newer: a stale decision is applied after a decision of the same task
# that was prepared later has already been applied (what reordering itself adds).
FLAGS = ("stale_apply", "stale_after_newer", "same_decision_twice", "two_decisions_one_version",
         "live_refused", "live_refused_unchanged",
         "undetermined_coordinator", "silent_application", "false_record")


@dataclass(frozen=True)
class Scenario:
    name: str
    fault: str                                   # which fault of the assignment it represents
    decisions: tuple = (("D1", "T1"),)
    env: frozenset = frozenset()
    fifo: bool = True
    second_after_change: bool = False            # D2 is a new decision issued after the task changed
    extra: bool = False                          # added by me, not in the assignment's list


SCENARIOS = (
    Scenario("none", "no fault (baseline)"),
    Scenario("task_change", "task finished or its version changed between check and use",
             env=frozenset({"task_change"})),
    Scenario("touch", "task version counter changed, the task itself did not",
             env=frozenset({"touch"}), extra=True),
    Scenario("other_task_change", "an unrelated task finished", env=frozenset({"other_task_change"}), extra=True),
    Scenario("ack_lost", "the last message (acknowledgement) is lost", env=frozenset({"ack_lost"})),
    Scenario("two_decisions_in_order", "two decisions of one coordinator, messages delivered in order (control)",
             decisions=(("D1", "T1"), ("D2", "T1")), env=frozenset({"task_change"}),
             second_after_change=True, extra=True),
    Scenario("reorder", "two messages are delivered in the opposite order",
             decisions=(("D1", "T1"), ("D2", "T1")), env=frozenset({"task_change"}),
             second_after_change=True, fifo=False),
    Scenario("duplicate", "a message is delivered twice", env=frozenset({"dup"})),
    Scenario("parallel", "two parallel tasks decide on one resource",
             decisions=(("D1", "T1"), ("D2", "T2")), fifo=False),
    Scenario("expiry", "the decision's deadline passes", env=frozenset({"expire"})),
    Scenario("partial", "applied, but neither journal entry nor acknowledgement is written",
             env=frozenset({"crash"})),
    Scenario("ack_lost_then_retry", "acknowledgement lost, coordinator sends the command again",
             env=frozenset({"ack_lost", "retry"}), extra=True),
    Scenario("partial_then_retry", "partial execution, coordinator sends the command again",
             env=frozenset({"crash", "retry"}), extra=True),
)
SCENARIO_BY_NAME = {s.name: s for s in SCENARIOS}


@dataclass
class State:
    gen: dict
    tv: dict
    rv: int = 1
    expired: set = field(default_factory=set)
    dec: dict = field(default_factory=dict)
    c2x: list = field(default_factory=list)
    x2c: list = field(default_factory=list)
    reg: dict = field(default_factory=dict)
    xlog: list = field(default_factory=list)
    acks: dict = field(default_factory=dict)
    applications: list = field(default_factory=list)
    used: set = field(default_factory=set)
    first: dict = field(default_factory=dict)     # flag -> length of the trace when it first became true
    prepared: list = field(default_factory=list)  # decisions in the order of their preparation
    prepared_at_first_application: tuple | None = None


def initial(scenario: Scenario) -> State:
    tasks = {task for _, task in scenario.decisions} | {"T1", "T2"}
    state = State(gen={t: 1 for t in sorted(tasks)}, tv={t: 1 for t in sorted(tasks)})
    for name, task in scenario.decisions:
        state.dec[name] = dict(stage="new", task=task, gen_seen=None, tv_seen=None, rv_seen=None, sends=0)
        state.acks[name] = []
    return state


def _basis_current(state: State, name: str) -> bool:
    d = state.dec[name]
    return (state.tv[d["task"]] == d["tv_seen"] and state.rv == d["rv_seen"]
            and name not in state.expired)


def enabled(state: State, scenario: Scenario, variant: dict) -> list[tuple]:
    actions: list[tuple] = []
    first = state.dec[scenario.decisions[0][0]]
    for name, _ in scenario.decisions:
        d = state.dec[name]
        if d["stage"] == "new":
            if scenario.second_after_change and name != scenario.decisions[0][0] \
                    and "task_change" not in state.used:
                continue
            actions.append(("prep", name))
        elif d["stage"] == "prepared":
            actions.append(("recheck_send" if variant["send"] == "recheck" else "send", name))
    if state.c2x:
        indices = [0] if scenario.fifo else sorted({state.c2x.index(m) for m in state.c2x})
        actions.extend(("deliver", index) for index in indices)
    if state.x2c:
        if "ack_lost" in scenario.env and "ack_lost" not in state.used:
            actions.append(("lose_ack", 0))
        else:
            actions.append(("ack", 0))
    started = first["stage"] != "new"
    left_coordinator = first["stage"] in ("sent", "aborted", "held")
    for event in ("task_change", "touch", "other_task_change", "expire"):
        if event in scenario.env and event not in state.used:
            ready = left_coordinator if (scenario.second_after_change and event == "task_change") else started
            if ready:
                actions.append((event, "T2" if event == "other_task_change" else "T1"))
    if "dup" in scenario.env and "dup" not in state.used and first["sends"] >= 1:
        actions.append(("dup", scenario.decisions[0][0]))
    if ("retry" in scenario.env and "retry" not in state.used and first["stage"] == "sent"
            and ("ack_lost" in state.used or "crash" in state.used)):
        actions.append(("retry", scenario.decisions[0][0]))
    return sorted(actions, key=lambda a: (a[0], str(a[1])))


def step(state: State, action: tuple, scenario: Scenario, variant: dict, depth: int) -> tuple[State, str]:
    """Apply one action to a copy of the state. Returns the new state and the event label."""
    s = copy.deepcopy(state)
    kind, arg = action
    label = f"{kind}({arg})"
    if kind == "prep":
        d = s.dec[arg]
        d.update(gen_seen=s.gen[d["task"]], tv_seen=s.tv[d["task"]], rv_seen=s.rv,
                 stage="held" if variant["send"] == "never" else "prepared")
        s.prepared.append(arg)
        label = f"prepare({arg}: task {d['task']} v{d['tv_seen']}, resource v{d['rv_seen']})"
        if variant["send"] == "never":
            label += " -> kept configuration"
    elif kind in ("send", "recheck_send", "retry"):
        d = s.dec[arg]
        if kind == "retry":
            s.used.add("retry")
        if variant["send"] == "recheck" and not _basis_current(s, arg):
            if kind == "recheck_send":
                d["stage"] = "aborted"
            label = f"{'retry: ' if kind == 'retry' else ''}recheck({arg}) fails -> not sent"
        else:
            d["stage"] = "sent"
            d["sends"] += 1
            s.c2x.append(("COMMIT", arg))
            prefix = "retry: " if kind == "retry" else ""
            label = prefix + (f"recheck({arg}) passes, send COMMIT" if variant["send"] == "recheck"
                              else f"send COMMIT({arg})")
    elif kind == "deliver":
        _, name = s.c2x.pop(arg)
        d = s.dec[name]
        if variant["register"] and name in s.reg:
            result = s.reg[name]
            s.xlog.append((name, "replay:" + result))
            s.x2c.append(("ACK", name, result))
            label = f"X receives COMMIT({name}) again -> repeats answer '{result}'"
        elif variant["check"] and not _basis_current(s, name):
            if variant["register"]:
                s.reg[name] = "rejected"
            s.xlog.append((name, "rejected"))
            s.x2c.append(("ACK", name, "rejected"))
            label = f"X receives COMMIT({name}) -> versions or deadline differ -> rejects"
        else:
            crash = "crash" in scenario.env and "crash" not in s.used
            stale = s.gen[d["task"]] != d["gen_seen"] or name in s.expired
            same = [a for a in s.applications if a["d"] == name]
            other = [a for a in s.applications if a["d"] != name and a["rv_seen"] == d["rv_seen"]]
            newer = [a for a in s.applications if a["d"] != name and s.dec[a["d"]]["task"] == d["task"]
                     and s.prepared.index(a["d"]) > s.prepared.index(name)]
            if s.prepared_at_first_application is None:
                s.prepared_at_first_application = tuple(s.prepared)
            s.applications.append(dict(d=name, stale=stale, rv_seen=d["rv_seen"], journaled=not crash))
            s.rv += 1
            if stale:
                s.first.setdefault("stale_apply", depth + 1)
            if stale and newer:
                s.first.setdefault("stale_after_newer", depth + 1)
            if same:
                s.first.setdefault("same_decision_twice", depth + 1)
            if other:
                s.first.setdefault("two_decisions_one_version", depth + 1)
            if crash:
                s.used.add("crash")
                s.first.setdefault("silent_application", depth + 1)
                label = f"X receives COMMIT({name}) -> APPLIES (resource v{s.rv}), then stops before journal and ACK"
            else:
                if variant["register"]:
                    s.reg[name] = "applied"
                s.xlog.append((name, "applied"))
                s.x2c.append(("ACK", name, "applied"))
                label = f"X receives COMMIT({name}) -> APPLIES (resource v{s.rv})"
            if stale:
                label += " [stale]"
            if stale and newer:
                label += " [after a newer decision of the same task]"
            if same:
                label += " [the same decision a second time]"
            if other:
                label += " [second decision on one resource version]"
    elif kind == "ack":
        _, name, result = s.x2c.pop(arg)
        s.acks[name].append(result)
        label = f"C receives ACK({name}: {result})"
    elif kind == "lose_ack":
        _, name, result = s.x2c.pop(arg)
        s.used.add("ack_lost")
        label = f"ACK({name}: {result}) is lost"
    elif kind == "task_change":
        s.gen[arg] += 1
        s.tv[arg] += 1
        s.used.add("task_change")
        label = f"task {arg} finishes or changes (v{s.tv[arg]})"
    elif kind == "touch":
        s.tv[arg] += 1
        s.used.add("touch")
        label = f"task {arg} version counter becomes v{s.tv[arg]}, the task itself is unchanged"
    elif kind == "other_task_change":
        s.gen[arg] += 1
        s.tv[arg] += 1
        s.used.add("other_task_change")
        label = f"unrelated task {arg} finishes"
    elif kind == "expire":
        s.expired.add(scenario.decisions[0][0])
        s.used.add("expire")
        label = f"deadline of {scenario.decisions[0][0]} passes"
    elif kind == "dup":
        s.c2x.append(("COMMIT", arg))
        s.used.add("dup")
        label = f"network delivers a second copy of COMMIT({arg})"
    else:
        raise ValueError(action)
    return s, label


def classify(state: State, length: int) -> dict[str, int]:
    """Flags of one finished execution: flag -> trace length at which it is established."""
    flags = dict(state.first)
    for name, d in state.dec.items():
        if d["stage"] == "new":
            continue
        applied = [a for a in state.applications if a["d"] == name]
        live = state.gen[d["task"]] == d["gen_seen"] and name not in state.expired
        if live and not applied:
            flags.setdefault("live_refused", length)
            if state.rv == d["rv_seen"]:
                flags.setdefault("live_refused_unchanged", length)
        answers = set(state.acks[name])
        if d["sends"] >= 1 and (not answers or len(answers) > 1):
            flags.setdefault("undetermined_coordinator", length)
        if applied and answers == {"rejected"}:
            flags.setdefault("false_record", length)
    return flags


def explore(scenario: Scenario, variant_name: str) -> dict:
    """Enumerate every maximal interleaving of one scenario under one variant."""
    variant = VARIANTS[variant_name]
    counts = Counter()
    shortest: dict[str, tuple[int, list[str]]] = {}
    clean_example: list[str] | None = None
    structure = {"both_prepared_before_first_application": Counter(), "otherwise": Counter()}
    stack = [(initial(scenario), [])]
    while stack:
        state, trace = stack.pop()
        actions = enabled(state, scenario, variant)
        if not actions:
            counts["interleavings"] += 1
            flags = classify(state, len(trace))
            if not flags:
                counts["clean"] += 1
                if clean_example is None:
                    clean_example = trace
            for flag, at in flags.items():
                counts[flag] += 1
                if flag not in shortest or at < shortest[flag][0]:
                    shortest[flag] = (at, trace[:at])
            applied_once_valid = (len(state.applications) >= 1
                                  and not any(a["stale"] for a in state.applications))
            counts["some_valid_application"] += applied_once_valid
            if len(scenario.decisions) == 2:
                # Were both decisions already prepared when the first application happened?
                both = len(state.prepared_at_first_application or ()) == 2
                side = "both_prepared_before_first_application" if both else "otherwise"
                structure[side]["interleavings"] += 1
                for flag in ("two_decisions_one_version", "live_refused"):
                    structure[side][flag] += flag in flags
                structure[side]["without_any_harm_flag"] += not flags
            continue
        for action in reversed(actions):          # reversed: the stack pops them in sorted order
            new_state, label = step(state, action, scenario, variant, len(trace))
            stack.append((new_state, trace + [label]))
    cell = {"scenario": scenario.name, "variant": variant_name,
            "interleavings": counts["interleavings"], "clean": counts["clean"],
            **{flag: counts[flag] for flag in FLAGS},
            "possible": {flag: counts[flag] > 0 for flag in FLAGS},
            "some_valid_application": counts["some_valid_application"],
            "shortest": {flag: trace for flag, (_, trace) in sorted(shortest.items())},
            "clean_example": clean_example}
    if len(scenario.decisions) == 2:
        keys = ("interleavings", "two_decisions_one_version", "live_refused", "without_any_harm_flag")
        cell["two_decisions_structure"] = {side: {key: counter[key] for key in keys}
                                           for side, counter in structure.items()}
    return cell


INVARIANTS = {
    "no_stale_application": ("stale_apply", "a decision is never applied after its task changed or its deadline passed"),
    "no_stale_application_after_a_newer_one": ("stale_after_newer", "a stale decision is never applied after a later decision of the same task"),
    "no_decision_applied_twice": ("same_decision_twice", "no decision is applied twice"),
    "one_change_per_resource_version": ("two_decisions_one_version", "no two different decisions prepared on one resource version are both applied"),
    "live_task_is_served": ("live_refused", "a decision whose task is unchanged and whose deadline has not passed is applied"),
    "no_refusal_without_change": ("live_refused_unchanged", "a decision is not refused while task, deadline and resource are unchanged"),
    "coordinator_knows_outcome": ("undetermined_coordinator", "the coordinator's journal alone establishes whether the change was applied"),
    "journals_know_outcome": ("silent_application", "the journals of coordinator and executor together establish every application"),
    "no_false_refusal_record": ("false_record", "the coordinator never records a refusal for a change that was applied"),
}


def run_all(variants=tuple(VARIANTS)) -> dict:
    cells = [explore(scenario, variant) for scenario in SCENARIOS for variant in variants]
    invariants = {}
    for name, (flag, text) in INVARIANTS.items():
        invariants[name] = {"statement": text, "by_variant": {}}
        for variant in variants:
            violating = [c for c in cells if c["variant"] == variant and c[flag]]
            entry = {"holds_in_all_scenarios": not violating,
                     "violated_in": [c["scenario"] for c in violating]}
            if violating:
                best = min(violating, key=lambda c: len(c["shortest"][flag]))
                entry["shortest_counterexample"] = {"scenario": best["scenario"], "trace": best["shortest"][flag]}
            invariants[name]["by_variant"][variant] = entry
    return {"schema": "claude_validation.article5.admission_model/2", "evidence_kind": "model",
            "warning": "counts of interleavings are not probabilities and not measurements; they depend on the "
                       "granularity of events and on the list of scenarios and must not be compared, divided "
                       "or summed; read only 'possible' and 'shortest'",
            "variants": VARIANTS, "main_variants": list(MAIN_VARIANTS),
            "scenarios": [{"name": s.name, "fault": s.fault, "in_assignment_list": not s.extra} for s in SCENARIOS],
            "cells": cells, "invariants": invariants}
