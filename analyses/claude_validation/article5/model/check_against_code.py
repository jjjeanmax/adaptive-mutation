"""Run the model's scenarios through the real Coordinator of the Article 5 branch.

The real class is imported read-only from
``<branch>/experiments/article5-coordination-lab-v05/admission.py`` (commit
b27419b; see common/paths.py for how the branch is located). No network, no
threads, a fake clock. The selector is a trivial pure function defined here:
the object of comparison is the admission state machine, not the selection.

Evidence kind: this is execution of existing code on hand-made inputs, i.e.
code reading confirmed by running it. It is not a measurement of a stand and
not a recount of an archive.

Real ``commit``                       is compared with model variant c.
Real ``_legacy_commit_for_control``   is compared with model variant a.

The comparison is made on ONE fixed order of events per scenario, not on all
interleavings. For the real ``commit`` two things are recorded separately: does
the outcome agree with model variant c, and is the refusal produced by the
mechanism that the model represents (comparison of versions, deadline) or by
the execution slot, which the model does not have.

``code_only_checks`` then records behaviour that the model does not represent,
in particular: a refused decision is not a final loss in the real code, a NEW
decision can be prepared and is applied (the model has no re-preparation).

Usage:
    python -B check_against_code.py [--write]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))
import admission_model as M  # noqa: E402
from common import paths  # noqa: E402


def load_real_module():
    root = paths.article5_branch_root()
    if root is None:
        return None, None
    source = root / paths.ARTICLE5_LAB / "admission.py"
    spec = importlib.util.spec_from_file_location("article5_branch_admission", source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module, source


class Clock:
    def __init__(self, value=1_000):
        self.value = value

    def __call__(self):
        return self.value


def build(adm, clock, *, assigned=100, minimum_success=".95"):
    def selector(selection):
        return {"action": "aS" if "aS" in selection.eligible else "a0", "reason": "fixture"}

    facts = {
        "context": "ctx", "model.digest": "fixture", "intervention_basis": True,
        "phase_set": ("q3",), "task.t1.open": True, "task.t2.open": True, "config.binding": 1,
        "forecast.a0": adm.Forecast((0, 20, 10, 0), "f1", True, "ctx"),
        "forecast.aS": adm.Forecast((1, 10, 5, ".01"), "f1", True, "ctx"),
    }
    actions = (adm.ActionSpec("aS", "config.binding",
                              requirements=(adm.Requirement("task.t1.open", True),)),)
    return adm.Coordinator(facts=facts, actions=actions, selector=selector,
                           budget=adm.BudgetWindow("w1", assigned, minimum_success),
                           limits=adm.ServiceLimits(100, 50, 1), selector_id="fixture-selector",
                           clock_ns=clock)


REFUSAL_MECHANISM = {
    "read_versions_changed": "comparison of versions (in the model)",
    "ticket_expired": "deadline (in the model)",
    "execution_scope_busy": "execution slot (not in the model)",
}


def status(receipt) -> str:
    return "applied" if receipt.status in ("applied_pending_observation", "confirmed") else receipt.status


# ---- the model side: one fixed order of events per scenario -------------------

MODEL_TRACES = {
    "none": ("none", [("prep", "D1"), ("send", "D1"), ("deliver", 0), ("ack", 0)]),
    "task_change": ("task_change", [("prep", "D1"), ("task_change", "T1"), ("send", "D1"), ("deliver", 0), ("ack", 0)]),
    "touch": ("touch", [("prep", "D1"), ("touch", "T1"), ("send", "D1"), ("deliver", 0), ("ack", 0)]),
    "other_task_change": ("other_task_change", [("prep", "D1"), ("other_task_change", "T2"), ("send", "D1"),
                                                ("deliver", 0), ("ack", 0)]),
    "duplicate": ("duplicate", [("prep", "D1"), ("send", "D1"), ("deliver", 0), ("ack", 0), ("dup", "D1"),
                                ("deliver", 0), ("ack", 0)]),
    "expiry": ("expiry", [("prep", "D1"), ("expire", "T1"), ("send", "D1"), ("deliver", 0), ("ack", 0)]),
    "parallel": ("parallel", [("prep", "D1"), ("prep", "D2"), ("send", "D1"), ("deliver", 0), ("ack", 0),
                              ("send", "D2"), ("deliver", 0), ("ack", 0)]),
    "reorder": ("reorder", [("prep", "D1"), ("send", "D1"), ("task_change", "T1"), ("prep", "D2"), ("send", "D2"),
                            ("deliver", 1), ("deliver", 0), ("ack", 0), ("ack", 0)]),
}


def model_outcome(name: str, variant_name: str) -> dict:
    scenario_name, actions = MODEL_TRACES[name]
    scenario = M.SCENARIO_BY_NAME[scenario_name]
    variant = M.VARIANTS[variant_name]
    state = M.initial(scenario)
    for depth, action in enumerate(actions):
        if action not in M.enabled(state, scenario, variant):
            raise RuntimeError(f"model trace {name}: {action} is not enabled at step {depth}")
        state, _ = M.step(state, action, scenario, variant, depth)
    per_decision = {}
    for decision in state.dec:
        applied = sum(a["d"] == decision for a in state.applications)
        per_decision[decision] = "applied" if applied else "rejected"
    return {"applications": len(state.applications),
            "stale_application": any(a["stale"] for a in state.applications),
            "decisions": per_decision}


# ---- the code side -----------------------------------------------------------

def real_outcome(adm, name: str, *, control: bool, confirm_between: bool = False) -> dict:
    clock = Clock()
    c = build(adm, clock)

    def commit(ticket):
        return c._legacy_commit_for_control(ticket) if control else c.commit(ticket)

    def confirm(decision_id):
        receipt = c.receipt(decision_id)
        if confirm_between and receipt is not None and receipt.status == "applied_pending_observation":
            c.observe_postcondition(decision_id, True, evidence={"probe": "fixture"})

    decisions: dict[str, str] = {}
    reasons: dict[str, list] = {}
    stale = False
    p1 = c.prepare("D1", ttl_ns=1_000)
    if name == "none":
        r = commit(p1.ticket)
    elif name == "task_change":
        c.complete_task("task.t1.open")
        r = commit(p1.ticket)
        stale = status(r) == "applied"
    elif name == "touch":
        c.set_fact("task.t1.open", True)
        r = commit(p1.ticket)
    elif name == "other_task_change":
        c.complete_task("task.t2.open")
        r = commit(p1.ticket)
    elif name == "duplicate":
        r = commit(p1.ticket)
        confirm("D1")
        again = commit(p1.ticket)
        reasons["D1 second delivery"] = ["idempotent_replay=" + str(again.idempotent_replay), again.status]
    elif name == "expiry":
        clock.value += 1_001
        r = commit(p1.ticket)
        stale = status(r) == "applied"
    elif name == "parallel":
        p2 = c.prepare("D2", ttl_ns=1_000)
        r = commit(p1.ticket)
        confirm("D1")
        r2 = commit(p2.ticket)
        decisions["D2"], reasons["D2"] = status(r2), list(r2.reasons)
    elif name == "reorder":
        c.set_fact("phase_set", ("q4",))          # the basis of D1 changes; an action stays eligible
        p2 = c.prepare("D2", ttl_ns=1_000)
        r2 = commit(p2.ticket)
        confirm("D2")
        r = commit(p1.ticket)
        decisions["D2"], reasons["D2"] = status(r2), list(r2.reasons)
        stale = status(r) == "applied"
    else:
        raise ValueError(name)
    decisions["D1"], reasons["D1"] = status(r), list(r.reasons)
    return {"applications": c.read_fact("config.binding") - 1, "stale_application": stale,
            "decisions": dict(sorted(decisions.items())), "reasons": reasons}


def same(model: dict, real: dict) -> bool:
    return (model["applications"] == real["applications"]
            and model["stale_application"] == real["stale_application"]
            and model["decisions"] == real["decisions"])


def code_only_checks(adm, source: Path) -> list[dict]:
    """Behaviour of the real code that the model does not represent."""
    rows = []
    clock = Clock()
    c = build(adm, clock)
    p1 = c.prepare("D1", ttl_ns=1_000)
    c.commit(p1.ticket)
    p2 = c.prepare("D2", ttl_ns=1_000)
    rows.append({"check": "confirmation never arrives, a new decision is requested",
                 "observed": {"second_prepare_status": p2.status,
                              "candidate_reasons": list(p2.candidate_reasons.get("aS", ()))},
                 "meaning": "the execution slot stays busy; every later decision is held until "
                            "observe_postcondition(True) or reconcile_scope; the model has no such slot"})
    unknown = c.observe_postcondition("D1", None, evidence={"probe": "no answer"})
    busy_after_unknown = c.read_fact("@busy")
    c.reconcile_scope("D1", evidence={"operator": "inspected"})
    p3 = c.prepare("D3", ttl_ns=1_000)
    rows.append({"check": "observation is unknown, then explicit reconciliation",
                 "observed": {"receipt_status": unknown.status, "slot_after_unknown": busy_after_unknown,
                              "slot_after_reconcile": c.read_fact("@busy"), "next_prepare_status": p3.status},
                 "meaning": "the code has an explicit unknown state for a missing confirmation"})

    c = build(adm, Clock(), assigned=100, minimum_success=".95")
    p = c.prepare("D1", ttl_ns=1_000)
    budget = c.consume_errors(1)
    r = c.commit(p.ticket)
    rows.append({"check": "one ordinary error is counted between preparation and commit; budget still sufficient",
                 "observed": {"allowed_errors": budget.allowed_errors, "remaining": budget.remaining,
                              "forecast_error_bound": 1, "receipt_status": r.status, "reasons": list(r.reasons),
                              "changed_versions": list(r.changed_versions)},
                 "meaning": "the old ticket is refused because a version counter moved, although the action is "
                            "still admissible: the conservative rule declared in CORE_CONTRACT.md of the branch"})

    def brief(receipt) -> dict:
        return {"receipt_status": receipt.status, "reasons": list(receipt.reasons),
                "changed_versions": list(receipt.changed_versions), "new_config": receipt.new_config}

    # The refusal above is not final: a NEW decision is prepared and applied.
    again = c.prepare("D2", ttl_ns=1_000)
    second = c.commit(again.ticket)
    rows.append({"check": "after the refusal on the counter alone, a new decision is prepared and committed",
                 "observed": {"new_prepare_status": again.status, **brief(second),
                              "applications": c.read_fact("config.binding") - 1},
                 "meaning": "the action stayed admissible; the price of the conservative rule is one more "
                            "preparation; how often this happens in operation has not been measured"})

    c = build(adm, Clock())
    p = c.prepare("D1", ttl_ns=1_000)
    c.set_fact("task.t1.open", True)                      # the same value is written again
    r = c.commit(p.ticket)
    rows.append({"check": "a fact from the read set is rewritten with the same value",
                 "observed": brief(r),
                 "meaning": "declared rule of the branch: a write of the same value raises the revision"})

    c = build(adm, Clock())
    p = c.prepare("D1", ttl_ns=1_000)
    c.set_fact("task.t2.open", True)                      # not read by the decision
    r = c.commit(p.ticket)
    rows.append({"check": "a fact outside the read set is rewritten with the same value",
                 "observed": brief(r),
                 "meaning": "only the versions that the decision has read are compared"})

    c = build(adm, Clock())
    p = c.prepare("D1", ttl_ns=1_000)
    c.consume_errors(1)
    r = c._legacy_commit_for_control(p.ticket)
    rows.append({"check": "control variant, one ordinary error counted between preparation and commit",
                 "observed": brief(r),
                 "meaning": "the control variant omits the comparison of versions"})

    # One change per version of the read set, in the real commit.
    for confirmed in (False, True):
        c = build(adm, Clock())
        p1 = c.prepare("D1", ttl_ns=1_000)
        p2 = c.prepare("D2", ttl_ns=1_000)                # prepared BEFORE D1 is applied
        first = c.commit(p1.ticket)
        if confirmed:
            c.observe_postcondition("D1", True, evidence={"probe": "fixture"})
        refused = c.commit(p2.ticket)
        p3 = c.prepare("D3", ttl_ns=1_000)                # a new decision after the refusal
        third = c.commit(p3.ticket) if p3.ticket is not None else None
        rows.append({"check": "real commit, D2 prepared before D1 is applied, D1 "
                              + ("confirmed" if confirmed else "not confirmed") + ", then a new decision D3",
                     "observed": {"D1": brief(first), "D2": brief(refused), "D3_prepare_status": p3.status,
                                  "D3_candidate_reasons": list(p3.candidate_reasons.get("aS", ())),
                                  "D3": brief(third) if third is not None else None,
                                  "applications": c.read_fact("config.binding") - 1},
                     "meaning": ("a decision prepared before another one is applied is refused even after the "
                                 "first is confirmed; a new decision is then prepared and applied"
                                 if confirmed else
                                 "without the confirmation the slot refuses D2 and holds every new decision")})

    for offset, label in ((1_000, "exactly at the deadline"), (1_001, "one tick after the deadline")):
        clock = Clock()
        c = build(adm, clock)
        p = c.prepare("D1", ttl_ns=1_000)
        clock.value += offset
        r = c.commit(p.ticket)
        rows.append({"check": "deadline boundary: " + label,
                     "observed": {"receipt_status": r.status, "reasons": list(r.reasons)},
                     "meaning": "the deadline is inclusive on the coordinator's single clock; "
                                "the model has one expired/not expired bit and no clock offset between nodes"})

    text = source.read_text(encoding="utf-8")
    durable = [word for word in ("open(", "sqlite", "fsync", "socket", "pickle") if word in text]
    rows.append({"check": "durable journal or network in admission.py",
                 "observed": {"matching_words": durable, "lines": text.count("\n")},
                 "meaning": "receipts and the register of decisions live in process memory; a process stop "
                            "loses them, so 'applied but not recorded' cannot be exercised on this code"})
    return rows


def compute() -> dict | None:
    adm, source = load_real_module()
    if adm is None:
        return None
    result = {"schema": "claude_validation.article5.model_vs_code/2",
              "evidence_kind": "code_reading_confirmed_by_execution",
              "real_module": source.as_posix().split("experiments/")[-1],
              "real_module_sha256": hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
              "branch_commit": paths.ARTICLE5_BRANCH_COMMIT, "comparisons": []}
    for name in MODEL_TRACES:
        for model_variant, control, confirm in (("c", False, False), ("a", True, False), ("a", True, True)):
            if control and confirm and name not in ("duplicate", "parallel", "reorder"):
                continue
            model = model_outcome(name, model_variant)
            real = real_outcome(adm, name, control=control, confirm_between=confirm)
            refusals = sorted({reason for reasons in real["reasons"].values() for reason in reasons
                               if not reason.startswith("idempotent_replay") and reason in REFUSAL_MECHANISM})
            result["comparisons"].append({
                "scenario": name, "model_variant": model_variant,
                "real_refusal_reasons": refusals,
                "real_refusal_mechanisms": sorted({REFUSAL_MECHANISM[reason] for reason in refusals}),
                "real_call": ("_legacy_commit_for_control" if control else "commit")
                             + (" with confirmation between calls" if confirm else ""),
                "model": model, "real": real, "agree": same(model, real)})
    result["agreements"] = sum(row["agree"] for row in result["comparisons"])
    result["comparisons_total"] = len(result["comparisons"])
    commit_rows = [row for row in result["comparisons"] if row["model_variant"] == "c"]
    control_rows = [row for row in result["comparisons"] if row["model_variant"] == "a"]
    result["by_real_call"] = {
        "commit_vs_model_c": {"compared": len(commit_rows), "outcome_agrees": sum(r["agree"] for r in commit_rows),
                              "refused_by_the_slot_absent_from_the_model": [
                                  r["scenario"] for r in commit_rows
                                  if "execution slot (not in the model)" in r["real_refusal_mechanisms"]],
                              "outcome_agrees_and_no_refusal_by_the_slot": sum(
                                  r["agree"] and "execution slot (not in the model)" not in r["real_refusal_mechanisms"]
                                  for r in commit_rows)},
        "control_vs_model_a": {"compared": len(control_rows), "outcome_agrees": sum(r["agree"] for r in control_rows),
                               "disagreements": [r["scenario"] + (" (with confirmation)" if "confirmation" in r["real_call"] else "")
                                                 for r in control_rows if not r["agree"]]}}
    result["code_only_checks"] = code_only_checks(adm, source)
    return result


def stored_form(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    result = compute()
    if result is None:
        print("UNAVAILABLE: Article 5 branch work tree not found; set ARTICLE5_BRANCH_ROOT")
        return 2
    if args.write:
        (HERE / "code_check.json").write_text(stored_form(result), encoding="utf-8", newline="\n")
    for row in result["comparisons"]:
        print(f"{row['scenario']:18} model {row['model_variant']} vs {row['real_call']:58} "
              f"agree={row['agree']!s:5} model={row['model']['applications']}{row['model']['decisions']} "
              f"real={row['real']['applications']}{row['real']['decisions']} {row['real']['reasons']}")
    print("agreements", result["agreements"], "of", result["comparisons_total"])
    print("by real call", json.dumps(result["by_real_call"], ensure_ascii=False))
    for row in result["code_only_checks"]:
        print("-", row["check"], "=>", json.dumps(row["observed"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
