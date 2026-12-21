"""Cross two independent archives as a decision sensitivity calculation only."""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import sys
from zipfile import ZipFile

from verify_goals import PINS, RAW, episodes, require

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments/article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review.change_trial import assignment_score as scoring
from workflow_phase_review.evaluate import parse
from workflow_phase_review.lab03_bridge import consumer

RUN = LAB / "workflow_phase_review/change_trial/assignment_measured"
PIN = "ee9e0dad1c68cb68fda29cf18ce60ffb3ce2231d7ea3099e8197615b3bc6a6bc"
TABLE = consumer.hypotheses_v3
ARMS = ("static", "observations", "references", "registered", "label")


def numeric(value):
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError("expected a measurement")


def decisions():
    """Use one unmodified pre-decision snapshot per family. No old phase codes are consumed."""
    path = RAW / "ci_42402502702/attempt_1/lab03-main-eps0-evidence-42402502702-1.zip"
    require(sha256(path.read_bytes()).hexdigest() == PINS["main_eps0"], "wrong selection archive")
    seen = set()
    with ZipFile(path) as archive:
        for record in episodes(archive):
            spec = record["spec"]
            if spec["policy"] != "P0":
                continue
            key = spec["case_id"], spec["block"]
            require(key not in seen and not record["decision_observation"]["mutations"], "bad baseline")
            seen.add(key)
            snap = record["decision_observation"]
            cutoff = record["controller_decision"]["observation_cutoff_s"]
            require(cutoff == snap["end_s"] and all(e["received_s"] <= cutoff for e in snap["events"]),
                    "post-cutoff observations")
            snap = json.loads(json.dumps(snap, default=numeric))
            menu = {}
            for state in ("q0", "q3", "q5", None):
                choice = TABLE.choose_action(snap, float(cutoff), states=state, scope=None, fallback="a0", seed=0)
                D = choice["D"]
                best = {a for a in D if D[a] and all(set(other) <= set(D[a]) for other in D.values())}
                require(choice["selected_action"] in (best or {"a0"}), "selector mismatch")
                menu[state] = choice["selected_action"], tuple(sorted(best or {"a0"}))
            yield menu
    require(len(seen) == 203, "missing reference snapshots")


def uses():
    """Reconstruct the physical target separately for each check by owner order."""
    raw = (RUN / "raw.jsonl").read_bytes()
    require(sha256(raw).hexdigest() == PIN, "wrong assignment series")
    logs = {k: (RUN / (k + ".jsonl")).read_bytes() for k in scoring.destination.ROUTES}
    result = scoring.summarize(raw, parse((RUN / "freeze.json").read_bytes()), logs)
    require(result["complete"] and result == parse((RUN / "results.json").read_bytes()), "changed deliveries")
    counts = Counter()
    for line, task in zip(raw.splitlines(), result["tasks"], strict=True):
        record = parse(line)
        for check in record["checks"]:
            if check["order"] >= record["ledger"][-1]["end_order"]:
                require(check["owner_phase"] is None and check["unbound_owner_phase"] is None, "stale decision")
                continue
            i = scoring.at(record["ledger"], check["checked_ns"])
            require(i is not None and i + 1 == check["operation_version"], "invalid current version")
            label = task["labels"][i]
            counts[record["condition"], label, check["unbound_owner_phase"], check["owner_phase"]] += 1
    require(sum(counts.values()) == result["groups"]["all"]["strict"]["use_active"], "use denominator")
    return counts


def evaluate(menu, reference, registered, label):
    """No-change on unresolved estimate. Observations-only deliberately activates all hypotheses."""
    hold = ("a0", ("a0",))
    return dict(static=hold, observations=menu[None], references=menu[reference] if reference else hold,
                registered=menu[registered] if registered else hold, label=menu[label])


def audit():
    menus = list(decisions())
    sizes = Counter()
    for menu in menus:
        sizes[",".join(k + "=" + "/".join(menu[s][1]) for k, s in
                       (("obs", None), ("q0", "q0"), ("q3", "q3"), ("q5", "q5")))] += 1
    by_group = defaultdict(lambda: {arm: Counter(rows=0, same_action=0, same_menu=0, hold_vs_change=0,
                                             change_vs_hold=0, different_change=0) for arm in ARMS})
    pairs = defaultdict(Counter)
    reverse_tie = Counter()
    unresolved = Counter()
    count = uses()
    for (condition, label, reference, registered), n in count.items():
        for arm, phase in (("references", reference), ("registered", registered)):
            if phase is None:
                unresolved[arm] += n
        for menu in menus:
            choices = evaluate(menu, reference, registered, label)
            actual, options = choices["label"]
            for arm, (_, allowed) in choices.items():
                reverse_tie[arm] += n * (allowed[0] == options[0])
            for group in ("all", condition, label):
                pairs[group][choices["references"][0] + "->" + choices["registered"][0]] += n
                for arm, (decision, allowed) in choices.items():
                    c = by_group[group][arm]
                    c["rows"] += n
                    c["same_menu"] += n * (allowed == options)
                    if actual == decision:
                        c["same_action"] += n
                    elif decision == "a0":
                        c["hold_vs_change"] += n
                    elif actual == "a0":
                        c["change_vs_hold"] += n
                    else:
                        c["different_change"] += n
    for arm, c in by_group["all"].items():
        require(c["rows"] == sum(count.values()) * len(menus) == c["same_action"] + c["hold_vs_change"]
                + c["change_vs_hold"] + c["different_change"], "unbalanced decisions")
    a, b = [by_group["all"][k] for k in ("references", "registered")]
    ratio = Fraction(b["hold_vs_change"] - a["hold_vs_change"], a["change_vs_hold"] - b["change_vs_hold"])
    return dict(scope="Post-hoc sensitivity only. Cartesian product of unrelated archives. "
                      "No joined episodes, intervention, prevention, service or transfer claim.",
                selection_zip=PINS["main_eps0"], use_archive=PIN, active_checks=sum(count.values()),
                template=TABLE.TEMPLATE_VERSION, seed=0, fallback="a0", menus=sizes,
                by_group=by_group, references_to_registered=pairs, no_phase_at_use=unresolved,
                same_action_choose_aE_on_tie=reverse_tie, crossover_change_cost_over_hold_cost=str(ratio))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    result = audit()
    if args.verify:
        require(result == parse((HERE / "assignment_policy.json").read_bytes()), "changed policy sensitivity")
        print(result["active_checks"], sum(result["menus"].values()), "verified")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
