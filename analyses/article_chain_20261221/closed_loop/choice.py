"""Controller-side action proposals in a controlled, single-task pilot.

The caller supplies scoped observations available at the same causal cut for
every policy. The fixture maps them to a canonical Article 3 snapshot. Version
values and event offsets here are placeholders, never time measurements.
The caller separately checks identity, freshness, SLA and permission to apply.

PI_phase uses the six-state draft templates and inclusion rule with a q0 veto.
PI_obs uses the same rule and fallback without seeing the state. Neither arm
uses the legacy Pstate reserve. Prule uses the original direct-use comparator.
Pstate is a new fixed comparator derived from the post-hoc three-row table.
It is not the archived Pstate. Old collection q3 corresponds to new q5.
We keep q1 and q4, and extend the acquisition choice to q2 and new q3.
"""
from pathlib import Path
import random
import sys


LAB = Path(__file__).resolve().parents[3] / "experiments" / "article3-mutation-selection-lab-v03"
SOURCES = ("hypotheses_v2", "hypotheses_v3", "run_pilot", "hypotheses", "testbed", "adapter")
sys.path.insert(0, str(LAB))
try:
    import hypotheses_v3
    from run_pilot import same_input_rule
finally:
    sys.path.pop(0)
for name in SOURCES:
    if Path(sys.modules[name].__file__).resolve() != LAB / (name + ".py"):
        raise ImportError("Article 3 module collision: " + name)


TABLE = {"q0": "a0", "q1": "aS", "q2": "aS", "q3": "aS", "q4": "aE", "q5": "aS"}
# (used correspondence, acquired but unused correspondence).
FACTS = {
    "both": ("e", "s"),
    "reverse": ("s", "e"),
    "endpoint": ("e", None),
    "binding": (None, "s"),
    "use_binding": ("s", None),
    "acquire_endpoint": (None, "e"),
    "none": (None, None),
}


def _snapshot(facts):
    """Expand only observed uses and advertisements, always on distinct resources."""
    version = {"endpoint_version": 1, "binding_version": "b1"}
    config = dict(version, schemas={})
    events = []
    used, advertised = FACTS[facts]
    for dep, acquisition in ((used, False), (advertised, True)):
        if dep is None:
            continue
        config["schemas"][dep] = dict(dependencies=[dep], gateway_available=False)
        common = dict(resource_id=dep, source="http", received_s=0, status=200)
        if acquisition:
            events.append(dict(common, access_path="catalog", method="GET",
                               path="/catalog/"+dep, advertised=version))
        else:
            events.append(dict(common, access_path="direct", method="POST",
                               path="/work/"+dep, **version))
    return dict(config=config, events=events)


def _information(facts, seed, states=None):
    snapshot = _snapshot(facts)
    return hypotheses_v3.choose_action(
        snapshot, cutoff_s=1, states=states,
        scope={"targets": sorted(snapshot["config"]["schemas"])},
        fallback="a0", seed=seed,
    )["selected_action"]


def pick(policy, phases, facts, seed):
    """No effect on the service. Return a candidate for separate admission."""
    if type(seed) is not int or type(facts) is not str or facts not in FACTS:
        raise ValueError("invalid pilot observations or seed")
    if policy == "PI_obs":
        return _information(facts, seed)
    if policy == "Prule":
        fallback = random.Random(seed + 100000).choice(["aE", "aS"])
        return same_input_rule(_snapshot(facts), 1, fallback, seed)["selected_action"]
    if policy not in ("Pstate", "PI_phase"):
        raise ValueError("unsupported pilot policy")
    if (type(phases) is not list or not phases
            or not all(type(p) is str and p in TABLE for p in phases)
            or len(set(phases)) != len(phases) or "q0" in phases):
        return "a0"
    if policy == "Pstate":
        candidates = {TABLE[p] for p in phases}
        return next(iter(candidates)) if len(candidates) == 1 else "a0"
    return _information(facts, seed, phases)
