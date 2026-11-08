"""Six-state templates for lab03 integration with lab02 V4 (draft, declared before any integration series).

The lab02 V4 ontology (lab02.attack-state.v4) is read directly; no integer-label
projection into the r04 workflow phases exists (the contract forbids it):

    q0  independently confirmed benign activity        -> nothing is active (a0 upstream)
    q1  reconnaissance                                  -> every acquisition in scope
    q2  initial-access attempt                          -> every acquisition in scope
    q3  post-compromise discovery                       -> unused acquisitions in scope, else every acquisition
    q4  verified lateral session activity               -> uses and unused acquisitions in scope
    q5  verified local goal / collection activity       -> uses in scope
    unknown / None                                      -> everything (r04 behaviour plus acquisitions)

Scope (entity_and_target_scope of the state record) restricts activity to the
listed target resources; without targets nothing is filtered and the fact is
recorded. Observed effects are carried as diagnostics and are NOT used by this
draft table. Several admitted states are combined by union, as in r04. The
selection rule itself (formulas (2)-(4), set inclusion) is the unchanged
hypotheses_v2.choose_action; this module only supplies the activity predicate.
The table is part of the method, fixed before a series and never tuned on outcomes.
"""
from __future__ import annotations

from hypotheses_v2 import choose_action as _choose_action

TEMPLATE_VERSION = "lab03-six-state-templates-v3-draft"
TEMPLATE_STATUS = "declared_untuned_before_integration_series"
ONTOLOGY_VERSION = "lab02.attack-state.v4"
STATES = ("q0", "q1", "q2", "q3", "q4", "q5")
EFFECTS_USED_BY_TEMPLATES = False


def normalize_states(states):
    """Return a frozenset of known V4 state labels, or None for 'unknown'."""
    if states is None:
        return None
    if isinstance(states, str):
        states = [states]
    labels = set()
    for item in states:
        if isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 5:
            labels.add("q" + str(item))
        elif isinstance(item, str) and item in STATES:
            labels.add(item)
        else:
            return None
    return frozenset(labels) if labels else None


def _in_scope(hypothesis, targets):
    return targets is None or hypothesis["resource_id"] in targets


def _active_for_state(hypothesis, label, unused_in_scope):
    kind, unused = hypothesis["kind"], hypothesis["kind"] == "acquire" and not hypothesis["used"]
    if label == "q0":
        return False
    if label in ("q1", "q2"):
        return kind == "acquire"
    if label == "q3":
        return unused if unused_in_scope else kind == "acquire"
    if label == "q4":
        return kind == "use" or unused
    if label == "q5":
        return kind == "use"
    raise ValueError("unknown V4 state label")


def activity(states, scope=None):
    """Activity predicate for hypotheses_v2.choose_action: union over admitted states, filtered by scope."""
    labels = normalize_states(states)
    targets = None
    if isinstance(scope, dict) and scope.get("targets"):
        targets = frozenset(scope["targets"])

    def predicate(hypothesis, all_hypotheses):
        if not _in_scope(hypothesis, targets):
            return False
        if labels is None:
            return True
        unused_in_scope = any(h["kind"] == "acquire" and not h["used"] and _in_scope(h, targets) for h in all_hypotheses)
        return any(_active_for_state(hypothesis, label, unused_in_scope) for label in labels)
    return predicate


def choose_action(snapshot, cutoff_s, states=None, scope=None, fallback="a0", seed=0):
    """Set-inclusion selection over the six-state activity table; abstention returns ``fallback`` (a0 by default)."""
    result = _choose_action(snapshot, cutoff_s, phases=None, fallback=fallback, seed=seed, activity=activity(states, scope))
    result.update({"template_version": TEMPLATE_VERSION, "template_status": TEMPLATE_STATUS,
                   "ontology_version": ONTOLOGY_VERSION, "states": sorted(normalize_states(states) or ()) if states is not None else None,
                   "scope_applied": bool(isinstance(scope, dict) and scope.get("targets")),
                   "effects_used": EFFECTS_USED_BY_TEMPLATES})
    return result
