"""Declared rule for choosing a defensive action from a SET of admissible phases.

Articles 3-5 receive from the estimator (article 2, Codex) not one phase but the set of
phases that are still admissible at the moment of choice; in the working mode the set
keeps the regular role q0 next to the observed mechanism.  This module fixes, before any
new collection, what a policy does with such a set.  It contains no estimator code and
imports nothing from the estimator: the caller supplies the single-phase proposals of
the policy under test (for example the table printed by ``choice.pick`` for every phase
and history in a separate interpreter).

Rule D (main): the action is proposed only if the policy proposes the SAME action for
every phase of the set taken alone, the regular role included; otherwise the
configuration is kept and the reason is recorded.  A late, empty or malformed answer
keeps the configuration.  Every case stays in the denominator.

Declared sensitivity variants (never primary, reported next to D):
  B  ignore q0 when the set has other phases, then apply D to the rest
     (shows what acting on the alternative explanation would cost regular work);
  R  the reference role substituted for the set (NOT available to a controller;
     an upper bound used only to separate recognition errors from the rule itself).

Rule T (declared 2026-12-23, message 08 of Codex): what the controller does with two
admissible states when time is short.  The answer is valid until ``deadline_ns``.  Before
the collection two bounds are declared: ``action_bound_ns`` (upper bound of the duration
of the defensive action, the forecast of article 4) and ``confirm_bound_ns`` (upper bound
of the time needed to obtain a confirmation of the assignment from a source that does not
share the channel of the observer).
  * a change is started only if it ends before the deadline by the declared bound;
  * a confirmation is requested only if the action DEPENDS on it (the phases of the set
    propose different actions) and request plus action fit before the deadline;
  * otherwise the configuration is kept, the reason is recorded, the case stays in the
    denominator as its own class;
  * a confirmation that arrives too late, or names a role outside the set, keeps the
    configuration.  The controller never acts on an unconfirmed alternative explanation.
Exceeding a declared bound is counted separately; it is not repaired afterwards.

Evidence kind of anything computed with this module on archived answers: recount of old
logs; a proposal is not an executed action and not an outcome.
"""
from __future__ import annotations

KEEP = "a0"
REGULAR = "q0"
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")

REASON_SINGLE = "single_phase"
REASON_UNANIMOUS = "same_action_for_every_phase"
REASON_REGULAR = "regular_role_admissible"
REASON_SPLIT = "phases_disagree"
REASON_LATE = "late_or_full_set"
REASON_INVALID = "invalid_answer"
REASON_NO_TIME_TO_ACT = "no_time_to_act"
REASON_NO_TIME_TO_CONFIRM = "no_time_for_confirmation"
REASON_NO_SOURCE = "no_confirmation_source"
REASON_REQUEST = "confirmation_requested"
REASON_CONFIRMED = "confirmed_role"
REASON_CONFIRMATION_LATE = "confirmation_late"
REASON_CONFIRMATION_OUTSIDE = "confirmed_role_outside_the_set"

STEP_ACT = "act"
STEP_KEEP = "keep"
STEP_REQUEST = "request_confirmation"


def valid_set(phases) -> bool:
    return (isinstance(phases, (list, tuple)) and len(phases) > 0
            and all(isinstance(p, str) and p in PHASES for p in phases)
            and len(set(phases)) == len(phases))


def rule_d(phases, single: dict, timely: bool = True) -> tuple:
    """Return (action, reason).  ``single`` maps a phase to the action proposed for it alone."""
    if not valid_set(phases):
        return KEEP, REASON_INVALID
    if not timely or set(phases) == set(PHASES):
        return KEEP, REASON_LATE
    actions = {single[p] for p in phases}
    if len(actions) == 1:
        action = next(iter(actions))
        return action, (REASON_SINGLE if len(phases) == 1 else REASON_UNANIMOUS)
    if REGULAR in phases:
        return KEEP, REASON_REGULAR
    return KEEP, REASON_SPLIT


def rule_b(phases, single: dict, timely: bool = True) -> tuple:
    """Sensitivity variant: the regular role is ignored when another phase is admissible."""
    if not valid_set(phases):
        return KEEP, REASON_INVALID
    if not timely or set(phases) == set(PHASES):
        return KEEP, REASON_LATE
    rest = [p for p in phases if p != REGULAR] or list(phases)
    return rule_d(rest, single, timely)


def rule_r(reference: str, single: dict) -> tuple:
    """Reference role substituted for the answer.  Not available to a controller."""
    if reference not in PHASES:
        return KEEP, REASON_INVALID
    return single[reference], "reference_role_not_available_to_controller"


def classify(proposed: str, by_reference: str) -> str:
    """Relation of a proposal to the proposal under the reference role (not an outcome)."""
    if proposed == by_reference:
        return "same"
    if by_reference == KEEP:
        return "extra"       # a change proposed where the reference role keeps the configuration
    if proposed == KEEP:
        return "missed"      # the configuration kept where the reference role proposes a change
    return "different"


def rule_t(phases, single: dict, *, now_ns: int, deadline_ns: int, action_bound_ns: int,
           confirm_bound_ns=None, timely: bool = True) -> tuple:
    """Rule T at the moment of choice.  Return (step, action, reason).

    ``step`` is STEP_ACT (start ``action`` now), STEP_KEEP (``action`` is a0) or STEP_REQUEST
    (ask the independent source; ``action`` is a0 until ``after_confirmation`` decides).
    All times are integers on the clock of the consumer.  ``confirm_bound_ns=None`` means
    that no independent source exists.
    """
    action, reason = rule_d(phases, single, timely)
    if reason in (REASON_INVALID, REASON_LATE):
        return STEP_KEEP, KEEP, reason
    if reason in (REASON_SINGLE, REASON_UNANIMOUS):
        if action == KEEP:
            return STEP_KEEP, KEEP, reason
        if now_ns + action_bound_ns < deadline_ns:
            return STEP_ACT, action, reason
        return STEP_KEEP, KEEP, REASON_NO_TIME_TO_ACT
    # the admissible phases propose different actions: the action depends on the confirmation
    if confirm_bound_ns is None:
        return STEP_KEEP, KEEP, REASON_NO_SOURCE
    if now_ns + confirm_bound_ns + action_bound_ns < deadline_ns:
        return STEP_REQUEST, KEEP, REASON_REQUEST
    return STEP_KEEP, KEEP, REASON_NO_TIME_TO_CONFIRM


def after_confirmation(confirmed: str, phases, single: dict, *, now_ns: int, deadline_ns: int,
                       action_bound_ns: int) -> tuple:
    """Rule T when the confirmation has arrived at ``now_ns``.  Return (step, action, reason)."""
    if not valid_set(phases) or confirmed not in phases:
        return STEP_KEEP, KEEP, REASON_CONFIRMATION_OUTSIDE
    action = single[confirmed]
    if action == KEEP:
        return STEP_KEEP, KEEP, REASON_CONFIRMED
    if now_ns + action_bound_ns < deadline_ns:
        return STEP_ACT, action, REASON_CONFIRMED
    return STEP_KEEP, KEEP, REASON_CONFIRMATION_LATE
