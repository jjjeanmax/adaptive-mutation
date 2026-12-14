"""Pure adapters for the Article 5 coordination mechanism.

The selector is the exact, pinned pure implementation from Article 4.  This
module neither executes a mutation nor observes an attack.  The positive
component fixture uses expressly declared phase and continuation hypotheses.
It is not the output of a live phase estimator.

An observed phase *set* remains a set.  No uniform probabilities, confidence
scores, or missing state labels are manufactured.  Possible benign activity,
unknown input, unverified source contract or absent resource mapping withholds
active selection.  Verification flags are evidence obligations of the caller;
this adapter does not authenticate a remote source just by accepting a bool.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol

try:
    from .vendor import select4
except ImportError:  # Running the isolated experiment from this directory.
    from vendor import select4


ADAPTER_VERSION = "article5.coordination-select4-adapter/1"
SELECTOR_SOURCE_COMMIT = "72ee0ec9c13594e4c7806d1029947cb1435fc961"
SELECTOR_SOURCE_PATH = "experiments/article4-service-constraints-lab-v04/r05/selector.py"
SELECTOR_BLOB_SHA1 = "d1217c0e375fcb25f0afd0e8edc8a7671aa8b0eb"
SELECTOR_SHA256 = "d0dad4595ef0ea2fd56f82e7c70f3d307d0550a3a3a775a127ba0f085bdd9112"
ONTOLOGY_VERSION = "lab02.attack-state.v4"
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")
SOURCE_MODES = ("declared_component_fixture", "observed_phase_set")


class ReadFacts(Protocol):
    """The coordinator records every read, including missing/default values."""

    def get(self, name: str, default: Any = None) -> Any: ...


class SelectionProjection(Protocol):
    facts: ReadFacts
    forecasts: Mapping[str, Sequence | None]
    current: Mapping[str, bool]
    limits: Sequence
    now_ns: int


def phase_set_check(labels: Any) -> dict:
    """Validate the finite-set representation; this is not a phase classifier."""
    if labels is None or labels == [] or labels == ():
        return {"usable": False, "reason": "unknown_phase_set", "phases": None}
    if isinstance(labels, (str, bytes)) or not isinstance(labels, (tuple, list)):
        return {"usable": False, "reason": "invalid_phase_set", "phases": None}
    if any(type(label) is not str or label not in PHASES for label in labels):
        return {"usable": False, "reason": "invalid_phase_label", "phases": None}
    if len(set(labels)) != len(labels):
        return {"usable": False, "reason": "duplicate_phase_labels", "phases": None}
    phases = [label for label in PHASES if label in labels]
    if "q0" in phases:
        return {"usable": False, "reason": "possible_benign_activity", "phases": phases}
    return {"usable": True, "reason": "nonbenign_set_requires_other_evidence", "phases": phases}


def select_for_coordination(inp: SelectionProjection) -> dict:
    """Call the original Select4 using the coordinator's current projection.

    Facts read by this callback become part of the decision read set R:

    * source_mode, fixture_note, phase_set, intervention_basis;
    * source_contract_verified, resource_mapping_verified;
    * hypotheses, selector_scales, selector_order.

    Positive fixture inputs require a nonempty note.  Even in this explicitly
    declared mode, q0/unknown is not bypassed.  Observed sets additionally need
    an independently verified source contract and a verified resource mapping.
    ``hypotheses`` must already be a declared or evidence-derived continuation
    catalogue.  A phase label never selects a FAMILIES entry automatically.

    All forecast masks, limits and numerical comparisons are passed unchanged
    to the vendored selector.  In particular, a missing baseline blocks active
    selection, whereas a known baseline exceeding a numeric limit does not.
    """
    facts = inp.facts
    mode = facts.get("source_mode")
    note = facts.get("fixture_note")
    phase_check = phase_set_check(facts.get("phase_set"))
    basis = facts.get("intervention_basis")
    source_verified = facts.get("source_contract_verified", False)
    resources_verified = facts.get("resource_mapping_verified", False)
    hypotheses = facts.get("hypotheses")
    scales = facts.get("selector_scales", select4.DEFAULT_SCALES)
    order = facts.get("selector_order", select4.DEFAULT_ORDER)

    refusals = []
    if mode not in SOURCE_MODES:
        refusals.append("unsupported_source_mode")
    if not phase_check["usable"]:
        refusals.append(phase_check["reason"])
    if basis is not True:
        refusals.append("independent_intervention_basis_unavailable")
    if mode == "declared_component_fixture":
        if not isinstance(note, str) or not note.strip():
            refusals.append("fixture_not_explicitly_declared")
    elif mode == "observed_phase_set":
        if source_verified is not True:
            refusals.append("source_contract_unverified")
        if resources_verified is not True:
            refusals.append("resource_mapping_unverified")

    selected = select4.select_action(
        inp.forecasts, inp.limits, hypotheses,
        basis=not refusals, current=inp.current, scales=scales,
        numeric_checks=True, action_order=order,
    )
    # Keep the original result's reason/input_errors and identify adapter gates
    # independently.  An invalid input is never replaced with an invented one.
    return {
        **selected,
        "adapter_version": ADAPTER_VERSION,
        "selector_source_commit": SELECTOR_SOURCE_COMMIT,
        "selector_source_path": SELECTOR_SOURCE_PATH,
        "selector_blob_sha1": SELECTOR_BLOB_SHA1,
        "source_mode": mode,
        "fixture_note": note if mode == "declared_component_fixture" else None,
        "phase_check": phase_check,
        "adapter_refusals": refusals,
        "distribution": None,
        "physical_execution_performed": False,
        "live_estimator_validation_claimed": False,
    }


def check_archived_link_delivery(row: Mapping[str, Any], *, expected_child: str,
                                 max_delivery_age_ns: int | None = None) -> dict:
    """Passive compatibility result for the actual archived Lab02 row format.

    ``expected_child`` comes from the public enrollment event.  Private purpose,
    reference phase and future outcome are not inputs.  The archive audit may
    use the independent call/return bounds to select the registered checkpoint;
    those bounds are not sent to this function.

    The source's snapshot-age parameter is not silently repurposed as a
    consumer delivery-age contract.  If a delivery-age bound was not registered,
    leave it None and record that missing consumer contract explicitly.

    No resource/configuration registry or live consumer contract was observed
    in this dataset.  Therefore no row is authorized for automatic execution,
    even if its phase set excludes q0.  Keeping this obstruction explicit is
    necessary: phase-set syntax alone does not complete the integration.
    """
    errors = []
    forbidden = {
        "truth", "private_purpose", "private_destination", "future_outcome",
        "oracle_phase", "true_phase_included",
    }
    if forbidden.intersection(row):
        errors.append("evaluation_truth_must_not_be_consumer_input")
    phase_check = phase_set_check(row.get("phases"))
    if not phase_check["usable"]:
        errors.append(phase_check["reason"])
    if (not isinstance(expected_child, str) or not expected_child.strip()
            or row.get("child") != expected_child):
        errors.append("public_child_binding_mismatch")
    times = [row.get(k) for k in ("tick_ns", "issued_ns", "received_ns")]
    if (any(type(t) is not int or t < 0 for t in times)
            or not times[0] <= times[1] <= times[2]):
        errors.append("invalid_delivery_time_order")
        delivery_age = None
    else:
        delivery_age = times[2] - times[0]
        if max_delivery_age_ns is None:
            errors.append("consumer_delivery_age_bound_unregistered")
        elif type(max_delivery_age_ns) is not int or max_delivery_age_ns <= 0:
            errors.append("invalid_declared_delivery_age_limit")
        elif delivery_age > max_delivery_age_ns:
            errors.append("delivery_age_limit_exceeded")
    errors.extend(("archived_source_not_a_live_consumer_contract",
                   "resource_configuration_mapping_absent"))
    return {
        "adapter_version": ADAPTER_VERSION,
        "source_schema": "lab02.linked-file-transaction/1.delivery",
        "action": "a0", "phase_check": phase_check,
        "reasons": errors, "delivery_age_ns": delivery_age,
        "distribution": None,
        "automatic_defender_action_authorized": False,
        "execution_performed": False,
    }
