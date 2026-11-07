"""Public service/authentication/IAM context for genuine V4 observations.

The enrollment is externally reviewed public metadata, not a role/phase plan.
A caller-supplied digest checks equality; it does not authenticate that review.
Only source-proven current authentication or native origin identifies an IAM
subject. Permissions, operation outcomes and attempted accounts are not used.
Nothing here establishes benign intent, phase truth or physical-agent identity.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
from pathlib import Path
import re
import sys

SERVICES = Path(__file__).resolve().parent.parent / "corporate-services-v4"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))
import train_normal_reference_v4 as reference
from causal_windows_v3 import CausalWindowV3

KIND = "root_pinned_public_service_auth_IAM_enrollment_v4"
CONTEXT_FIELDS = ("service_class", "authentication_class", "business_role")
BUSINESS_ROLES = frozenset(("employee_like", "QA_admin_like"))
SERVICE_CLASSES = {"api": ("web_api", "ldap_bind"),
                   "native_delegated": ("native_session", "mutual_TLS")}
MAX_BYTES, MAX_ENTRIES, MAX_IDENTITIES = 1024 * 1024, 4096, 16384
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = object()


class ContextError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise ContextError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def text(value):
    return type(value) is str and 0 < len(value) <= 256 and value.strip() == value


def digest(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def epoch(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _fields(value, fields, reason):
    need(type(value) is dict and set(value) == set(fields), reason)


def _source_epoch(value):
    _fields(value, ("asset_id", "boot_id", "producer_id"), "closed_public_source_epoch_required")
    need(all(text(v) for v in value.values()), "bounded_public_source_epoch_required")


def _subject_key(row):
    return row["subject_kind"], row["subject_identifier"], row["registry_sha256"]


class PublicContextEnrollmentV4:
    __slots__ = ("_raw", "_raw_sha256", "_token")

    def __init__(self, value, raw_sha256, *, _authority=None):
        need(_authority is _TOKEN, "public_enrollment_loader_required")
        object.__setattr__(self, "_raw", canonical(value))
        object.__setattr__(self, "_raw_sha256", raw_sha256)
        object.__setattr__(self, "_token", _TOKEN)

    def __setattr__(self, name, value):
        raise AttributeError("public context enrollment is immutable")

    def record(self):
        need(self._token is _TOKEN and hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == MODULE_SHA,
             "public_context_implementation_changed")
        return json.loads(self._raw)

    @property
    def raw_sha256(self):
        self.record()
        return self._raw_sha256


def load_public_enrollment(raw, *, expected_raw_sha256):
    """Check a separately pinned PUBLIC metadata document, never a cohort plan.

    Both service and IAM basis receipts must be independently verified by the
    caller. The closed schema cannot carry private allocation/phase/load fields.
    The two public business classes are the prospective DEV vocabulary only.
    """
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES and digest(expected_raw_sha256)
         and hashlib.sha256(raw).hexdigest() == expected_raw_sha256, "public_enrollment_raw_pin_mismatch")
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate_public_enrollment_JSON_member")
            result[key] = value
        return result
    def invalid(_):
        raise ContextError("nonfinite_public_enrollment_JSON")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    _fields(value, ("schema_version", "kind", "enrollment_id", "reference_clock_id",
                   "available_at_reference_epoch", "valid_until_reference_epoch", "services", "IAM_subjects"),
            "closed_public_context_enrollment_required")
    need(type(value["schema_version"]) is int and value["schema_version"] == 4 and value["kind"] == KIND
         and text(value["enrollment_id"]) and text(value["reference_clock_id"]), "public_context_enrollment_version_required")
    start, end = value["available_at_reference_epoch"], value["valid_until_reference_epoch"]
    need(epoch(start) and epoch(end) and start < end, "public_metadata_reference_horizon_required")
    service_keys, subject_keys = set(), set()
    for field in ("services", "IAM_subjects"):
        need(type(value[field]) is list and len(value[field]) <= MAX_ENTRIES, "bounded_public_metadata_inventory_required")
    for row in value["services"]:
        _fields(row, ("source_family", "source_epoch", "target_scope_id", "service_class",
                      "authentication_mechanism", "public_metadata_receipt_sha256"), "closed_public_service_entry_required")
        _source_epoch(row["source_epoch"])
        need(row["source_family"] in SERVICE_CLASSES and text(row["target_scope_id"])
             and (row["service_class"], row["authentication_mechanism"]) == SERVICE_CLASSES[row["source_family"]]
             and digest(row["public_metadata_receipt_sha256"]), "public_service_class_and_mechanism_required")
        key = sha([row["source_family"], row["source_epoch"], row["target_scope_id"]])
        need(key not in service_keys, "duplicate_public_service_scope")
        service_keys.add(key)
    for row in value["IAM_subjects"]:
        _fields(row, ("subject_kind", "subject_identifier", "registry_sha256", "directory_entry_uuid",
                      "business_role", "public_metadata_receipt_sha256"), "closed_public_IAM_entry_required")
        need(row["business_role"] is None or row["business_role"] in BUSINESS_ROLES,
             "public_DEV_business_class_or_unknown_required")
        need(digest(row["public_metadata_receipt_sha256"]), "public_IAM_basis_receipt_required")
        if row["subject_kind"] == "authorization_principal_id":
            need(text(row["subject_identifier"]) and digest(row["registry_sha256"])
                 and text(row["directory_entry_uuid"]), "public_registry_principal_and_directory_identity_required")
        else:
            need(row["subject_kind"] == "certificate_sha256" and digest(row["subject_identifier"])
                 and row["registry_sha256"] is None and row["directory_entry_uuid"] is None,
                 "public_certificate_identity_required")
        key = _subject_key(row)
        need(key not in subject_keys, "duplicate_public_IAM_subject")
        subject_keys.add(key)
    return PublicContextEnrollmentV4(value, expected_raw_sha256, _authority=_TOKEN)


def _entity(row):
    return sha([row[k] for k in ("source_family", "session_source_epoch", "public_entity_id",
               "server_session_id", "target_scope_id", "reference_clock_id", "run_id", "run_origin_epoch")])


class PublicContextMapperV4:
    """Bounded source-causal origin cache; no training, labels or role inference.

    Ingest the whole contemporaneous genuine window batch before projecting
    its observations. A child may retain an earlier *verified* origin, never
    inherit an origin from the service certificate, IP, name or private actor.
    """
    def __init__(self, enrollment):
        need(type(enrollment) is PublicContextEnrollmentV4, "loaded_public_context_enrollment_required")
        self._enrollment = enrollment
        self._origins, self._current, self._last = {}, {}, None

    def observe_decision_batch(self, windows):
        windows = list(windows)
        need(windows and all(type(w) is CausalWindowV3 for w in windows), "genuine_causal_window_batch_required")
        rows = [w.as_record() for w in windows]
        decisions = {w["scheduled_decision_epoch"] for w in rows}
        need(len(decisions) == 1, "one_public_context_decision_batch_required")
        decision = next(iter(decisions))
        need(self._last is None or decision > self._last, "public_context_decision_clock_must_advance")
        additions, current = {}, {}
        for row in rows:
            need(row["window_id"] not in current, "duplicate_public_context_window")
            current[row["window_id"]] = reference.features.sha(row)
            for envelope in row["activity"] + row["context_updates"]:
                admission = envelope["admission"]
                need(admission["source_epoch"] == row["session_source_epoch"] and all(admission[k] == row[k] for k in
                     ("run_id", "run_origin_epoch", "reference_clock_id", "public_entity_id", "server_session_id", "target_scope_id")),
                     "public_context_source_window_binding_mismatch")
                need(admission["proof_complete_epoch"] <= admission["admitted_at_epoch"] <= envelope["pipeline_observed_epoch"] < decision,
                     "future_public_context_evidence_forbidden")
                if row["source_family"] != "native_delegated":
                    continue
                origin = admission["origin_attribution"]
                if origin["status"] not in ("direct_actual_server_session", "verified_parent_child_TLS_chain"):
                    continue
                cert = origin.get("origin_peer_certificate_sha256")
                need(digest(cert) and origin["actual_transport_server_session_id"] == row["server_session_id"],
                     "source_proven_native_origin_certificate_required")
                key = _entity(row)
                need(cert == additions.get(key, self._origins.get(key, cert)), "conflicting_source_native_origin")
                additions[key] = cert
        need(len(set(self._origins) | set(additions)) <= MAX_IDENTITIES, "public_origin_identity_capacity")
        self._origins.update(additions)
        self._current, self._last = current, decision

    def map(self, observation, window):
        need(type(observation) is reference.ReferenceObservationV4 and type(window) is CausalWindowV3,
             "genuine_reference_observation_and_causal_window_required")
        row, current = observation.record(), window.as_record()
        need(row["source_window_id"] == current["window_id"] and row["source_window_canonical_sha256"] == reference.features.sha(current)
             == self._current.get(current["window_id"]) and all(row["identity"][k] == current[k] for k in row["identity"]),
             "observed_public_context_feature_window_binding_mismatch")
        need(row["feature_module_sha256"] == reference.features._MODULE_SHA, "public_context_feature_contract_mismatch")
        enrolled = self._enrollment.record()
        context = dict.fromkeys(CONTEXT_FIELDS)
        reasons, subject = [], None
        valid = (current["reference_clock_id"] == enrolled["reference_clock_id"] and
                 enrolled["available_at_reference_epoch"] <= current["scheduled_decision_epoch"] < enrolled["valid_until_reference_epoch"])
        service = next((s for s in enrolled["services"] if all(s[k] == current[k] for k in ("source_family", "target_scope_id"))
                        and s["source_epoch"] == current["session_source_epoch"]), None)
        if not valid:
            reasons.append("public_metadata_not_available_in_original_reference_clock_or_horizon")
        elif service is None:
            reasons.append("public_service_epoch_scope_not_enrolled")
        else:
            context["service_class"] = service["service_class"]
            if current["source_family"] == "api":
                references, subjects = set(), set()
                for envelope in current["activity"]:
                    a = envelope["admission"]
                    auth_ref = a["origin_attribution"]["authentication_ref"]
                    references.add(auth_ref)
                    if auth_ref is not None:
                        assessment = a["payload"]["api_source_proof"]["assessment"]["http"]
                        if assessment["source_context"]["identity_verified"] and text(assessment["principal_id"]) and digest(assessment["registry_sha256"]):
                            subjects.add(("authorization_principal_id", assessment["principal_id"], assessment["registry_sha256"]))
                        else:
                            subjects.add(None)
                if len(references) == 1:
                    authenticated = next(iter(references)) is not None
                    context["authentication_class"] = "ldap_authenticated" if authenticated else "ldap_anonymous"
                    if authenticated and len(subjects) == 1:
                        subject = next(iter(subjects))
                else:
                    reasons.append("current_server_session_authentication_ambiguous_or_unobserved")
            else:
                peers = [e["admission"]["origin_attribution"].get("actual_transport_peer_certificate_sha256") for e in current["activity"]]
                if peers and all(digest(v) for v in peers):
                    context["authentication_class"] = "mutual_TLS_authenticated"
                cert = self._origins.get(_entity(current))
                if cert is not None:
                    subject = ("certificate_sha256", cert, None)
            iam = next((s for s in enrolled["IAM_subjects"] if _subject_key(s) == subject), None)
            if iam is not None:
                context["business_role"] = iam["business_role"]
            if context["business_role"] is None:
                reasons.append("public_IAM_business_role_unresolved")
        return {"kind": "source_bound_public_context_projection_v4", "context": context,
                "feature_id": row["feature_id"], "source_window_id": current["window_id"],
                "source_window_canonical_sha256": row["source_window_canonical_sha256"],
                "identity": copy.deepcopy(row["identity"]), "enrollment_raw_sha256": self._enrollment.raw_sha256,
                "mapper_module_sha256": MODULE_SHA, "reasons": reasons,
                "external_public_metadata_review_authenticated": False,
                "private_role_or_GT_used": False, "benign_intent_or_physical_agent_attested": False,
                "source_or_model_authority_created": False, "numeric_features_changed": False}
