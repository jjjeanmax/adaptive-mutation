"""Independent entity-phase labels at original COMPLETE-proof availability.

Oracle review is a supervised-label trust input, not detector evidence. Pins
prove custody, not that an operator's assertion is true. Runtime never receives
episode boundaries, these bindings, outcomes, or labels. Existing A is intact.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
from types import MappingProxyType

PROTOCOL_SHA256 = "b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c"
ORACLE_KIND = "externally_reviewed_entity_phase_timeline_r08b"
LABEL_KIND = "independent_entity_phase_labels_r08b"
PROJECTION_KIND = "admitted_entity_proof_receipt_projection_r08b"
BINDING_KIND = "externally_reviewed_public_entity_clock_scope_bindings_r08b"
ONTOLOGY = "lab02-q0-q5-v09-entity-target-r08b"
PROFILE_FIELD = "continuous_native_admission_r08b"
EVIDENCE_KINDS = frozenset({"public_entity_binding", "source_clock_binding", "observed_outcome", "confirmed_benign_activity", "unconfirmed_outcome", "full_session_designation"})
MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 200000
_SHA = re.compile(r"[a-f0-9]{64}\Z")
_TOKEN = object()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(raw):return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:raise ValueError(reason)


def closed(value, fields):require(isinstance(value, dict) and set(value) == set(fields), "closed r08b oracle schema required")


def text(value):
    require(isinstance(value, str) and 0 < len(value) <= 512 and value.strip() == value and "\x00" not in value, "bounded identifier required")
    return value


def pin(value):
    require(isinstance(value, str) and _SHA.fullmatch(value), "independently pinned SHA256 required")
    return value


def finite(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0, "finite nonnegative reference time required")
    return float(value)


def strict(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "bounded original bytes required")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field");result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def pinned(raw, digest):
    require(sha(raw) == pin(digest), "independent oracle input checksum mismatch")
    return strict(raw)


def bracket(value):
    closed(value, {"lower_epoch", "upper_epoch"})
    low, high = finite(value["lower_epoch"]), finite(value["upper_epoch"])
    require(low <= high, "time bracket reversed")
    return low, high


def binding(value):
    closed(value, {"entity_id", "server_session_id", "target_scope_id"})
    return tuple(text(value[key]) for key in ("entity_id", "server_session_id", "target_scope_id"))


def load_protocol():
    raw = Path(__file__).with_name("config").joinpath("enterprise_research_r08b.json").read_bytes()
    normalized = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    require(b"\r" not in normalized and sha(normalized) == PROTOCOL_SHA256, "frozen r08b protocol checksum mismatch")
    value = strict(normalized)
    require(value["protocol_id"] == "lab02-enterprise-entity-r08b" and value["ontology"]["oracle_kind"] == ORACLE_KIND,
            "matching frozen entity target required")
    return value


def public_key(value):
    """Key from protected source admission only, never from private scope."""
    require(isinstance(value, dict), "actual public entity binding required")
    quality = value.get("quality_tier")
    require(quality in {"verified_session_process_lineage", "verified_authenticated_session", "anonymous_session", "unresolved_aggregate"},
            "explicit public identity quality required")
    require(value.get("physical_client_agent_proved") is False and value.get("cross_channel_join_proved") is False,
            "session identity cannot become physical/cross-channel agent proof")
    if quality == "unresolved_aggregate" or value.get("public_entity_id") is None:return None
    return binding({"entity_id": value["public_entity_id"], "server_session_id": value["server_session_id"],
                    "target_scope_id": value["target_scope_id"]})


@dataclass(frozen=True, init=False)
class ReviewedEntityTimeline:
    _raw: bytes
    oracle_sha256: str
    _evidence_pins: tuple
    external_review_id: str

    def __init__(self, raw, digest, evidence_pins, review_id, *, _token=None):
        require(_token is _TOKEN, "use the independently pinned review loader")
        object.__setattr__(self, "_raw", bytes(raw));object.__setattr__(self, "oracle_sha256", digest)
        object.__setattr__(self, "_evidence_pins", tuple(evidence_pins));object.__setattr__(self, "external_review_id", review_id)


def load_reviewed_timeline(raw, expected_sha256, *, evidence_bytes,
                           independently_reviewed_evidence_pins, evidence_kinds, external_review_id):
    """Accept explicit externally reviewed outcome/binding/clock assumptions.

    Evidence kinds are independently reserved cohort metadata, not values
    inferred from an oracle's assertions. q0 requires reviewed benign evidence.
    The caller must actually review the underlying protected outcomes; this
    schema validator does not authenticate the semantics of arbitrary bytes.
    """
    load_protocol();value = pinned(raw, expected_sha256)
    closed(value, {"schema_version", "kind", "target_contract_sha256", "ontology_id", "reference_clock_id", "episodes", "evidence_sha256"})
    require(type(value["schema_version"]) is int and value["schema_version"] == 1 and value["kind"] == ORACLE_KIND
            and value["target_contract_sha256"] == PROTOCOL_SHA256 and value["ontology_id"] == ONTOLOGY,
            "matching r08b entity-phase oracle required")
    text(value["reference_clock_id"]);text(external_review_id)
    pins = independently_reviewed_evidence_pins
    require(isinstance(pins, dict) and 0 < len(pins) <= MAX_ROWS and isinstance(evidence_bytes, dict)
            and isinstance(evidence_kinds, dict) and set(pins) == set(evidence_bytes) == set(evidence_kinds)
            and value["evidence_sha256"] == pins, "exact independently reviewed evidence inventory required")
    total, failed_or_plan_refs = 0, set()
    for ref, digest in pins.items():
        text(ref);pin(digest);payload = evidence_bytes[ref]
        require(isinstance(payload, bytes) and payload and sha(payload) == digest and evidence_kinds[ref] in EVIDENCE_KINDS,
                "reviewed evidence bytes/kind mismatch")
        total += len(payload);require(total <= MAX_BYTES, "oracle evidence bound exceeded")
        try:document = strict(payload)
        except (ValueError, UnicodeError):document = None
        if isinstance(document, dict) and (document.get("kind") in {"operator_case_plan_not_estimator_input_or_observed_truth", "operator_control_not_observation"}
                or document.get("status") in {"failed_or_refused_preserved", "failed", "refused"}):
            failed_or_plan_refs.add(ref)
            require(evidence_kinds[ref] == "unconfirmed_outcome", "a plan or failed outcome cannot establish an oracle phase")
    episodes = value["episodes"]
    require(isinstance(episodes, list) and len(episodes) <= 10000, "bounded explicit known/unknown oracle episode inventory required")
    ids, phase_ids, used, count = set(), set(), set(), 0
    for episode in episodes:
        closed(episode, {"episode_id", "binding", "binding_evidence_ref", "end_bracket", "phases"})
        identifier = text(episode["episode_id"]);require(identifier not in ids, "duplicate oracle episode");ids.add(identifier)
        binding(episode["binding"]);ref = text(episode["binding_evidence_ref"])
        require(ref in pins and evidence_kinds[ref] == "public_entity_binding", "reviewed public entity binding evidence required")
        used.add(ref);end_low, _ = bracket(episode["end_bracket"]);phases = episode["phases"]
        require(isinstance(phases, list) and phases, "confirmed phase inventory required")
        previous_upper = None
        for phase in phases:
            closed(phase, {"interval_id", "state_label", "entry_bracket", "entry_evidence_refs", "controlled_foothold_assumption"})
            identifier = text(phase["interval_id"]);require(identifier not in phase_ids, "duplicate phase interval");phase_ids.add(identifier)
            state = phase["state_label"]
            require(type(state) is int and 0 <= state <= 5, "q0-q5 phase required")
            low, high = bracket(phase["entry_bracket"])
            require((previous_upper is None or low >= previous_upper) and high < end_low, "overlapping or empty confirmed phases")
            previous_upper = high;refs = phase["entry_evidence_refs"]
            require(isinstance(refs, list) and 0 < len(refs) <= 32 and len(refs) == len(set(refs))
                    and all(isinstance(ref, str) and ref in pins for ref in refs), "independently reviewed actual phase-entry evidence required")
            required_kind = "confirmed_benign_activity" if state == 0 else "observed_outcome"
            require(any(evidence_kinds[ref] == required_kind for ref in refs) and not set(refs)&failed_or_plan_refs
                    and all(evidence_kinds[ref] != "unconfirmed_outcome" for ref in refs),
                    "q0 needs confirmed benign activity; attack phase needs an observed outcome")
            used.update(refs);assumption = phase["controlled_foothold_assumption"]
            require(type(assumption) is bool and (state not in (3, 4, 5) or assumption), "seeded post-compromise foothold must be disclosed")
            count += 1;require(count <= MAX_ROWS, "phase inventory bound exceeded")
    # Clock-scope evidence may be referenced by the separately pinned bindings.
    require(set(pins)-used <= {ref for ref in pins if evidence_kinds[ref] in {"source_clock_binding", "public_entity_binding", "unconfirmed_outcome", "full_session_designation"}}, "unreferenced confirmed outcome evidence")
    return ReviewedEntityTimeline(raw, expected_sha256, sorted(pins.items()), external_review_id, _token=_TOKEN)


def project_admitted_receipts(batch, windows_raw, windows_sha256, *, reviewed_bindings_raw, reviewed_bindings_sha256):
    """Bind the label projection to actual passed events and their public key.

    Public source identity/timing is rechecked against typed admission. External
    scope/clock review can withhold a label, never create a runtime identity.
    Different public keys in one window remain one unknown window.
    """
    from enterprise_inputs_r08 import AdmittedEnterpriseBatch
    require(type(batch) is AdmittedEnterpriseBatch, "protected admitted observation batch required")
    require(isinstance(windows_raw, bytes) and 0 < len(windows_raw) <= MAX_BYTES and sha(windows_raw) == pin(windows_sha256),
            "original windows checksum mismatch")
    original = [strict(line) for line in windows_raw.splitlines() if line.strip()]
    require(original == batch.records, "original windows differ from protected admitted rows")
    batch.normalized_records()
    from enterprise_features_r08b import entity_views
    views = entity_views(batch, window_seconds=load_protocol()["window_policy"]["primary_seconds"])
    profile = batch.profile.get(PROFILE_FIELD)
    closed(profile, {"schema_version", "protocol_sha256", "reference_clock_id"})
    require(profile["schema_version"] == 1 and profile["protocol_sha256"] == PROTOCOL_SHA256, "frozen source profile required")
    reference = text(profile["reference_clock_id"])
    reviewed = pinned(reviewed_bindings_raw, reviewed_bindings_sha256)
    closed(reviewed, {"schema_version", "kind", "protocol_sha256", "windows_sha256", "reference_clock_id", "bindings"})
    require(reviewed["schema_version"] == 1 and reviewed["kind"] == BINDING_KIND and reviewed["protocol_sha256"] == PROTOCOL_SHA256
            and reviewed["windows_sha256"] == windows_sha256, "matching pinned public scope/clock review required")
    text(reviewed["reference_clock_id"])
    require(isinstance(reviewed["bindings"], list) and len(reviewed["bindings"]) == len(views), "all actual entity views need explicit scope review")
    mapping = {}
    for item in reviewed["bindings"]:
        closed(item, {"sample_id", "family_id", "window_index", "event_ids", "binding", "entity_scope_status", "clock_verified",
                      "clock_error_before_s", "clock_error_after_s", "event_clock_proofs"})
        key = text(item["sample_id"])
        text(item["family_id"])
        require(type(item["window_index"]) is int and item["window_index"] >= 0 and key not in mapping, "unique actual entity-view binding required")
        if item["binding"] is not None:binding(item["binding"])
        require(item["entity_scope_status"] in {"single_phase_confirmed", "mixed_actor_ambiguous", "unreviewed"}
                and type(item["clock_verified"]) is bool, "explicit entity/clock review status required")
        finite(item["clock_error_before_s"]);finite(item["clock_error_after_s"]);mapping[key] = item
    result = []
    provenance = batch.authorization.provenance
    details = provenance.get("events", {});public_bindings = provenance.get("public_entity_bindings", {})
    for window in views:
        key = window["sample_id"];require(key in mapping, "missing actual entity-view binding")
        review = mapping.pop(key);events = window["events"]
        require(review["family_id"] == window["family_id"] and review["window_index"] == window["window_index"], "private scope cannot change runtime entity-view join keys")
        require(isinstance(events, list) and events, "empty source window cannot supply q0")
        event_ids = [event["event_id"] for event in events]
        require(isinstance(review["event_ids"], list) and len(review["event_ids"]) == len(set(review["event_ids"]))
                and set(review["event_ids"]) == set(event_ids), "scope review must enumerate exact actually passed events")
        require(isinstance(review["event_clock_proofs"], dict) and set(review["event_clock_proofs"]) == set(event_ids), "actual event-clock proof inventory required")
        public, quality, multiplicity, raw_times, proof_times, errors = set(), set(), set(), [], [], []
        clocks_match = reference == reviewed["reference_clock_id"]
        for event in events:
            identifier = event["event_id"];source = public_bindings.get(identifier)
            require(isinstance(source, dict), "actual admitted public entity binding missing")
            public.add(public_key(source));quality.add(source["quality_tier"]);multiplicity.add(source["actor_multiplicity"])
            detail = details.get(identifier);require(isinstance(detail, dict), "typed original proof receipt provenance required")
            raw_first = finite(detail["raw_first_receipt_epoch"]);complete = finite(detail["proof_complete_first_receipt_epoch"])
            require(raw_first <= complete and abs(window["run_start_epoch"]+event["received_s"]-complete) <= 1e-6,
                    "canonical event receipt differs from original complete proof receipt")
            uncertainty = finite(detail["clock_uncertainty_s"])
            expected = {"source_clock_sha256": pin(detail["source_clock_sha256"]), "clock_receipt_sha256": pin(detail["clock_receipt_sha256"]),
                        "reference_clock_id": text(detail["reference_clock_id"])}
            require(review["event_clock_proofs"][identifier] == expected, "scope review clock proof is not bound to the actually passed event")
            clocks_match &= detail["reference_clock_id"] == reference
            raw_times.append(raw_first);proof_times.append(complete);errors.append(uncertainty)
        public_binding = next(iter(public)) if len(public) == 1 and None not in public else None
        proposed = None if review["binding"] is None else binding(review["binding"])
        if public_binding is not None:
            require(proposed is None or proposed == public_binding, "private oracle entity differs from actual public entity/session/scope")
        else:require(proposed is None, "mixed/unresolved public window cannot be split by a private actor binding")
        error = max(errors)
        require(review["clock_error_before_s"] >= error and review["clock_error_after_s"] >= error,
                "external review cannot understate admitted source-clock uncertainty")
        anchor = max(proof_times);low = anchor-review["clock_error_before_s"];high = anchor+review["clock_error_after_s"]
        require(low >= 0 and math.isfinite(high), "invalid proof availability bracket")
        selected = None if proposed is None else dict(review["binding"])
        scope_status = review["entity_scope_status"] if public_binding is not None else "mixed_actor_ambiguous"
        result.append({"sample_id": key, "family_id": window["family_id"], "window_index": window["window_index"], "event_ids": event_ids, "binding": selected,
            "entity_scope_status": scope_status, "quality_tiers": sorted(quality), "actor_multiplicities": sorted(multiplicity),
            "run_start_epoch": window["run_start_epoch"], "raw_first_receipt_epochs": dict(zip(event_ids, raw_times)),
            "proof_complete_first_receipt_epochs": dict(zip(event_ids, proof_times)), "original_receipt_epoch": max(raw_times),
            "proof_complete_receipt_epoch": anchor, "anchor_bracket": {"lower_epoch": low, "upper_epoch": high},
            "clock_verified": review["clock_verified"] and clocks_match})
    require(not mapping, "unmatched scope review")
    return {"schema_version": 1, "kind": PROJECTION_KIND, "protocol_sha256": PROTOCOL_SHA256,
            "windows_sha256": windows_sha256, "reference_clock_id": reference, "observations": result}


def resolve_receipt_labels(timeline, observations_raw, observations_sha256):
    """Persist confirmed phase only within its independently reviewed episode."""
    require(type(timeline) is ReviewedEntityTimeline and sha(timeline._raw) == timeline.oracle_sha256, "immutable externally reviewed entity oracle required")
    oracle = strict(timeline._raw);projection = pinned(observations_raw, observations_sha256)
    closed(projection, {"schema_version", "kind", "protocol_sha256", "windows_sha256", "reference_clock_id", "observations"})
    require(projection["schema_version"] == 1 and projection["kind"] == PROJECTION_KIND and projection["protocol_sha256"] == PROTOCOL_SHA256,
            "versioned admitted entity proof projection required")
    pin(projection["windows_sha256"]);text(projection["reference_clock_id"])
    require(isinstance(projection["observations"], list) and len(projection["observations"]) <= MAX_ROWS, "bounded projected observation inventory required")
    result, seen = [], set()
    for row in projection["observations"]:
        closed(row, {"sample_id", "family_id", "window_index", "event_ids", "binding", "entity_scope_status", "quality_tiers", "actor_multiplicities", "run_start_epoch",
            "raw_first_receipt_epochs", "proof_complete_first_receipt_epochs", "original_receipt_epoch", "proof_complete_receipt_epoch", "anchor_bracket", "clock_verified"})
        key = text(row["sample_id"]);text(row["family_id"])
        require(type(row["window_index"]) is int and row["window_index"] >= 0 and key not in seen, "unique actual entity sample required");seen.add(key)
        public = None if row["binding"] is None else binding(row["binding"])
        origin, raw, anchor = finite(row["run_start_epoch"]), finite(row["original_receipt_epoch"]), finite(row["proof_complete_receipt_epoch"])
        low, high = bracket(row["anchor_bracket"])
        require(origin <= raw <= anchor and low <= anchor <= high, "original raw/proof receipt or uncertainty order invalid")
        require(isinstance(row["event_ids"], list) and row["event_ids"] and len(row["event_ids"]) == len(set(row["event_ids"]))
                and set(row["raw_first_receipt_epochs"]) == set(row["proof_complete_first_receipt_epochs"]) == set(row["event_ids"]), "exact per-event original receipt inventory required")
        for event_id in row["event_ids"]:
            require(origin <= finite(row["raw_first_receipt_epochs"][event_id]) <= finite(row["proof_complete_first_receipt_epochs"][event_id]), "event raw/proof receipt order invalid")
        require(max(row["raw_first_receipt_epochs"].values()) == raw and max(row["proof_complete_first_receipt_epochs"].values()) == anchor,
                "original window anchor must equal actual maximum complete-proof receipt")
        require(type(row["clock_verified"]) is bool and row["entity_scope_status"] in {"single_phase_confirmed", "mixed_actor_ambiguous", "unreviewed"}, "explicit reviewed clock/entity status required")
        state = interval_ref = binding_ref = episode_ref = reason = None
        if not row["clock_verified"] or projection["reference_clock_id"] != oracle["reference_clock_id"]:reason = "clock_unverified"
        elif row["entity_scope_status"] == "mixed_actor_ambiguous":reason = "mixed_actor_scope"
        elif row["entity_scope_status"] != "single_phase_confirmed":reason = "unreviewed_entity_scope"
        elif public is None:reason = "ambiguous_episode_binding"
        else:
            candidates = []
            for episode in oracle["episodes"]:
                if binding(episode["binding"]) != public:continue
                first_low, _ = bracket(episode["phases"][0]["entry_bracket"]);_, end_high = bracket(episode["end_bracket"])
                if high >= first_low and low < end_high:candidates.append(episode)
            if not candidates:reason = "missing_oracle_outcome" if not oracle["episodes"] else "outside_confirmed_episode"
            elif len(candidates) > 1:reason = "ambiguous_episode_binding"
            else:
                episode = candidates[0];binding_ref = episode["binding_evidence_ref"];episode_ref = episode["episode_id"]
                for number, phase in enumerate(episode["phases"]):
                    start = bracket(phase["entry_bracket"])[1]
                    end = bracket(episode["phases"][number+1]["entry_bracket"])[0] if number+1 < len(episode["phases"]) else bracket(episode["end_bracket"])[0]
                    if start <= low and high < end:state, interval_ref = phase["state_label"], phase["interval_id"];break
                if state is None:reason = "transition_time_uncertain"
        result.append({**row, "reference_clock_id": projection["reference_clock_id"], "episode_binding_ref": binding_ref,
            "oracle_episode_ref": episode_ref, "state_label": state, "oracle_interval_ref": interval_ref, "unknown_reason": reason})
    return {"schema_version": 1, "kind": LABEL_KIND, "target_contract_sha256": PROTOCOL_SHA256, "ontology_id": ONTOLOGY,
        "windows_sha256": projection["windows_sha256"], "anchor_projection_sha256": observations_sha256,
        "oracle_sha256": timeline.oracle_sha256, "reference_clock_id": projection["reference_clock_id"],
        "external_review_id": timeline.external_review_id,
        "trust_scope": "conditional_on_independent_outcome_public_entity_and_clock_review", "labels": result}


SESSION_ROLE_KIND = "independently_reviewed_full_session_roles_r08b"
_ROLE_TOKEN = object()
_SESSION_FIELDS = ("public_entity_id", "server_session_id", "target_scope_id", "reference_clock_id", "run_start_epoch")


class ReviewedSessionRoles:
    """Whole-session designation, distinct from q0 on observed windows.

    Unobserved sessions can enter a burden denominator only through the pinned
    external roster, never by manufacturing a detector observation or a q0.
    Acquisition intervals are recorded study bounds, not whole-host coverage.
    """
    __slots__ = ("_raw", "_lookup")

    def __init__(self, records, sources, unresolved_samples=(), *, _token=None):
        require(_token is _ROLE_TOKEN, "use independently pinned full-session designation admission")
        keys = [self.key_for(row) for row in records]
        require(None not in keys and len(keys) == len(set(keys)), "unique actual full public session keys required")
        value = {"schema_version": 1, "kind": SESSION_ROLE_KIND, "protocol_sha256": PROTOCOL_SHA256,
            "records": records, "sources": sources, "unresolved_sample_ids": sorted(set(unresolved_samples)),
            "trust_scope": "conditional_on_independent_whole_session_role_roster_and_acquisition_review",
            "whole_behaviour_coverage_claimed": False, "observed_q0_is_whole_session_designation": False}
        object.__setattr__(self, "_raw", encoded(value))
        object.__setattr__(self, "_lookup", MappingProxyType({key: row["role"] for key, row in zip(keys, records)}))

    def __setattr__(self, name, value):raise AttributeError("reviewed session roles are immutable")
    @property
    def records(self):return json.loads(self._raw)["records"]
    def to_dict(self):return json.loads(self._raw)

    @staticmethod
    def key_for(row):
        require(isinstance(row, dict), "public session row required")
        values = tuple(row.get(field) for field in _SESSION_FIELDS)
        if any(value is None for value in values):return None
        return tuple(text(value) for value in values[:4])+(finite(values[4]),)

    def role_for(self, row):return self._lookup.get(self.key_for(row), "unknown")


def _role_views(batch):
    from enterprise_inputs_r08 import AdmittedEnterpriseBatch
    from enterprise_features_r08b import entity_views
    require(type(batch) is AdmittedEnterpriseBatch, "protected source batch required for session designation")
    return entity_views(batch, window_seconds=load_protocol()["window_policy"]["primary_seconds"])


def unknown_session_roles(batch, *, independent_group, acquisition_interval, capture_id, windows_sha256):
    """Absent independent designation stays unknown even if every q is zero."""
    views = _role_views(batch);text(independent_group);text(capture_id);pin(windows_sha256)
    closed(acquisition_interval, {"start_epoch", "end_epoch"})
    start, end = finite(acquisition_interval["start_epoch"]), finite(acquisition_interval["end_epoch"])
    require(start < end, "bounded recorded acquisition interval required")
    grouped, unresolved = {}, []
    for view in views:
        key = ReviewedSessionRoles.key_for(view)
        if key is None:unresolved.append(view["sample_id"]);continue
        grouped.setdefault(key, []).append(view["sample_id"])
    records = [{**dict(zip(_SESSION_FIELDS, key)), "role": "unknown", "acquisition_interval": dict(acquisition_interval),
        "evidence_refs": [], "acquisition_evidence_ref": None, "observed_sample_ids": sorted(samples),
        "independent_group": independent_group, "role_review_status": "not_provided"} for key, samples in sorted(grouped.items())]
    return ReviewedSessionRoles(records, [{"capture_id": capture_id, "windows_sha256": windows_sha256,
        "role_document_sha256": None, "external_review_id": None, "independent_group": independent_group}], unresolved, _token=_ROLE_TOKEN)


def load_reviewed_session_roles(raw, expected_sha256, *, batch, windows_sha256, capture_id, independent_group,
        acquisition_interval, evidence_bytes, independently_reviewed_evidence_pins, evidence_kinds, external_review_id):
    """Admit a separately pinned complete roster after TEST prediction sealing.

    Known roles require full-session designation evidence, independently of
    interval/window labels. A zero-observation roster row additionally needs
    reviewed actual public-identity evidence. The cohort supplies the actual
    connected component; a document cannot rename its own independent group.
    """
    unknown = unknown_session_roles(batch, independent_group=independent_group, acquisition_interval=acquisition_interval,
        capture_id=capture_id, windows_sha256=windows_sha256)
    views = _role_views(batch);value = pinned(raw, expected_sha256)
    closed(value, {"schema_version", "kind", "protocol_sha256", "windows_sha256", "capture_id", "reference_clock_id",
                   "external_review_id", "evidence_sha256", "sessions"})
    require(value["schema_version"] == 1 and value["kind"] == SESSION_ROLE_KIND and value["protocol_sha256"] == PROTOCOL_SHA256
            and value["windows_sha256"] == windows_sha256 and value["capture_id"] == capture_id
            and value["external_review_id"] == text(external_review_id), "matching independently reserved full-session roster required")
    reference = batch.profile[PROFILE_FIELD]["reference_clock_id"]
    require(value["reference_clock_id"] == reference, "session roster reference clock differs from protected source")
    pins = independently_reviewed_evidence_pins
    require(isinstance(pins, dict) and pins and isinstance(evidence_bytes, dict) and isinstance(evidence_kinds, dict)
            and set(pins) == set(evidence_bytes) == set(evidence_kinds) and value["evidence_sha256"] == pins,
            "exact independently reviewed role/identity/acquisition evidence inventory required")
    failed_refs, total = set(), 0
    for ref, digest in pins.items():
        text(ref);pin(digest);payload = evidence_bytes[ref]
        require(isinstance(payload, bytes) and payload and sha(payload) == digest and evidence_kinds[ref] in EVIDENCE_KINDS,
                "reviewed session evidence checksum/kind mismatch")
        total += len(payload);require(total <= MAX_BYTES, "full-session evidence bound exceeded")
        try:document = strict(payload)
        except (ValueError, UnicodeError):document = None
        if isinstance(document, dict) and (document.get("kind") in {"operator_case_plan_not_estimator_input_or_observed_truth", "operator_control_not_observation"}
                or document.get("status") in {"failed", "refused", "failed_or_refused_preserved"}):failed_refs.add(ref)
    sessions = value["sessions"]
    require(isinstance(sessions, list) and len(sessions) <= MAX_ROWS, "bounded full session roster required")
    actual = {ReviewedSessionRoles.key_for(row): row for row in unknown.records};by_key = {};view_keys = {}
    for view in views:
        key = ReviewedSessionRoles.key_for(view)
        if key is not None:view_keys.setdefault(key, []).append(view)
    lower, upper = finite(acquisition_interval["start_epoch"]), finite(acquisition_interval["end_epoch"])
    for row in sessions:
        closed(row, {*_SESSION_FIELDS, "role", "acquisition_interval", "evidence_refs", "acquisition_evidence_ref", "observed_sample_ids"})
        key = ReviewedSessionRoles.key_for(row)
        require(key is not None and key not in by_key and key[3] == reference, "unique independently reviewed full public session key required")
        require(row["role"] in {"confirmed_benign", "non_benign", "unknown"}, "explicit full-session designation required")
        closed(row["acquisition_interval"], {"start_epoch", "end_epoch"})
        start, end = finite(row["acquisition_interval"]["start_epoch"]), finite(row["acquisition_interval"]["end_epoch"])
        require(lower <= start < end <= upper, "reviewed session acquisition must fit independently reserved study bounds")
        samples = row["observed_sample_ids"]
        require(isinstance(samples, list) and len(samples) == len(set(samples)) and all(isinstance(sample, str) for sample in samples)
                and set(samples) == {view["sample_id"] for view in view_keys.get(key, [])}, "full-session role must enumerate every actually observed sample; zero observations remain explicit")
        for view in view_keys.get(key, []):
            anchor = finite(view["run_start_epoch"])+finite(view["model_asof_s"])
            require(start <= anchor <= end, "actual proof receipt outside independently reviewed session acquisition")
        refs = row["evidence_refs"]
        require(isinstance(refs, list) and len(refs) <= 32 and len(refs) == len(set(refs)) and all(ref in pins for ref in refs), "independently reviewed session evidence references required")
        if row["role"] != "unknown":
            require(any(evidence_kinds[ref] == "full_session_designation" for ref in refs) and not set(refs)&failed_refs,
                    "observed q0 or a failed/plan assertion cannot establish a whole benign session")
            acquisition_ref = row["acquisition_evidence_ref"]
            require(acquisition_ref in refs and evidence_kinds[acquisition_ref] == "source_clock_binding", "independent bounded acquisition review required for known session role")
            if not samples:require(any(evidence_kinds[ref] == "public_entity_binding" for ref in refs), "zero-observation session needs independently reviewed actual identity/roster evidence")
        elif row["acquisition_evidence_ref"] is not None:require(row["acquisition_evidence_ref"] in refs, "unknown session acquisition ref must remain pinned")
        by_key[key] = {**row, "observed_sample_ids": sorted(samples), "independent_group": independent_group,
                       "role_review_status": "independently_reviewed" if row["role"] != "unknown" else "explicit_unknown"}
    # Omitted observed sessions stay visible as unknown; they never inherit q0.
    for key, row in actual.items():by_key.setdefault(key, row)
    sources = [{"capture_id": capture_id, "windows_sha256": windows_sha256, "role_document_sha256": expected_sha256,
                "external_review_id": external_review_id, "independent_group": independent_group}]
    return ReviewedSessionRoles([by_key[key] for key in sorted(by_key)], sources, unknown.to_dict()["unresolved_sample_ids"], _token=_ROLE_TOKEN)


def merge_session_roles(values):
    require(isinstance(values, (list, tuple)) and all(type(value) is ReviewedSessionRoles for value in values), "typed reviewed session roster inputs required")
    records, sources, unresolved, seen = [], [], [], set()
    for value in values:
        document = value.to_dict()
        for row in document["records"]:
            key = ReviewedSessionRoles.key_for(row)
            require(key not in seen, "same public session roster cannot create multiple campaign/source units")
            seen.add(key);records.append(row)
        sources.extend(document["sources"]);unresolved.extend(document["unresolved_sample_ids"])
    return ReviewedSessionRoles(records, sources, unresolved, _token=_ROLE_TOKEN)
