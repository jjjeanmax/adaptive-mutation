"""Resolve a prospective receipt-phase target conditional on reviewed oracle GT.

This module verifies pinned input custody and interval arithmetic. It does NOT
turn a controller plan, self-hash or a signed assertion into an independently
verified attack outcome. The caller must supply externally reviewed oracle and
binding/outcome evidence pins. The review is an explicit supervised-label trust
input, separate from detector admission. No classifier is imported or called.

The historical whole-case label publisher and its results remain unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re

PROTOCOL_SHA256 = "18b7bb6865c366f1235010d191b0528ccd60e0cd4d7b555e51bfb5acdb81bb30"
ORACLE_KIND = "externally_reviewed_episode_phase_timeline_r08a"
LABEL_KIND = "independent_state_at_first_receipt_labels_r08a"
ONTOLOGY = "lab02-q0-q5-v09"
UNKNOWN_REASONS = frozenset({"transition_time_uncertain", "outside_confirmed_episode",
    "missing_oracle_outcome", "ambiguous_episode_binding", "mixed_phase_scope", "clock_unverified"})
MAX_BYTES = 16 * 1024 * 1024
MAX_EPISODES = 10000
MAX_PHASES = 100000
SHA = re.compile(r"[a-f0-9]{64}\Z")
_REVIEW_TOKEN = object()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("bounded exact input bytes required")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:raise ValueError("duplicate field")
            result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _pin(pin):
    if not isinstance(pin, str) or not SHA.fullmatch(pin):raise ValueError("external SHA256 pin required")
    return pin


def _pinned(raw, pin):
    if _sha(raw) != _pin(pin):raise ValueError("independent input pin mismatch")
    return _json(raw)


def _closed(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):raise ValueError("closed schema required")


def _text(value):
    if not isinstance(value, str) or not 0 < len(value) <= 512 or "\x00" in value:
        raise ValueError("bounded identifier required")
    return value


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("finite nonnegative reference-clock time required")
    return float(value)


def _bracket(value):
    _closed(value, {"lower_epoch", "upper_epoch"})
    low, high = _time(value["lower_epoch"]), _time(value["upper_epoch"])
    if low > high:raise ValueError("time bracket reversed")
    return low, high


def _binding(value):
    _closed(value, {"entity_id", "session_id", "target_scope"})
    return tuple(_text(value[key]) for key in ("entity_id", "session_id", "target_scope"))


def load_target_contract():
    # Portable text pin only. Evidence/artifacts always use exact byte hashes.
    raw = Path(__file__).with_name("config").joinpath("enterprise_research_r08a.json").read_bytes()
    normalized = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
    value = _pinned(normalized, PROTOCOL_SHA256)
    if value["label_contract"]["kind"] != LABEL_KIND:raise ValueError("label target contract changed")
    return value


@dataclass(frozen=True, init=False)
class OperatorReviewedTimeline:
    """Immutable reviewed-oracle assumptions; not native proof admission."""
    _raw: bytes
    oracle_sha256: str
    _evidence_pins: tuple
    external_review_id: str

    def __init__(self, raw, pin, evidence_pins, review_id, *, _token=None):
        if _token is not _REVIEW_TOKEN:raise ValueError("use the independently pinned review loader")
        object.__setattr__(self, "_raw", raw)
        object.__setattr__(self, "oracle_sha256", pin)
        object.__setattr__(self, "_evidence_pins", evidence_pins)
        object.__setattr__(self, "external_review_id", review_id)


def load_reviewed_timeline(raw, expected_sha256, *, evidence_bytes,
                           independently_reviewed_evidence_pins, external_review_id):
    """Accept exact oracle bytes under explicitly external outcome/scope review.

    The evidence inventory is supplied independently of the oracle document.
    A successful return attests matching bytes and a valid timeline schema, not
    the truth of an arbitrary outcome statement contained in those bytes.
    """
    load_target_contract()
    value = _pinned(raw, expected_sha256)
    _closed(value, {"schema_version", "kind", "target_contract_sha256", "ontology_id",
                    "reference_clock_id", "episodes", "evidence_sha256"})
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["kind"] != ORACLE_KIND or value["target_contract_sha256"] != PROTOCOL_SHA256
            or value["ontology_id"] != ONTOLOGY):raise ValueError("matching versioned oracle target required")
    _text(value["reference_clock_id"]);_text(external_review_id)
    pins = independently_reviewed_evidence_pins
    if (not isinstance(pins, dict) or not pins or len(pins) > MAX_PHASES + MAX_EPISODES
            or not isinstance(evidence_bytes, dict) or set(pins) != set(evidence_bytes)
            or value["evidence_sha256"] != pins):raise ValueError("independently reviewed exact evidence inventory required")
    total_evidence = 0
    for ref, pin in pins.items():
        _text(ref);_pin(pin);payload = evidence_bytes[ref]
        if not isinstance(payload, bytes) or not payload or _sha(payload) != pin:
            raise ValueError("reviewed evidence byte mismatch")
        total_evidence += len(payload)
        if total_evidence > MAX_BYTES:raise ValueError("evidence byte bound exceeded")
    episodes = value["episodes"]
    if not isinstance(episodes, list) or not 1 <= len(episodes) <= MAX_EPISODES:
        raise ValueError("bounded oracle episodes required")
    ids, phase_ids, used, count = set(), set(), set(), 0
    for episode in episodes:
        _closed(episode, {"episode_id", "binding", "binding_evidence_ref", "end_bracket", "phases"})
        identifier = _text(episode["episode_id"])
        if identifier in ids:raise ValueError("duplicate episode")
        ids.add(identifier);_binding(episode["binding"])
        binding_ref = _text(episode["binding_evidence_ref"])
        if binding_ref not in pins:raise ValueError("independent episode binding review required")
        used.add(binding_ref);end_low, _ = _bracket(episode["end_bracket"])
        phases = episode["phases"]
        if not isinstance(phases, list) or not phases:raise ValueError("episode phase inventory required")
        previous_upper = None
        for phase in phases:
            _closed(phase, {"interval_id", "state_label", "entry_bracket", "entry_evidence_refs",
                            "controlled_foothold_assumption"})
            phase_id = _text(phase["interval_id"])
            if phase_id in phase_ids:raise ValueError("duplicate oracle interval")
            phase_ids.add(phase_id);state = phase["state_label"]
            if type(state) is not int or not 0 <= state <= 5:raise ValueError("q0-q5 oracle phase required")
            low, high = _bracket(phase["entry_bracket"])
            if previous_upper is not None and low < previous_upper:raise ValueError("overlapping transition brackets")
            if high >= end_low:raise ValueError("phase has no confirmed interval before episode end")
            previous_upper = high
            refs = phase["entry_evidence_refs"]
            if (not isinstance(refs, list) or not refs or len(refs) > 32 or len(set(refs)) != len(refs)
                    or any(not isinstance(ref, str) or ref not in pins for ref in refs)):
                raise ValueError("reviewed actual phase-entry evidence required; plans do not establish entry")
            used.update(refs)
            assumption = phase["controlled_foothold_assumption"]
            if type(assumption) is not bool or (state in (3, 4, 5) and not assumption):
                raise ValueError("controlled post-compromise oracle must disclose its foothold assumption")
            count += 1
            if count > MAX_PHASES:raise ValueError("oracle phase bound exceeded")
    if used != set(pins):raise ValueError("unreferenced oracle evidence")
    return OperatorReviewedTimeline(bytes(raw), expected_sha256, tuple(sorted(pins.items())),
                                    external_review_id, _token=_REVIEW_TOKEN)


def project_admitted_receipts(batch, windows_raw, windows_sha256, *,
                               reviewed_bindings_raw, reviewed_bindings_sha256):
    """Derive anchors from original loader-admitted windows, never a case end.

    Clock error bounds and episode scope are still explicit, independently
    reviewed trust inputs. This adapter does not measure clock synchronization
    or authenticate a phase oracle. The exact windows JSONL must match the
    protected batch; re-serialization never supplies a replacement first receipt.
    """
    from enterprise_inputs_r08 import AdmittedEnterpriseBatch
    if type(batch) is not AdmittedEnterpriseBatch:raise ValueError("protected admitted observation batch required")
    if not isinstance(windows_raw, bytes) or not 0 < len(windows_raw) <= MAX_BYTES:
        raise ValueError("bounded original windows bytes required")
    if _sha(windows_raw) != _pin(windows_sha256):raise ValueError("original windows pin mismatch")
    original = [_json(line) for line in windows_raw.splitlines() if line.strip()]
    if original != batch.records:raise ValueError("original windows differ from loader-admitted batch")
    batch.normalized_records()  # Recheck exact source, authorization and native custody.
    reviewed = _pinned(reviewed_bindings_raw, reviewed_bindings_sha256)
    _closed(reviewed, {"schema_version", "kind", "windows_sha256", "reference_clock_id", "bindings"})
    if (type(reviewed["schema_version"]) is not int or reviewed["schema_version"] != 1
            or reviewed["kind"] != "externally_reviewed_clock_scope_bindings_r08a"
            or reviewed["windows_sha256"] != windows_sha256):
        raise ValueError("matching externally reviewed clock/scope bindings required")
    clock = _text(reviewed["reference_clock_id"]);bindings = reviewed["bindings"]
    if not isinstance(bindings, list) or len(bindings) != len(original):raise ValueError("all original windows need binding/clock status")
    mapping = {}
    for item in bindings:
        _closed(item, {"family_id", "window_index", "binding", "clock_verified", "clock_error_before_s", "clock_error_after_s"})
        key = (_text(item["family_id"]), item["window_index"])
        if type(key[1]) is not int or key[1] < 0 or key in mapping:raise ValueError("unique actual window binding required")
        if item["binding"] is not None:_binding(item["binding"])
        if type(item["clock_verified"]) is not bool:raise ValueError("explicit clock-review status required")
        _time(item["clock_error_before_s"]);_time(item["clock_error_after_s"])
        mapping[key] = item
    rows = []
    for window in original:
        key = (window["family_id"], window["window_index"])
        if key not in mapping:raise ValueError("missing original window binding status")
        binding = mapping.pop(key);events = window["events"]
        if not isinstance(events, list) or not events:raise ValueError("first receipt requires actual observed events")
        if window.get("clock_domain") != "run_relative":raise ValueError("admitted common run-relative clock required")
        anchor = _time(window["run_start_epoch"])+max(_time(event["received_s"]) for event in events)
        if not math.isfinite(anchor):raise ValueError("reference anchor overflow")
        low, high = anchor-binding["clock_error_before_s"], anchor+binding["clock_error_after_s"]
        if low < 0 or not math.isfinite(high):raise ValueError("invalid reviewed anchor uncertainty")
        rows.append({"family_id": key[0], "window_index": key[1],
            "binding": binding["binding"], "run_start_epoch": window["run_start_epoch"],
            "original_receipt_epoch": anchor,
            "anchor_bracket": {"lower_epoch": low, "upper_epoch": high},
            "clock_verified": binding["clock_verified"]})
    if mapping:raise ValueError("unmatched scope/clock binding")
    return {"schema_version": 1, "kind": "original_receipt_anchor_projection_r08a",
        "windows_sha256": windows_sha256, "reference_clock_id": clock, "observations": rows}


def resolve_receipt_labels(timeline, observations_raw, observations_sha256):
    """Recompute labels from immutable oracle intervals and original anchors.

    Observations are a separately pinned label-side projection from the actual
    loader, with original receipt and clock brackets. This projection itself
    still requires independent loader/clock/scope review before a live result.
    It is never used to change features or to repair missing detector evidence.
    """
    if type(timeline) is not OperatorReviewedTimeline:raise ValueError("externally reviewed timeline required")
    if _sha(timeline._raw) != timeline.oracle_sha256:raise ValueError("oracle custody changed")
    oracle = _json(timeline._raw)
    observations = _pinned(observations_raw, observations_sha256)
    _closed(observations, {"schema_version", "kind", "windows_sha256", "reference_clock_id", "observations"})
    if (type(observations["schema_version"]) is not int or observations["schema_version"] != 1
            or observations["kind"] != "original_receipt_anchor_projection_r08a"):
        raise ValueError("versioned original receipt projection required")
    _pin(observations["windows_sha256"]);_text(observations["reference_clock_id"])
    rows = observations["observations"]
    if not isinstance(rows, list) or len(rows) > MAX_PHASES:raise ValueError("bounded observation inventory required")
    result, seen = [], set()
    for row in rows:
        _closed(row, {"family_id", "window_index", "binding", "run_start_epoch", "original_receipt_epoch", "anchor_bracket", "clock_verified"})
        family = _text(row["family_id"]);window = row["window_index"]
        if type(window) is not int or window < 0 or (family, window) in seen:
            raise ValueError("unique original window required")
        seen.add((family, window));binding = None if row["binding"] is None else _binding(row["binding"])
        origin = _time(row["run_start_epoch"])
        anchor = _time(row["original_receipt_epoch"]);low, high = _bracket(row["anchor_bracket"])
        if anchor < origin:raise ValueError("original receipt precedes its run origin")
        if not low <= anchor <= high:raise ValueError("original anchor outside its clock bracket")
        if type(row["clock_verified"]) is not bool:raise ValueError("explicit clock-review status required")
        state, interval_ref, binding_ref, episode_ref, reason = None, None, None, None, None
        if not row["clock_verified"] or observations["reference_clock_id"] != oracle["reference_clock_id"]:
            reason = "clock_unverified"
        elif binding is None:
            reason = "ambiguous_episode_binding"
        else:
            candidates = []
            for episode in oracle["episodes"]:
                if _binding(episode["binding"]) != binding:continue
                first_low, _ = _bracket(episode["phases"][0]["entry_bracket"])
                _, end_high = _bracket(episode["end_bracket"])
                if high >= first_low and low < end_high:candidates.append(episode)
            if not candidates:reason = "outside_confirmed_episode"
            elif len(candidates) > 1:reason = "ambiguous_episode_binding"
            else:
                episode = candidates[0];binding_ref = episode["binding_evidence_ref"];episode_ref = episode["episode_id"]
                for index, phase in enumerate(episode["phases"]):
                    _, start = _bracket(phase["entry_bracket"])
                    end = _bracket(episode["phases"][index+1]["entry_bracket"])[0] if index+1 < len(episode["phases"]) else _bracket(episode["end_bracket"])[0]
                    if start <= low and high < end:
                        state, interval_ref = phase["state_label"], phase["interval_id"]
                        break
                if state is None:reason = "transition_time_uncertain"
        result.append({"family_id": family, "window_index": window,
            "episode_binding_ref": binding_ref, "oracle_episode_ref": episode_ref,
            "binding": None if row["binding"] is None else dict(row["binding"]),
            "reference_clock_id": observations["reference_clock_id"],
            "run_start_epoch": origin,
            "original_receipt_epoch": anchor,
            "anchor_bracket": dict(row["anchor_bracket"]), "state_label": state,
            "oracle_interval_ref": interval_ref, "unknown_reason": reason})
    return {"schema_version": 1, "kind": LABEL_KIND, "target_contract_sha256": PROTOCOL_SHA256,
        "ontology_id": ONTOLOGY, "windows_sha256": observations["windows_sha256"],
        "anchor_projection_sha256": observations_sha256, "oracle_sha256": timeline.oracle_sha256,
        "reference_clock_id": observations["reference_clock_id"],
        "external_review_id": timeline.external_review_id,
        "trust_scope": "conditional_on_external_outcome_binding_and_clock_review",
        "independent_native_admission_performed": False, "labels": result}
