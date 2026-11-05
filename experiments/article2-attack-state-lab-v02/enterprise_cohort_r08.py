"""Strict four-part r08 reservations and protected-source loading; no fitting.

load_index audits metadata only, including ALL test payload/label/proof paths
and pins. load_partition selects one partition; for_fit=True never opens test.
Coverage descriptors reserve bytes but do not authenticate monitoring coverage:
without an independent admitted-monitor factory, coverage remains unobserved.
"""
from __future__ import annotations
from collections import defaultdict
from collections.abc import Mapping
import copy
import hashlib
import json
import math
import os
from pathlib import Path

import corporate_train as protected
from enterprise_inputs_r08 import PROTOCOL_SHA256, admit_inputs, load_protocol

PARTITIONS = ("train", "calibration", "policy", "test")
KIND = "measured_enterprise_research_cohort_r08"
_TOKEN = object()
_BASE_ENTRY = {"capture_id", "partition", "prepared_manifest", "prepared_manifest_sha256", "windows", "windows_sha256",
               "labels", "labels_sha256", "groups", "payload_artifacts", "declared_interval", "annotation_proofs"}


def _encoded(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def _require(condition, reason):
    if not condition:raise ValueError(reason)


def _fields(value, fields, reason):_require(isinstance(value, dict) and set(value) == set(fields), reason)
def _finite(value):return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _path(path):
    # Deliberately lexical: no resolve/stat/read of a reserved test body.
    _require(isinstance(path, str) and Path(path).is_absolute() and ".." not in Path(path).parts, "absolute lexical artifact path required")
    return os.path.normcase(os.path.normpath(path))


def _descriptor(value, *, coverage=False):
    _fields(value, {"path", "sha256", "monitor_id"} if coverage else {"kind", "path", "sha256"}, "closed coverage/proof reservation descriptor required")
    _path(value["path"]);_require(protected._digest(value["sha256"]), "independent artifact SHA256 required")
    if coverage:_require(protected._text(value["monitor_id"]), "declared monitor identity required; actor flags are not coverage")
    else:_require(value["kind"] in {"operator_action_result", "protected_target_audit"}, "independent operator/protected audit proof required")


def _entry_artifacts(entry):
    values = [(entry[field], entry[field+"_sha256"], field) for field in ("prepared_manifest", "windows", "labels")]
    root = Path(entry["prepared_manifest"]).parent
    values.extend((str(root/name), pin, "payload") for name, pin in entry["payload_artifacts"].items())
    values.extend((proof["path"], proof["sha256"], "annotation_proof") for proof in entry["annotation_proofs"])
    if "coverage_artifact" in entry:
        coverage = entry["coverage_artifact"];values.append((coverage["path"], coverage["sha256"], "coverage"))
    return values


def _audit(value):
    _fields(value, {"schema_version", "kind", "protocol_sha256", "annotation_authority", "state_definitions", "shared_platform", "entries"}, "closed r08 dataset index required")
    _require(type(value["schema_version"]) is int and value["schema_version"] == 1 and value["kind"] == KIND
        and value["protocol_sha256"] == PROTOCOL_SHA256 and value["state_definitions"] == "lab02-q0-q5-v09"
        and value["annotation_authority"] == "independent_operator_and_protected_audit", "r08 protocol/state/source contract mismatch; partial external datasets are separate")
    disclosure = value["shared_platform"]
    _fields(disclosure, {"platform_id", "shared_across_partitions", "shared_scenarios", "campaign_group_semantics"}, "explicit shared platform/scenario/group disclosure required")
    _require(protected._text(disclosure["platform_id"]) and protected._text(disclosure["campaign_group_semantics"])
        and type(disclosure["shared_across_partitions"]) is bool and type(disclosure["shared_scenarios"]) is bool, "explicit platform disclosure types required")
    entries = value["entries"]
    _require(isinstance(entries, list) and 4 <= len(entries) <= 1024, "bounded four-part entry inventory required")
    ids, owners, components = set(), {}, list(range(len(entries)))
    ranges = {part: [] for part in PARTITIONS};reservations = [];artifact_owners = {}
    def find(position):
        while components[position] != position:
            components[position] = components[components[position]];position = components[position]
        return position
    for position, entry in enumerate(entries):
        _require(isinstance(entry, dict) and _BASE_ENTRY <= set(entry) and not set(entry)-_BASE_ENTRY-{"coverage_artifact"}, "closed complete r08 entry required")
        _require(protected._text(entry["capture_id"]) and entry["capture_id"] not in ids and entry["partition"] in PARTITIONS, "unique capture IDs and explicit four partitions required")
        ids.add(entry["capture_id"]);part = entry["partition"]
        _fields(entry["declared_interval"], {"start_epoch", "end_epoch"}, "declared receipt-time interval required")
        start, end = entry["declared_interval"]["start_epoch"], entry["declared_interval"]["end_epoch"]
        _require(_finite(start) and _finite(end) and start < end, "finite positive declared interval required")
        ranges[part].append((start, end))
        for field in ("prepared_manifest", "windows", "labels"):
            _path(entry[field]);_require(protected._digest(entry[field+"_sha256"]), "absolute pinned data/label reservation required")
        _require(len({entry[field] for field in ("prepared_manifest", "windows", "labels")}) == 3, "observations and labels must remain separate")
        _require(Path(entry["windows"]) == Path(entry["prepared_manifest"]).parent/"windows.jsonl", "windows must be the prepared sibling")
        payload = entry["payload_artifacts"]
        _require(isinstance(payload, dict) and 4 <= len(payload) <= 256 and {"profile.json", "windows.jsonl"} <= set(payload)
            and "manifest.json" not in payload and all(isinstance(name, str) and len(name) <= 255 and protected.PAYLOAD_NAME.fullmatch(name) and protected._digest(pin) for name, pin in payload.items())
            and payload["windows.jsonl"] == entry["windows_sha256"], "complete independently reserved protected V2 payload required")
        _fields(entry["groups"], protected.GROUPS, "all capture/session/identity/campaign leakage groups required")
        for names in entry["groups"].values():
            _require(isinstance(names, list) and 0 < len(names) <= 4096 and all(protected._text(name) for name in names)
                and len(names) == len(set(names)), "explicit nonempty unique group members required")
        proofs = entry["annotation_proofs"]
        _require(isinstance(proofs, list) and 0 < len(proofs) <= 256, "annotation proof metadata must be reserved before test labels are opened")
        for proof in proofs:_descriptor(proof)
        _require(len({_path(proof["path"]) for proof in proofs}) == len(proofs), "duplicate proof reservation")
        if "coverage_artifact" in entry:_descriptor(entry["coverage_artifact"], coverage=True)
        for path, pin, role in _entry_artifacts(entry):
            normalized = _path(path)
            if normalized in artifact_owners:
                previous_part, previous_pin, previous_role = artifact_owners[normalized]
                _require(previous_part == part and previous_pin == pin, "artifact path crosses partitions or has conflicting pins")
                _require(previous_role == role or {previous_role, role} <= {"windows", "payload"}, "observation/proof/coverage paths must not alias")
            else:artifact_owners[normalized] = part, pin, role
            reservations.append({"capture_id": entry["capture_id"], "partition": part, "path": path, "sha256": pin, "role": role})
        for token in protected._tokens(entry):
            if token in owners:components[find(position)] = find(owners[token])
            else:owners[token] = position
    _require(all(ranges[part] for part in PARTITIONS), "all four partitions must be reserved")
    for left, right in zip(PARTITIONS, PARTITIONS[1:]):
        _require(max(end for _, end in ranges[left]) <= min(start for start, _ in ranges[right]), "partition chronology overlaps or is reversed")
    connected = defaultdict(set)
    for position, entry in enumerate(entries):connected[find(position)].add(entry["partition"])
    _require(all(len(parts) == 1 for parts in connected.values()), "capture/session/identity/campaign split leakage")
    return {"partition_intervals": {part: {"start_epoch": min(start for start, _ in ranges[part]), "end_epoch": max(end for _, end in ranges[part])} for part in PARTITIONS},
        "group_components": {part: len({find(i) for i, entry in enumerate(entries) if entry["partition"] == part}) for part in PARTITIONS},
        "artifact_reservations": reservations, "test_bodies_opened": False}


class EnterpriseResearchIndex(Mapping):
    """Immutable audited reservations; callers receive detached metadata copies."""
    __slots__ = ("_document", "_audit", "path", "sha256", "_loaded_inventory", "_sealed")
    def __init__(self, value, audit, path, pin, *, _token=None):
        if _token is not _TOKEN:raise ValueError("load the independently pinned r08 index")
        object.__setattr__(self, "_document", _encoded(value));object.__setattr__(self, "_audit", _encoded(audit))
        object.__setattr__(self, "path", str(path));object.__setattr__(self, "sha256", pin)
        object.__setattr__(self, "_loaded_inventory", {});object.__setattr__(self, "_sealed", True)
    def __setattr__(self, name, value):raise AttributeError("audited cohort index is immutable")
    def __iter__(self):return iter(json.loads(self._document))
    def __len__(self):return len(json.loads(self._document))
    def __getitem__(self, key):return json.loads(self._document)[key]
    @property
    def audit(self):return json.loads(self._audit)


def load_index(path, pin):
    load_protocol()  # Verify the local frozen protocol before any data body.
    value = protected.strict_json(protected._read(path, pin, 8*1024*1024))
    return EnterpriseResearchIndex(value, _audit(value), path, pin, _token=_TOKEN)


def _base_entry(entry):
    return {key: copy.deepcopy(value) for key, value in entry.items()
            if key not in {"declared_interval", "annotation_proofs", "coverage_artifact"}}


def _label_reserved(index, part):
    document = dict(index);paths, pins, roots = protected._reserved_artifacts(document, deny_test_roots=part != "test")
    for entry in document["entries"]:
        if "coverage_artifact" in entry:
            item = entry["coverage_artifact"];paths.add(_path(item["path"]));pins.add(item["sha256"])
        if entry["partition"] != part:
            for item in entry["annotation_proofs"]:paths.add(_path(item["path"]));pins.add(item["sha256"])
    return paths, pins, roots


def _truth(entry, rows, reserved):
    raw = protected._read(entry["labels"], entry["labels_sha256"], 32*1024*1024);value = protected.strict_json(raw)
    sources = value.get("annotation_sources")
    _require(isinstance(sources, dict) and sources, "separate pinned annotation sources required")
    allowed = {_encoded(proof) for proof in entry["annotation_proofs"]}
    for source in sources.values():
        _descriptor(source);_require(_encoded(source) in allowed, "annotation source was not independently reserved before body loading")
    truth = protected.load_labels(_base_entry(entry), rows, raw, reserved=reserved)
    for ref, source in sources.items():
        proof_raw = protected._read(source["path"], source["sha256"])
        try:proof = protected.strict_json(proof_raw)
        except (ValueError, UnicodeError):continue  # A protected raw audit may be non-JSON.
        if isinstance(proof, dict) and proof.get("kind") == "independent_case_action_audit_verification" and proof.get("status") == "failed_or_refused_preserved":
            affected = [label for label in value["labels"] if ref in label["evidence_refs"]]
            _require(all(label["state_label"] is None for label in affected), "failed annotation proof cannot be converted to q0/known labels")
    return truth


def load_partition(index, part, *, labels=True, for_fit=False):
    if not isinstance(index, EnterpriseResearchIndex):raise ValueError("independently audited immutable r08 index required")
    _require(part in PARTITIONS and type(labels) is bool and type(for_fit) is bool, "explicit partition/load mode required")
    if for_fit and part == "test":raise ValueError("held-out test partition cannot be opened for fitting")
    selected = [entry for entry in index["entries"] if entry["partition"] == part]
    loaded, admitted, coverage, provenance = [], [], [], []
    truth = {} if labels else None;keys, events, families, native_refs = set(), set(), set(), set()
    actual_identities, actual_sessions = set(), set()
    family_clocks = {}
    reserved = _label_reserved(index, part)
    for entry in selected:
        values = protected.load_authorized_observations(_base_entry(entry))
        _require(isinstance(values, tuple) and len(values) == 5, "protected V2 loader five-tuple required")
        rows, profile, native, manifest, authorization = values
        _require(manifest.get("kind") in protected.AUTHORIZATION_KINDS and manifest.get("schema_version") == 2,
            "only independently admitted V2 q-state capsules; legacy/partial LANL is a separate evaluation")
        _require(manifest.get("files_sha256") == entry["payload_artifacts"] and manifest.get("files_sha256", {}).get("windows.jsonl") == entry["windows_sha256"], "complete reserved payload differs from protected source")
        _require(manifest.get("first_receipt_preserved") is True and manifest.get("future_identity_enrichment_used") is False
            and manifest.get("ground_truth_used") is False and manifest.get("model_fitted") is False, "original measured first-receipt capsule required")
        batch = admit_inputs(rows, profile, authorization, native)  # BEFORE any model feature assembly.
        entry_identities = set()
        for assessment in authorization.assessments_by_event.values():
            if assessment.available:entry_identities.add("principal:"+assessment.to_dict()["principal_id"])
        # Transport principals remain separate from the original actor. Both
        # are conservative leakage groups, never business-role/benign labels.
        for detail in authorization.provenance.get("events", {}).values():
            principal = detail.get("actual_transport_assessment", {}).get("principal_id")
            if principal:entry_identities.add("principal:"+principal)
            peer = detail.get("original_actor_certificate_sha256")
            if peer:entry_identities.add("certificate:"+peer)
        _require(entry_identities <= set(entry["groups"]["identity"]), "actual admitted actor/transport identity omitted from leakage groups")
        actual_identities.update(entry_identities)
        _require(isinstance(rows, list) and rows and manifest.get("window_count") == len(rows), "all observed windows must be retained")
        captures = manifest.get("captures")
        _require(isinstance(captures, list) and captures and all(isinstance(item, dict) and protected._digest(item.get("manifest_sha256")) for item in captures)
            and {item["manifest_sha256"] for item in captures} <= set(entry["groups"]["capture"]), "raw capture group missing from independent index")
        event_count = 0
        for row in rows:
            key = (row["family_id"], row["window_index"])
            _require(key not in keys and row.get("clock_domain") == "run_relative" and _finite(row.get("run_start_epoch")), "duplicate/unsupported original family window")
            keys.add(key);families.add(row["family_id"])
            _require("family_sha256:"+hashlib.sha256(row["family_id"].encode()).hexdigest() in entry["groups"]["session"], "actual observed family omitted from conservative session groups")
            origin = row["run_start_epoch"];clock = (origin, row.get("window_seconds"))
            _require(row["family_id"] not in family_clocks or family_clocks[row["family_id"]] == clock, "one observed family cannot change time axis")
            family_clocks[row["family_id"]] = clock
            _require(isinstance(row.get("events"), list) and row["events"], "no fake empty/q0 observation windows")
            for event in row["events"]:
                _require(protected._text(event.get("event_id")) and event["event_id"] not in events, "duplicate or missing immutable event ID")
                _require(_finite(event.get("occurred_s")) and _finite(event.get("received_s")) and event["occurred_s"] <= event["received_s"], "original event/first-receipt ordering required")
                epoch = origin+event["received_s"];interval = entry["declared_interval"]
                _require(interval["start_epoch"] <= epoch <= interval["end_epoch"], "actual original first receipt lies outside declared partition interval")
                session = event.get("session_id")
                if protected._text(session):
                    token = ("native_session:" if native is not None else "api_session:")+session
                    _require(token in entry["groups"]["session"], "actual server session omitted from conservative groups")
                    actual_sessions.add(token)
                events.add(event["event_id"]);event_count += 1
            for fact in row.get("native_observations", []):
                _require(fact["native_record_id"] not in native_refs, "native observation replay across capsules")
                native_refs.add(fact["native_record_id"])
        _require(manifest.get("event_count") == event_count, "complete canonical event inventory differs")
        if labels:
            joined = _truth(entry, rows, reserved);_require(not set(truth)&set(joined), "duplicate independent annotation window");truth.update(joined)
        if "coverage_artifact" in entry:
            item = entry["coverage_artifact"];protected._read(item["path"], item["sha256"], 8*1024*1024)
            coverage.append({"state": "unobserved", "reason": "monitor_artifact_not_independently_admitted", "monitor_id": item["monitor_id"], "artifact_sha256": item["sha256"]})
        else:coverage.append({"state": "unobserved", "reason": "coverage_not_supplied", "monitor_id": None, "artifact_sha256": None})
        loaded.append(values);admitted.append(batch)
        provenance.append({"capture_id": entry["capture_id"], "prepared_manifest_sha256": entry["prepared_manifest_sha256"],
            "declared_interval": copy.deepcopy(entry["declared_interval"]), "observed_windows": len(rows), "canonical_events": event_count,
            "authorization_snapshot_sha256": authorization.snapshot_sha256, "native_snapshot_sha256": native.snapshot_hash if native is not None else None,
            "unknown_truth_windows": sum(value is None for value in joined.values()) if labels else None})
    for other, inventory in index._loaded_inventory.items():
        if other != part:_require(not (families&inventory["families"] or events&inventory["events"]
            or actual_identities&inventory["identities"] or actual_sessions&inventory["sessions"]), "actual observed identity/session/family/event partition leakage despite metadata")
    index._loaded_inventory[part] = {"families": families.copy(), "events": events.copy(), "identities": actual_identities.copy(), "sessions": actual_sessions.copy()}
    return {"partition": part, "entries": copy.deepcopy(selected), "loaded": loaded, "admitted": admitted, "truth": truth,
        "groups": {kind: sorted({token for entry in selected for token in entry["groups"][kind]}) for kind in protected.GROUPS},
        "coverage": coverage, "provenance": {"index_sha256": index.sha256, "protocol_sha256": index["protocol_sha256"],
            "shared_platform": index["shared_platform"], "entries": provenance, "labels_loaded": labels,
            "observed_windows": len(keys), "canonical_events": len(events), "test_partition_opened": part == "test"}}
