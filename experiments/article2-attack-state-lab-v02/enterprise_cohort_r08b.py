"""Prospective four-part entity cohort, actual dependence and sealed TEST GT.

Metadata reserves every payload/oracle byte before fitting without opening TEST
bodies. One fixed platform is a disclosed nuisance, never thirty companies.
The source ingress authenticates observations; external oracle review supplies
supervised truth. No source/label repair, traffic generation, or fitting here.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
import copy
import json
import math
import os
from pathlib import Path

import corporate_train as protected
import continuous_native_r08b as ingress
from enterprise_inputs_r08 import admit_inputs
import receipt_oracle_r08b as oracle

PROTOCOL_SHA256 = oracle.PROTOCOL_SHA256
CONTROLS_SHA256 = "7cce373b912c5f40af0d9ac5a0edd98146e780d1fe055115f1479e0b71519cd3"
PARTITIONS = ("train", "calibration", "policy", "test")
KIND = "entity_state_cohort_four_partition_r08b"
SOURCE_KINDS = {"measured_continuous_native_authorization_r08b", "measured_http_prefix_proof_complete_authorization_r08b",
                "measured_incremental_http_authorization_r08b"}
_ENTRY = {"capture_id", "partition", "prepared_manifest", "prepared_manifest_sha256", "windows", "windows_sha256",
          "labels", "labels_sha256", "groups", "payload_artifacts", "declared_interval", "annotation_proofs", "label_oracle"}
_TOKEN = object()


def _path(value):
    oracle.require(isinstance(value, str) and Path(value).is_absolute() and ".." not in Path(value).parts, "absolute lexical artifact path required")
    return os.path.normcase(os.path.normpath(value))


def _descriptor(value):
    oracle.closed(value, {"path", "sha256"});_path(value["path"]);oracle.pin(value["sha256"])


def _proof_descriptor(value):
    oracle.closed(value, {"kind", "path", "sha256"});_path(value["path"]);oracle.pin(value["sha256"])
    oracle.require(value["kind"] in oracle.EVIDENCE_KINDS | {"operator_action_result", "protected_target_audit"}, "declared independent oracle evidence kind required")


def _private_descriptors(entry):
    specification = entry["label_oracle"]
    values = [("timeline", specification["timeline"]), ("bindings", specification["bindings"]),
              *[("evidence:"+ref, value) for ref, value in specification["evidence"].items()]]
    if "session_roles" in specification:values.append(("session_roles", specification["session_roles"]))
    return values


def _artifacts(entry):
    values = [(entry[field], entry[field+"_sha256"], field) for field in ("prepared_manifest", "windows", "labels")]
    root = Path(entry["prepared_manifest"]).parent
    values.extend((str(root/name), digest, "payload") for name, digest in entry["payload_artifacts"].items())
    values.extend((value["path"], value["sha256"], "oracle:"+role) for role, value in _private_descriptors(entry))
    values.extend((value["path"], value["sha256"], "annotation_proof") for value in entry["annotation_proofs"])
    if "defender_action_source" in entry:
        source = entry["defender_action_source"];values.append((str(Path(source["root"])/"manifest.json"), source["manifest_sha256"], "defender_manifest"))
    return values


def _action_source(value):
    oracle.closed(value, {"root", "manifest_sha256", "enrollment_sha256", "source_code_sha256"})
    _path(value["root"])
    for field in ("manifest_sha256", "enrollment_sha256", "source_code_sha256"):oracle.pin(value[field])


def _nuisance(shared):
    oracle.closed(shared, {"platform_id", "claim_scope", "fixed_nuisance", "campaign_group_semantics"})
    oracle.text(shared["platform_id"]);oracle.text(shared["campaign_group_semantics"])
    oracle.require(shared["claim_scope"] == "conditional_single_platform", "single fixed platform claim must be explicit")
    inventory = shared["fixed_nuisance"]
    oracle.require(isinstance(inventory, list) and 0 < len(inventory) <= 256, "explicit bounded fixed platform nuisance inventory required")
    tokens = set()
    for value in inventory:
        oracle.closed(value, {"kind", "token", "sha256"});oracle.text(value["token"]);oracle.pin(value["sha256"])
        oracle.require(value["kind"] in {"transport_principal", "transport_certificate", "root_ca", "host_software"}
                and value["token"] not in tokens, "unique typed fixed platform nuisance required")
        if value["kind"] == "transport_principal":oracle.require(value["token"].startswith("principal:"), "transport principal token required")
        if value["kind"] == "transport_certificate":oracle.require(value["token"].startswith("certificate:") and protected._digest(value["token"].split(":", 1)[1]), "transport certificate token required")
        tokens.add(value["token"])
    return {value["token"] for value in inventory if value["kind"] in {"transport_principal", "transport_certificate"}}


def _components(entries, nuisance, extra=None):
    parents, owners = list(range(len(entries))), {}
    def find(position):
        while parents[position] != position:
            parents[position] = parents[parents[position]];position = parents[position]
        return position
    for position, entry in enumerate(entries):
        tokens = {(kind, token) for kind, names in entry["groups"].items() for token in names
                  if not (kind == "identity" and token in nuisance)}
        tokens.update((field, entry[field+"_sha256"]) for field in ("prepared_manifest", "windows"))
        for role, value in _private_descriptors(entry):
            if value.get("kind") != "source_clock_binding":tokens.add(("private_oracle", value["sha256"]))
        for value in entry["annotation_proofs"]:
            if value["kind"] != "source_clock_binding":tokens.add(("private_oracle", value["sha256"]))
        if extra is not None:tokens.update(extra[position])
        for token in tokens:
            if token in owners:parents[find(position)] = find(owners[token])
            else:owners[token] = position
    roots = [find(i) for i in range(len(entries))]
    joined = defaultdict(set)
    for position, entry in enumerate(entries):joined[roots[position]].add(entry["partition"])
    oracle.require(all(len(parts) == 1 for parts in joined.values()), "actual actor/session/capture/campaign/private-oracle partition leakage")
    return roots


def _audit(value):
    oracle.closed(value, {"schema_version", "kind", "protocol_sha256", "annotation_authority", "state_definitions", "shared_platform", "entries"})
    oracle.require(type(value["schema_version"]) is int and value["schema_version"] == 1 and value["kind"] == KIND
            and value["protocol_sha256"] == PROTOCOL_SHA256 and value["state_definitions"] == oracle.ONTOLOGY
            and value["annotation_authority"] == "independent_operator_and_protected_audit", "frozen four-part entity cohort required")
    protocol = oracle.load_protocol();nuisance = _nuisance(value["shared_platform"]);entries = value["entries"]
    oracle.require(isinstance(entries, list) and 4 <= len(entries) <= 8192, "bounded complete four-part entry inventory required")
    ids, ranges, reservations, paths = set(), {part: [] for part in PARTITIONS}, [], {}
    for entry in entries:
        oracle.require(isinstance(entry, dict) and _ENTRY <= set(entry) and not set(entry)-_ENTRY-{"defender_action_source"}, "closed r08b entry with optional reserved defender source required")
        oracle.text(entry["capture_id"])
        if "defender_action_source" in entry:_action_source(entry["defender_action_source"])
        oracle.require(entry["capture_id"] not in ids and entry["partition"] in PARTITIONS, "unique captures and explicit partition required")
        ids.add(entry["capture_id"]);part = entry["partition"]
        oracle.closed(entry["declared_interval"], {"start_epoch", "end_epoch"})
        start, end = (oracle.finite(entry["declared_interval"][field]) for field in ("start_epoch", "end_epoch"))
        oracle.require(start < end, "nonempty original acquisition interval required");ranges[part].append((start, end))
        for field in ("prepared_manifest", "windows", "labels"):_path(entry[field]);oracle.pin(entry[field+"_sha256"])
        oracle.require(Path(entry["windows"]) == Path(entry["prepared_manifest"]).parent/"windows.jsonl"
                and len({_path(entry[field]) for field in ("prepared_manifest", "windows", "labels")}) == 3, "separate original windows, manifest and labels required")
        payload = entry["payload_artifacts"]
        oracle.require(isinstance(payload, dict) and 4 <= len(payload) <= 4096 and {"profile.json", "windows.jsonl"} <= set(payload)
                and "manifest.json" not in payload and all(isinstance(name, str) and protected.PAYLOAD_NAME.fullmatch(name) and protected._digest(digest) for name, digest in payload.items())
                and payload["windows.jsonl"] == entry["windows_sha256"], "complete independently reserved protected payload required")
        oracle.closed(entry["groups"], protected.GROUPS)
        for names in entry["groups"].values():
            oracle.require(isinstance(names, list) and 0 < len(names) <= 16384 and len(names) == len(set(names))
                    and all(protected._text(name) for name in names), "explicit unique original dependence group members required")
        oracle.require(len(entry["groups"]["campaign"]) == 1, "one actual randomized campaign block per source capsule required")
        specification = entry["label_oracle"]
        base = {"timeline", "bindings", "evidence", "external_review_id"}
        oracle.require(isinstance(specification, dict) and base <= set(specification) and not set(specification)-base-{"session_roles"},
                "closed independent oracle with optional full-session designation required")
        if "session_roles" in specification:_descriptor(specification["session_roles"])
        _descriptor(specification["timeline"]);_descriptor(specification["bindings"]);oracle.text(specification["external_review_id"])
        evidence = specification["evidence"]
        oracle.require(isinstance(evidence, dict) and 0 < len(evidence) <= 4096, "independent outcome/binding/clock evidence reservations required")
        for ref, descriptor in evidence.items():oracle.text(ref);_proof_descriptor(descriptor);oracle.require(descriptor["kind"] in oracle.EVIDENCE_KINDS, "typed reviewed evidence role required")
        proofs = entry["annotation_proofs"]
        oracle.require(isinstance(proofs, list) and 0 < len(proofs) <= 4096, "independent annotation proof reservations required")
        for descriptor in proofs:_proof_descriptor(descriptor)
        oracle.require({(_path(p["path"]), p["sha256"]) for p in proofs} == {(_path(p["path"]), p["sha256"]) for p in evidence.values()},
                "annotation reservation must enumerate exact oracle evidence bodies")
        for path, digest, role in _artifacts(entry):
            normalized = _path(path)
            if normalized in paths:
                previous_part, previous_digest, previous_role = paths[normalized]
                compatible = previous_role == role or {previous_role, role} <= {"windows", "payload"} or (
                    previous_role == "annotation_proof" and role.startswith("oracle:evidence:") or role == "annotation_proof" and previous_role.startswith("oracle:evidence:"))
                oracle.require(previous_part == part and previous_digest == digest and compatible, "artifact alias crosses partition/role or changes bytes")
            else:paths[normalized] = part, digest, role
            reservations.append({"capture_id": entry["capture_id"], "partition": part, "path": path, "sha256": digest, "role": role})
    oracle.require(all(ranges.values()), "all four partitions must be reserved before fitting")
    for left, right in zip(PARTITIONS, PARTITIONS[1:]):
        oracle.require(max(end for _, end in ranges[left]) <= min(start for start, _ in ranges[right]), "partition chronology overlaps or reverses")
    roots = _components(entries, nuisance)
    counts = {part: len({roots[i] for i, entry in enumerate(entries) if entry["partition"] == part}) for part in PARTITIONS}
    minimum = protocol["data_protocol"]["min_connected_campaign_components_per_partition"]
    oracle.require(all(count >= minimum for count in counts.values()), "at least thirty connected actual campaign components per partition required; renamed cases do not count")
    return {"group_components": counts, "artifact_reservations": reservations, "test_bodies_opened": False,
            "defender_source_reservations": {entry["capture_id"]: copy.deepcopy(entry["defender_action_source"]) for entry in entries if "defender_action_source" in entry},
            "partition_intervals": {part: {"start_epoch": min(a for a, _ in ranges[part]), "end_epoch": max(b for _, b in ranges[part])} for part in PARTITIONS}}


class EnterpriseEntityIndex(Mapping):
    __slots__ = ("_document", "_audit", "path", "sha256", "_loaded")
    def __init__(self, value, audit, path, digest, *, _token=None):
        oracle.require(_token is _TOKEN, "load an independently pinned r08b index")
        object.__setattr__(self, "_document", oracle.encoded(value));object.__setattr__(self, "_audit", oracle.encoded(audit))
        object.__setattr__(self, "path", str(path));object.__setattr__(self, "sha256", digest);object.__setattr__(self, "_loaded", {})
    def __setattr__(self, name, value):raise AttributeError("audited cohort index is immutable")
    def __iter__(self):return iter(json.loads(self._document))
    def __len__(self):return len(json.loads(self._document))
    def __getitem__(self, key):return json.loads(self._document)[key]
    @property
    def audit(self):return json.loads(self._audit)


def load_index(path, pin):
    oracle.load_protocol();value = protected.strict_json(protected._read(path, pin, 32*1024*1024))
    return EnterpriseEntityIndex(value, _audit(value), path, pin, _token=_TOKEN)


def observed_group_tokens(values, nuisance=(), *, _provenance=None):
    """Actual original actor and immediate transport remain distinguishable."""
    rows, _, native, manifest, authorization = values
    groups = {kind: set() for kind in ("capture", "session", "identity")};events = set();native_ids = set()
    actor, transport = set(), set();provenance = authorization.provenance if _provenance is None else _provenance
    public_bindings = provenance.get("public_entity_bindings", {})
    for assessment in authorization.assessments_by_event.values():
        if assessment.available:actor.add("principal:"+assessment.to_dict()["principal_id"])
    for detail in provenance.get("events", {}).values():
        peer = detail.get("original_actor_certificate_sha256")
        if peer:actor.add("certificate:"+peer)
        principal = detail.get("actual_transport_assessment", {}).get("principal_id")
        if principal:transport.add("principal:"+principal)
        peer = detail.get("actual_transport_certificate_sha256")
        if peer:transport.add("certificate:"+peer)
        for field in ("actual_transport_server_session_id", "origin_server_session_id"):
            if detail.get(field):groups["session"].add("native_session:"+detail[field])
    oracle.require(not actor&set(nuisance), "original actor principal/certificate cannot be a fixed platform nuisance")
    groups["identity"].update(actor | (transport-set(nuisance)))
    captures = manifest.get("captures")
    oracle.require(isinstance(captures, list) and captures and all(protected._digest(item.get("manifest_sha256")) for item in captures), "original raw capture inventory required")
    groups["capture"].update(item["manifest_sha256"] for item in captures)
    for row in rows:
        groups["session"].add("family_sha256:"+protected.sha(row["family_id"].encode()))
        for event in row["events"]:
            oracle.require(event["event_id"] not in events, "stable event replay in source capsule");events.add(event["event_id"])
            if event.get("session_id"):groups["session"].add(("native_session:" if native is not None else "api_session:")+event["session_id"])
            public = public_bindings.get(event["event_id"]);oracle.require(isinstance(public, dict), "actual admitted public binding missing")
            if public.get("public_entity_id"):groups["session"].add("public_entity:"+public["public_entity_id"])
        for fact in row.get("native_observations", []):
            identifier = fact["native_record_id"];oracle.require(identifier not in native_ids, "native record replay");native_ids.add(identifier)
    return groups, events, native_ids


def _entity_views(batch):
    # One shared, LABEL-FREE view builder owns runtime and oracle sample units.
    from enterprise_features_r08b import entity_views
    return entity_views(batch, window_seconds=oracle.load_protocol()["window_policy"]["primary_seconds"])


def _claim_public_trajectories(owners, rows, profile, authorization, capture_id, *, _provenance=None):
    """B supports one whole capsule per actual public trajectory.

    The current feature/runtime objects are capsule-local. Refuse a continued
    trajectory in another capsule rather than silently resetting its memory.
    Multiple frames/windows within one capsule remain supported.
    """
    reference = profile[oracle.PROFILE_FIELD]["reference_clock_id"]
    provenance = authorization.provenance if _provenance is None else _provenance
    public_bindings = provenance.get("public_entity_bindings", {})
    for row in rows:
        for event in row["events"]:
            public = public_bindings.get(event["event_id"]);oracle.require(isinstance(public, dict), "actual admitted public binding missing")
            if public.get("public_entity_id") is None:continue
            key = (public["public_entity_id"], public["server_session_id"], public["target_scope_id"], reference, row["run_start_epoch"])
            oracle.require(key not in owners or owners[key] == capture_id,
                    "continued public entity/session/scope/clock/run trajectory across capsules is unsupported; retain one whole source capsule")
            owners[key] = capture_id


def load_partition(index, part, *, labels=False, for_fit=False, prediction_seal=None):
    oracle.require(type(index) is EnterpriseEntityIndex and part in PARTITIONS and type(labels) is bool and type(for_fit) is bool, "audited index and explicit load mode required")
    oracle.require(not (for_fit and part == "test"), "held-out TEST cannot be opened for fitting")
    if labels and part == "test":_verify_prediction_seal(index, prediction_seal)
    entries = [entry for entry in index["entries"] if entry["partition"] == part]
    nuisance = _nuisance(index["shared_platform"]);loaded, batches, views, extra = [], [], [], [];actions, action_provenance = {}, {}
    events, native_ids, samples, families = set(), set(), set(), set();trajectory_owners = {}
    for entry in entries:
        values = ingress.load_authorized_observations(entry)
        oracle.require(isinstance(values, tuple) and len(values) == 5, "protected source five-tuple required")
        rows, profile, native, manifest, authorization = values
        oracle.require(manifest.get("kind") in SOURCE_KINDS and manifest.get("schema_version") == 2
                and manifest.get("protocol_sha256") == PROTOCOL_SHA256, "only new frozen B native/HTTP proof-complete sources are eligible")
        oracle.require(manifest.get("files_sha256") == entry["payload_artifacts"] and manifest["files_sha256"].get("windows.jsonl") == entry["windows_sha256"], "source payload differs from reservation")
        enrollment = profile.get(oracle.PROFILE_FIELD);oracle.closed(enrollment, {"schema_version", "protocol_sha256", "reference_clock_id"})
        oracle.require(enrollment["schema_version"] == 1 and enrollment["protocol_sha256"] == PROTOCOL_SHA256, "frozen B source profile required")
        oracle.text(enrollment["reference_clock_id"])
        oracle.require(manifest.get("ground_truth_used") is False and manifest.get("model_fitted") is False
                and manifest.get("first_receipt_preserved") is True and manifest.get("proof_complete_availability_preserved") is True
                and manifest.get("future_identity_enrichment_used") is False, "actual original raw/proof receipts without future backfill required")
        oracle.require(isinstance(rows, list) and rows and manifest.get("window_count") == len(rows), "retain every actually observed source window")
        batch = admit_inputs(rows, profile, authorization, native)
        provenance = authorization.provenance
        _claim_public_trajectories(trajectory_owners, rows, profile, authorization, entry["capture_id"], _provenance=provenance)
        actual, observed, records = observed_group_tokens(values, nuisance, _provenance=provenance)
        for kind, tokens in actual.items():oracle.require(tokens <= set(entry["groups"][kind]), "actual actor/session/capture omitted from conservative groups")
        oracle.require(not observed&events and not records&native_ids, "actual observed event/native replay across capsules")
        events.update(observed);native_ids.update(records)
        for row in rows:
            oracle.require(row.get("clock_domain") == "run_relative" and row.get("events"), "actual nonempty run-relative source windows required")
            families.add(row["family_id"]);origin = oracle.finite(row["run_start_epoch"])
            for event in row["events"]:
                complete = origin+oracle.finite(event["received_s"])
                raw = oracle.finite(provenance["events"][event["event_id"]]["raw_first_receipt_epoch"])
                oracle.require(origin <= raw <= complete and entry["declared_interval"]["start_epoch"] <= raw <= complete <= entry["declared_interval"]["end_epoch"],
                        "actual original raw/proof receipt outside declared chronological acquisition interval")
        oracle.require(manifest.get("event_count") == len(observed), "complete canonical event inventory differs")
        projected = _entity_views(batch)
        for row in projected:
            sample = oracle.text(row["sample_id"]);oracle.require(sample not in samples, "duplicate entity sample identity");samples.add(sample)
        tokens = {(kind, token) for kind, names in actual.items() for token in names}
        tokens.update(("event", event_id) for event_id in observed);tokens.update(("native_record", record) for record in records)
        extra.append(tokens);loaded.append(values);batches.append(batch);views.append(projected)
        if "defender_action_source" in entry:
            from defender_action_evidence_r08b import load_defender_actions
            source = entry["defender_action_source"]
            root = protected._canonical(source["root"], directory=True)
            admitted_action = load_defender_actions(root, source["manifest_sha256"],
                enrollment_sha256=source["enrollment_sha256"], source_code_sha256=source["source_code_sha256"])
            _check_action_override(source, admitted_action)
            actions[entry["capture_id"]] = admitted_action;action_provenance[entry["capture_id"]] = admitted_action.source_provenance
    roots = _components(entries, nuisance, extra)
    count = len(set(roots));minimum = oracle.load_protocol()["data_protocol"]["min_connected_campaign_components_per_partition"]
    oracle.require(count >= minimum, "observed actor/session/capture links leave fewer than thirty actual campaign components")
    all_tokens = set().union(*extra)
    for other, state in index._loaded.items():
        if other != part:
            oracle.require(not all_tokens&state["actual_tokens"], "actual original actor/session/capture/event partition leakage")
            oracle.require(not set(trajectory_owners)&set(state["trajectory_owners"]), "public trajectory crosses partitions")
    component_ids = {root: "campaign-component-r08b-"+oracle.sha(oracle.encoded(sorted(
        (entry["capture_id"], entry["prepared_manifest_sha256"], entry["groups"]["campaign"][0])
        for number, entry in enumerate(entries) if roots[number] == root))) for root in set(roots)}
    entry_components = [component_ids[root] for root in roots]
    source_inventory_sha256 = oracle.sha(oracle.encoded([{key: entry[key] for key in
        ("capture_id", "prepared_manifest_sha256", "windows_sha256", "payload_artifacts", "defender_action_source") if key in entry} for entry in entries]))
    oracle_inventory_sha256 = oracle.sha(oracle.encoded([{key: entry[key] for key in
        ("capture_id", "labels_sha256", "label_oracle", "annotation_proofs")} for entry in entries]))
    index._loaded[part] = {"entries": entries, "batches": tuple(batches), "views": tuple(views), "actual_tokens": all_tokens,
                           "sample_ids": frozenset(samples), "group_components": count, "trajectory_owners": trajectory_owners,
                           "entry_components": tuple(entry_components)}
    result = {"partition": part, "entries": copy.deepcopy(entries), "loaded": loaded, "admitted": batches, "entity_views": copy.deepcopy(views),
        "truth": None, "label_details": None, "entry_components": entry_components, "actions": actions,
        "reserved_action_sources": index.audit["defender_source_reservations"],
        "component_by_capture": dict(zip((entry["capture_id"] for entry in entries), entry_components)),
        "groups": {kind: sorted({token for entry in entries for token in entry["groups"][kind]}) for kind in protected.GROUPS},
        "provenance": {"protocol_sha256": PROTOCOL_SHA256, "index_sha256": index.sha256, "shared_platform": index["shared_platform"],
            "source_inventory_sha256": source_inventory_sha256, "oracle_inventory_sha256": oracle_inventory_sha256,
            "defender_action_sources": action_provenance,
            "actual_connected_campaign_components": count, "observed_source_windows": sum(len(value[0]) for value in loaded),
            "entity_samples": len(samples), "canonical_events": len(events), "labels_loaded": False, "whole_behavior_coverage": "unobserved"}}
    if labels:
        truth = load_partition_truth(index, part, prediction_seal=prediction_seal);result.update(truth)
        result["provenance"]["labels_loaded"] = True
    return result


def _check_action_override(reserved, value):
    from defender_action_evidence_r08b import AdmittedDefenderActions
    oracle.require(type(value) is AdmittedDefenderActions, "typed independently admitted reserved defender ledger required")
    provenance = value.source_provenance
    oracle.require(_path(provenance.get("root")) == _path(reserved["root"])
            and all(provenance.get(field) == reserved[field] for field in ("manifest_sha256", "enrollment_sha256", "source_code_sha256"))
            and value.manifest_sha256 == reserved["manifest_sha256"], "defender override differs from all four independently reserved source fields")


def resolve_actions(part, overrides=None):
    """Measured context must come from the reservation, even via Python API."""
    oracle.require(isinstance(part, dict) and isinstance(part.get("actions"), dict)
            and isinstance(part.get("reserved_action_sources"), dict), "source-admitted cohort action reservation required")
    resolved = dict(part["actions"])
    if overrides is None:return resolved
    oracle.require(isinstance(overrides, dict), "explicit capture-to-typed-action override mapping required")
    reservations = part["reserved_action_sources"]
    for capture_id, value in overrides.items():
        oracle.require(capture_id in reservations, "unreserved programmatic defender override refused")
        _check_action_override(reservations[capture_id], value)
        if capture_id in {entry["capture_id"] for entry in part["entries"]}:resolved[capture_id] = value
    return resolved


class PredictionSeal:
    __slots__ = ("path", "sha256", "index_sha256", "_sample_ids", "_token")
    def __init__(self, path, digest, index_pin, sample_ids, *, _token=None):
        oracle.require(_token is _TOKEN, "persist predictions with flush/fsync before oracle access")
        for key, value in {"path": str(path), "sha256": digest, "index_sha256": index_pin, "_sample_ids": frozenset(sample_ids), "_token": _TOKEN}.items():object.__setattr__(self, key, value)
    def __setattr__(self, name, value):raise AttributeError("prediction seal is immutable")


def required_prediction_variants():
    raw = Path(__file__).with_name("config").joinpath("enterprise_research_r08b_controls.json").read_bytes().decode("utf-8").replace("\r\n", "\n").encode()
    oracle.require(oracle.sha(raw) == CONTROLS_SHA256, "frozen additive controls checksum mismatch")
    controls = oracle.strict(raw)
    oracle.require(controls["parent_protocol_sha256"] == PROTOCOL_SHA256 and controls["revision"] == 2, "matching six-path additive controls required")
    return tuple(oracle.load_protocol()["model_policy"]["variants"])+(controls["additional_variant"]["name"], "action_only", "rules_only")


def seal_predictions(index, path, predictions, *, candidate_manifest_sha256):
    """Write a NEW complete prediction inventory and fsync BEFORE opening GT."""
    oracle.require(type(index) is EnterpriseEntityIndex and "test" in index._loaded, "load TEST observations without labels first")
    oracle.pin(candidate_manifest_sha256);expected = index._loaded["test"]["sample_ids"]
    variants = required_prediction_variants()
    oracle.require(isinstance(predictions, dict) and set(variants) <= set(predictions) and len(predictions) <= 32, "every frozen model variant must be saved before TEST GT")
    protected._no_truth(predictions)
    for name, rows in predictions.items():
        oracle.text(name);oracle.require(isinstance(rows, list), "prediction rows required")
        keys = [row.get("sample_id") for row in rows if isinstance(row, dict)]
        oracle.require(len(keys) == len(rows) and len(keys) == len(set(keys)) and set(keys) == expected, "every variant must retain exact complete entity-sample inventory")
    path = Path(path);oracle.require(path.is_absolute() and not path.exists() and not path.is_symlink(), "new absolute prediction file required")
    protected._canonical(path.parent, directory=True)
    document = {"schema_version": 1, "kind": "predictions_before_entity_oracle_r08b", "protocol_sha256": PROTOCOL_SHA256,
        "controls_sha256": CONTROLS_SHA256, "cohort_index_sha256": index.sha256, "candidate_manifest_sha256": candidate_manifest_sha256, "predictions": predictions}
    raw = oracle.encoded(document)+b"\n"
    with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return PredictionSeal(path, protected.sha(raw), index.sha256, expected, _token=_TOKEN)


def _verify_prediction_seal(index, seal):
    oracle.require(type(seal) is PredictionSeal and seal._token is _TOKEN and seal.index_sha256 == index.sha256
            and "test" in index._loaded and seal._sample_ids == index._loaded["test"]["sample_ids"], "matching durable TEST prediction seal required before any oracle body")
    value = protected.strict_json(protected._read(seal.path, seal.sha256, 64*1024*1024))
    oracle.require(value.get("protocol_sha256") == PROTOCOL_SHA256 and value.get("controls_sha256") == CONTROLS_SHA256
            and value.get("cohort_index_sha256") == index.sha256, "prediction seal binding changed")


def load_partition_truth(index, part, *, prediction_seal=None):
    oracle.require(type(index) is EnterpriseEntityIndex and part in PARTITIONS and part in index._loaded, "admit source observations before oracle access")
    if part == "test":_verify_prediction_seal(index, prediction_seal)
    state = index._loaded[part];truth, details, role_parts = {}, [], []
    for entry, batch, component in zip(state["entries"], state["batches"], state["entry_components"]):
        specification = entry["label_oracle"];evidence = specification["evidence"]
        payloads = {ref: protected._read(item["path"], item["sha256"], oracle.MAX_BYTES) for ref, item in evidence.items()}
        timeline = oracle.load_reviewed_timeline(protected._read(specification["timeline"]["path"], specification["timeline"]["sha256"]),
            specification["timeline"]["sha256"], evidence_bytes=payloads,
            independently_reviewed_evidence_pins={ref: item["sha256"] for ref, item in evidence.items()},
            evidence_kinds={ref: item["kind"] for ref, item in evidence.items()}, external_review_id=specification["external_review_id"])
        review = specification["bindings"]
        projected = oracle.project_admitted_receipts(batch, protected._read(entry["windows"], entry["windows_sha256"]), entry["windows_sha256"],
            reviewed_bindings_raw=protected._read(review["path"], review["sha256"]), reviewed_bindings_sha256=review["sha256"])
        raw = oracle.encoded(projected)
        resolved = oracle.resolve_receipt_labels(timeline, raw, oracle.sha(raw))
        frozen = protected.strict_json(protected._read(entry["labels"], entry["labels_sha256"], oracle.MAX_BYTES))
        oracle.require(frozen == resolved, "reserved label document differs from independent public-entity/proof-clock oracle recomputation")
        for row in resolved["labels"]:
            sample = row.get("sample_id")
            oracle.require(sample is not None and sample not in truth, "unique runtime-aligned entity sample label required")
            truth[sample] = row["state_label"];details.append(row)
        role_options = {"batch": batch, "windows_sha256": entry["windows_sha256"], "capture_id": entry["capture_id"],
                        "independent_group": component, "acquisition_interval": entry["declared_interval"]}
        if "session_roles" in specification:
            item = specification["session_roles"]
            role_parts.append(oracle.load_reviewed_session_roles(protected._read(item["path"], item["sha256"], oracle.MAX_BYTES), item["sha256"],
                **role_options, evidence_bytes=payloads, independently_reviewed_evidence_pins={ref: value["sha256"] for ref, value in evidence.items()},
                evidence_kinds={ref: value["kind"] for ref, value in evidence.items()}, external_review_id=specification["external_review_id"]))
        else:role_parts.append(oracle.unknown_session_roles(**role_options))
    oracle.require(set(truth) == set(state["sample_ids"]), "every actual runtime entity view must retain known/unknown truth")
    roles = oracle.merge_session_roles(role_parts);role_keys = {roles.key_for(row) for row in roles.records}
    for other, inventory in index._loaded.items():
        if other != part:oracle.require(not role_keys&inventory.get("session_role_keys", set()), "independent full-session roster crosses chronological parts")
    state["session_role_keys"] = role_keys
    return {"truth": truth, "label_details": details, "session_roles": roles}
