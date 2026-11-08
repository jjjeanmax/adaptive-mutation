"""Retrospective API-F sparse-clock recipes for ORIGINAL causal replay/project.

Every one of the 40 original polls remains a callback opportunity. Rejected
clock replies remain sealed provenance, never clock support. A missing clock
produces a pending callback; a later acquired good capsule may complete the
contiguous original RAW prefix at that later callback. Nothing is backdated.
These are counterfactual receipt cutoffs, not measured online decisions or GT.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import importlib
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"corporate-services-v3"),
               str(HERE.parent/"corporate-services-v4")]
import development_replay_v3 as replay

OUTER_SHA256 = "7d3a1ecd2ed97baa0d270cad9abb7bc142e54976da7a3fbbb299ff4eb8b91bb7"
CLOCK_ADAPTER_SHA256 = "928992a53c684cc13643851afaf26bfe86abd5ee2f8819530a9d95da85f637eb"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(value, reason):
    if not value:
        raise ValueError(reason)


def _outer():
    module = importlib.import_module("api_development_collection_v4f")
    for name, digest in (("api_development_collection_v4f", OUTER_SHA256),
                         ("api_clock_channel_v4f", CLOCK_ADAPTER_SHA256)):
        loaded = importlib.import_module(name)
        path = HERE/(name+".py")
        need(Path(loaded.__file__).resolve() == path and sha(path.read_bytes()) == digest,
             "frozen_API_F_collection_and_clock_adapter_required")
    return module


@dataclass(frozen=True)
class PrefixReplayReservationV4f:
    """Plain recipe and a genuine identity-prefix batch; no new capability type."""
    reservation_raw: bytes
    reservation_sha256: str
    blobs: dict
    provenance: dict
    verified_identity_batch: object
    original_API_journal: bytes

    def run(self):
        return replay.replay_reserved(self.reservation_raw, self.blobs,
            expected_reservation_raw_sha256=self.reservation_sha256)

    def project(self, replay_result):
        """Return actual sealed ReferenceObservations through the original runtime."""
        import entity_runtime_v4 as runtime
        record = replay_result.authorized_record()["logical_result"]
        need(record["reservation_raw_sha256"] == self.reservation_sha256,
             "original_F_recipe_replay_required_for_projection")
        return runtime.project(replay_result,
            API_full_source_pairs=[(self.verified_identity_batch, self.original_API_journal)])


def _inputs(directory, pins):
    outer = _outer()
    need(type(pins) is dict and set(pins) == {"expected_artifact_inventory_sha256",
        "expected_admission_inventory_sha256", "expected_profile_sha256", "expected_policy_sha256"},
        "exact_original_API_F_verification_pins_required")
    for digest in pins.values():
        replay.pin(digest)
    directory = Path(directory).resolve(strict=True)
    # These two plain metadata reads choose a proposed bound ONLY. The public
    # verifier below validates the entire sealed40-poll transcript before any
    # recipe or identity authority is returned. Never trial-and-retry factories.
    outcome = replay.strict((directory/"result.json").read_bytes())
    mapping = replay.strict((directory/"clock-query-capsule-map.json").read_bytes())
    complete = outcome["status"] == "complete_API_V4f_acquisition_pending_independent_verification"
    pending_tail = outcome["status"] == "HOLD" and outcome["failure"] == {
        "error_type":"ValueError", "reason":"API_V4f_uncovered_final_tail_clock_pending"}
    need(complete or pending_tail, "only_verified_complete_or_clock_pending_F_series_supported")
    proposed_count = 40 if complete else max((item["after_poll"]+1
        for item in mapping["capsules"] if type(item["after_poll"]) is int), default=0)
    need(1 <= proposed_count <= 40, "nonempty_genuinely_covered_identity_prefix_required")
    batch = outer.verify_api_development_prefix_v4f(directory, prefix_count=proposed_count, **pins)
    value = batch.authorized_record()
    inventory = replay.strict((directory/"admission-input-inventory.json").read_bytes())
    need(sha(replay.canonical(inventory)) == pins["expected_admission_inventory_sha256"],
         "original_full_F_input_inventory_changed")
    locations = replay.strict((directory/"admission-input-locations.json").read_bytes())
    need(set(locations) == set(inventory), "complete_original_F_location_map_required")
    files = {}
    for name, relative in locations.items():
        path = directory/relative
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory) and
             path.stat().st_size <= replay.MAX_BLOB_BYTES, "bounded_original_F_input_path_required")
        raw = path.read_bytes()
        need(sha(raw) == inventory[name], "original_F_input_changed_after_verification")
        files[name] = raw
    need(sum(map(len, files.values())) <= replay.MAX_INPUT_BYTES, "original_F_input_byte_capacity_exceeded")
    pairs = []
    for item in mapping["capsules"]:
        index = item["capsule_index"]
        names = ("clock.json", "clock-receipt.json") if index == 0 else (
            "clock-extra-%04d.json" % index, "clock-receipt-extra-%04d.json" % index)
        pairs.append((item, files.pop(names[0]), files.pop(names[1])))
    profile = replay.strict(files["profile.json"])
    enrollment = replay.api.verify_enrollment(profile, expected_profile_sha256=pins["expected_profile_sha256"])
    need(value["profile_sha256"] == pins["expected_profile_sha256"] and
         value["raw_acquisition_count"] == proposed_count,
         "genuine_identity_batch_must_match_original_F_prefix")
    attempts = replay.strict((directory/"attempt-accounting.json").read_bytes())["attempts"]
    return batch, enrollment, files, pairs, attempts, mapping, proposed_count, complete


def build_prefix_reservation(directory, *, verification_pins, tick_count=None):
    """Build40 original callback opportunities and their sparse good clock inputs.

    The verified contiguous identity prefix is used only for retrospective
    roster/history lookup. An uncovered final RAW is still in its original
    pending checkpoint; it does not enter the identity journal or any feature.
    """
    batch, enrollment, files, pairs, attempts, mapping, identity_count, complete = _inputs(directory, verification_pins)
    profile = replay.strict(files["profile.json"])
    config = profile["api_capture_admission_v3"]
    manifest = replay.strict(files["acquisition-series.json"])
    entries = manifest["entries"]
    need(len(entries) == len(attempts) == 40, "all40_original_F_poll_opportunities_required")
    blobs, checkpoints, schedule, views = {}, [], [], []
    def put(name, raw):
        if name in blobs:
            need(blobs[name] == raw, "immutable_original_F_blob_alias_changed")
        blobs[name] = raw
        return name
    profile_blob = put("original/profile.json", files["profile.json"])
    last_callback = config["run_origin_epoch"]
    for index in range(40):
        k = index+1
        selected = entries[:k]
        prefix_files = {"profile.json":files["profile.json"]}
        for entry in selected:
            for name in (entry["capture"], entry["receipt"], "entry-%05d.json" % entry["sequence"]):
                prefix_files[name] = files[name]
        prefix_files["acquisition-series.json"] = replay.canonical(dict(manifest, entries=selected))+b"\n"
        acquired = [(item, raw, receipt) for item, raw, receipt in pairs
                    if item["after_poll"] is None or item["after_poll"] <= index]
        raw_times = [replay.epoch(replay.strict(prefix_files[e["receipt"]])["reference_received_epoch"])
                     for e in selected]
        clock_times = [replay.epoch(replay.strict(receipt)["reference_received_epoch"])
                       for _, _, receipt in acquired]
        # finished is after the sole original query/deferral and any good
        # capsule. It is a recorded counterfactual callback, not a new timestamp.
        callback = max([replay.epoch(attempts[index]["finished_reference_epoch"]),
                        replay.epoch(attempts[index]["clock_query_received_epoch"]),
                        *raw_times, *clock_times])
        need(callback >= last_callback, "original_F_callback_clock_regressed")
        last_callback = callback
        identifier = "prefix-%05d" % k
        mapped = {name:put(("derived/"+identifier+".json" if name == "acquisition-series.json" else
                           "original/"+name), raw) for name, raw in prefix_files.items()}
        clock_mapping = []
        for item, raw, receipt in acquired:
            ordinal = item["capsule_index"]
            clock_mapping.append({"asset_id":"INTERNAL",
                "clock_blob":put("clocks/INTERNAL-%03d.json" % ordinal, raw),
                "receipt_blob":put("clocks/receipt-INTERNAL-%03d.json" % ordinal, receipt)})
        clock_pairs = [("INTERNAL", raw, receipt) for _, raw, receipt in acquired]
        checkpoints.append({"checkpoint_id":identifier, "series_files":mapped,
            "clock_pairs":clock_mapping,
            "input_inventory_sha256":replay._input_inventory(prefix_files, clock_pairs, "api")})
        schedule.append({"kind":"source_callback", "source_id":"source", "checkpoint_id":identifier,
                         "admitted_at_epoch":callback, "pipeline_observed_epoch":callback})
        views.append({"checkpoint_id":identifier, "original_entry_count":k,
            "original_poll_index":index, "original_clock_query_id":attempts[index]["clock_query_id"],
            "original_clock_query_deferred":attempts[index]["status"] == "captured_clock_pending",
            "accepted_original_capsule_indices":[item["capsule_index"] for item, _, _ in acquired],
            "logical_callback_epoch":callback,
            "derived_manifest_sha256":sha(prefix_files["acquisition-series.json"]),
            "original_entry_and_capture_receipt_bytes_unchanged":True})
    origin = replay.epoch(config["run_origin_epoch"])
    minimum_ticks = max(40, math.floor((last_callback-origin)/2)+1)
    ticks = minimum_ticks if tick_count is None else tick_count
    need(type(ticks) is int and minimum_ticks <= ticks <= 2048,
         "all40_opportunities_and_original_callback_horizon_required")
    horizon = origin+ticks*2.
    observer = replay.api.APIAsOfAdmissionV3(enrollment)
    identities = {}
    for admission in observer.ingest(batch, admitted_at_epoch=batch.authorized_record()["complete_epoch"]):
        identity = replay._from_admission(admission.authorized_record(), "api")
        identities[replay._identity(identity)] = identity
    roster = [{"roster_id":"entity-%04d" % index, "source_id":"source", "identity":identity,
        "observation_start_epoch":origin, "observation_end_epoch":horizon,
        "session_open_interval_epoch":None, "session_end_interval_epoch":None}
        for index, (_, identity) in enumerate(sorted(identities.items()))]
    schedule += [{"kind":"tick", "tick_index":i, "emitted_at_epoch":origin+(i+1)*2.} for i in range(ticks)]
    schedule.sort(key=lambda step:(step.get("pipeline_observed_epoch", step.get("emitted_at_epoch")),
                                   0 if step["kind"] == "tick" else 1))
    reservation = {"schema_version":3, "kind":replay.RESERVATION_KIND, "mode":replay.MODE,
        "run":{k:config[k] for k in ("run_id", "reference_clock_id", "run_origin_epoch")},
        "tick_count":ticks, "roster":roster, "sources":[{"source_id":"source", "family":"api",
            "profile_blob":profile_blob, "profile_raw_sha256":sha(files["profile.json"]),
            "profile_canonical_sha256":sha(replay.canonical(profile)), "checkpoints":checkpoints}],
        "blobs":{name:sha(raw) for name, raw in blobs.items()}, "schedule":schedule}
    reservation["run"]["window_seconds"] = 2.
    raw = replay.canonical(reservation)
    replay._reservation(raw, sha(raw))
    need(sum(map(len, blobs.values())) <= replay.MAX_INPUT_BYTES, "F_recipe_unique_blob_capacity_exceeded")
    last_verified = replay.strict(files[entries[identity_count-1]["capture"]])
    journal = base64.b64decode(last_verified["files_base64"]["requests-v3.jsonl"], validate=True)
    return PrefixReplayReservationV4f(raw, sha(raw), blobs, {
        "kind":"derived_original_API_F_sparse_clock_prefix_replay_v4f",
        "full_outer_transcript_verification_executed":True, "original_verification_pins":dict(verification_pins),
        "all40_original_source_polls_retained":True, "planned_source_poll_opportunities":40,
        "source_poll_period_seconds":2., "registered_decision_tick_count":ticks,
        "original_manifest_sha256":sha(files["acquisition-series.json"]), "prefixes":views,
        "identity_enumeration_verified_original_entry_count":identity_count,
        "all40_source_polls_independently_admitted":complete,
        "uncovered_final_raw_polls_not_removed_or_attributed_to_verified_identity_roster":40-identity_count,
        "deferred_query_ids":list(mapping["deferred_query_ids"]),
        "only_unsigned_manifests_derived":True,
        "roster_is_retrospective_public_identity_accounting_not_GT_or_session_lifetime":True,
        "logical_callbacks_are_original_receipt_cutoffs_not_measured_online_admission":True,
        "final_batch_backdated_or_used_as_early_callback":False,
        "model_fits":0, "oracle_loaded":False}, batch, journal)
