"""Deterministic retrospective prefix reservations over verified APIe/native I (2s, bounded FIFO capsule and metadata availability).

The full outer collection verifier runs first, including native worker exits.
Only the unsigned collector manifest is sliced; original profile, captures,
entries, first receipts and source clocks remain byte-identical. Each prefix
is verified again by the ORIGINAL factories inside replay_reserved. Logical
callbacks are original receipt cutoffs, never measured online admission times.
No oracle, TRAIN reference, prediction, source mutation or network is involved.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
SERVICES = HERE.parent / "corporate-services-v3"
sys.path[:0] = [str(SERVICES), str(HERE.parent / "corporate-services-v4")]
import development_replay_v3 as replay

OUTER = {
    "api": ("api_development_collection_v4e", "e3e42dfeb41294935bae7ccbc334f95b44de8f679279f4b2246ba3a5f3de8017"),
    "native_delegated": ("native_development_collection_v4i", "205967271e4026be4111446225c51765050128a66a4d646eb7131a3bba2d021e"),
}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _outer(family):
    need(family in OUTER, "one_explicit_APIe_or_native_I_family_required")
    name, digest = OUTER[family]
    module = importlib.import_module(name)
    path = HERE / (name + ".py")
    need(Path(module.__file__).resolve() == path and sha(path.read_bytes()) == digest,
         "frozen_outer_collection_verifier_required")
    return module


@dataclass(frozen=True)
class PrefixReplayReservationV4:
    """Input recipe, NOT a new source capability or an oracle authority."""
    reservation_raw: bytes
    reservation_sha256: str
    blobs: dict
    provenance: dict
    full_batch: object
    original_API_journal: bytes | None

    def run(self):
        return replay.replay_reserved(self.reservation_raw, self.blobs,
            expected_reservation_raw_sha256=self.reservation_sha256)


def _inputs(directory, family, pins):
    """The sole public input path executes the full outer verifier FIRST."""
    outer = _outer(family)
    common = {"expected_artifact_inventory_sha256", "expected_admission_inventory_sha256", "expected_policy_sha256"}
    required = common | ({"expected_profile_sha256"} if family == "api" else
                         {"expected_native_profile_sha256", "expected_transport_profile_sha256"})
    need(type(pins) is dict and set(pins) == required, "exact_full_outer_verification_pins_required")
    for digest in pins.values():
        replay.pin(digest)
    directory = Path(directory).resolve(strict=True)
    verifier = (outer.verify_api_development_collection_v4e if family == "api" else
                outer.verify_native_development_collection_v4i)
    batch = verifier(directory, **pins)
    value = batch.authorized_record()
    inventory = replay.strict((directory / "admission-input-inventory.json").read_bytes())
    need(sha(replay.canonical(inventory)) == pins["expected_admission_inventory_sha256"] == value["input_inventory_sha256"],
         "full_original_input_inventory_and_verified_batch_must_match")
    locations = replay.strict((directory / "admission-input-locations.json").read_bytes())
    need(set(locations) == set(inventory), "complete_original_input_locations_required")
    files = {}
    for name, relative in locations.items():
        path = directory / relative
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory), "original_input_path_escape")
        need(path.stat().st_size <= replay.MAX_BLOB_BYTES, "bounded_original_input_file_required")
        raw = path.read_bytes()
        need(sha(raw) == inventory[name], "original_input_changed_after_outer_verification")
        files[name] = raw
    need(sum(map(len, files.values())) <= replay.MAX_INPUT_BYTES, "original_replay_byte_capacity_exceeded")
    profile = replay.strict(files["profile.json"])
    clocks = {}
    if family == "api":
        clocks["INTERNAL"] = [(files.pop("clock.json"), files.pop("clock-receipt.json"))]
        for index in range(1, 41):
            clocks["INTERNAL"].append((files.pop("clock-extra-%04d.json" % index),
                                        files.pop("clock-receipt-extra-%04d.json" % index)))
        provider = replay.api
        expected_profile = pins["expected_profile_sha256"]
    else:
        for asset in ("DMZ", "INTERNAL"):
            clocks[asset] = [(files.pop(f"clock-{asset}-{i:03d}.json"),
                              files.pop(f"clock-receipt-{asset}-{i:03d}.json")) for i in range(23)]
        provider = replay._native()
        expected_profile = pins["expected_native_profile_sha256"]
    enrollment = provider.verify_enrollment(profile, expected_profile_sha256=expected_profile)
    return batch, provider, enrollment, files, clocks


def _prefix_lengths(entries, family):
    """Never omit/reorder an earlier acquisition or split a native poll pair."""
    need(entries, "nonempty_original_contiguous_series_required")
    previous = None
    counts = {"DMZ": 0, "INTERNAL": 0}
    result = []
    for index, entry in enumerate(entries, 1):
        need(entry["sequence"] == index and entry["previous_sha256"] ==
             (None if previous is None else sha(replay.canonical(previous))),
             "original_contiguous_entry_order_required")
        if family == "api":
            result.append(index)
        else:
            need(entry["asset_id"] in counts, "exact_native_asset_required")
            counts[entry["asset_id"]] += 1
            if counts["DMZ"] == counts["INTERNAL"]:
                result.append(index)
        previous = entry
    need(result and result[-1] == len(entries), "complete_native_pair_inventory_required")
    return result


def _received(raw):
    return replay.epoch(replay.strict(raw)["reference_received_epoch"])


def build_prefix_reservation(directory, *, family, verification_pins, tick_count=None):
    """Produce one separate original-run/origin 2s retrospective recipe.

    The late full-batch admission is used ONLY to enumerate public entity/SID
    identities for explicit retrospective accounting. It is never passed to an
    early callback. No observation horizon here is a GT or physical-session end.
    """
    batch, provider, enrollment, files, clocks = _inputs(directory, family, verification_pins)
    durable_pairs = None
    if family == "native_delegated":
        # Full outer verification above seals and checks these AFTER-fsync
        # stamps. Keep original first receipts unchanged; do not backdate an
        # available prefix to before its collector entry/map durability.
        accounting = replay.strict((Path(directory) / "attempt-accounting.json").read_bytes())
        durable_pairs = {}
        for item in accounting["attempts"]:
            query = item["query_index"]
            stamp = replay.epoch(item["full_pair_finished_reference_epoch"])
            need(query not in durable_pairs or durable_pairs[query] == stamp,
                 "same_actual_H_pair_durability_stamp_required")
            durable_pairs[query] = stamp
        need(set(durable_pairs) == set(range(22)), "all_actual_H_pair_durability_stamps_required")
        writer = replay.strict((Path(directory) / "retention-writer-exit.json").read_bytes())
        published = {e["query_index"]: replay.epoch(e["reference_epoch"]) for e in writer["events"]
                     if e["kind"] == "retention_completed"}
        need(set(published) == set(range(22)), "all_actual_H_FIFO_completion_publications_required")
        durable_pairs = {q: max(stamp, published[q]) for q, stamp in durable_pairs.items()}
        durable_pairs[21] = max(durable_pairs[21], replay.epoch(accounting["retention_drain_finished_reference_epoch"]))
    value = batch.authorized_record()
    profile = replay.strict(files["profile.json"])
    config = profile["api_capture_admission_v3" if family == "api" else "native_delegated_admission_v3"]
    manifest = replay.strict(files["acquisition-series.json"])
    entries = manifest["entries"]
    lengths = _prefix_lengths(entries, family)
    blobs, source, checkpoints, schedule, views = {}, None, [], [], []
    def put(name, raw):
        if name in blobs:
            need(blobs[name] == raw, "immutable_original_blob_alias_changed")
        blobs[name] = raw
        return name
    profile_blob = put("original/profile.json", files["profile.json"])
    last_callback = config["run_origin_epoch"]
    for k in lengths:
        selected = entries[:k]
        prefix_files = {"profile.json": files["profile.json"]}
        for entry in selected:
            for name in (entry["capture"], entry["receipt"], "entry-%05d.json" % entry["sequence"]):
                prefix_files[name] = files[name]
        derived = {**manifest, "entries": selected}
        prefix_files["acquisition-series.json"] = replay.canonical(derived) + b"\n"
        counts = ({"INTERNAL": k} if family == "api" else
                  {a: sum(e["asset_id"] == a for e in selected) for a in clocks})
        pairs = [(asset, *pair) for asset in sorted(clocks)
                 for pair in clocks[asset][:counts[asset] + 1]]
        callback = max([_received(prefix_files[e["receipt"]]) for e in selected] +
                       [_received(receipt) for _, _, receipt in pairs])
        if durable_pairs is not None:
            callback = max(callback, durable_pairs[counts["DMZ"] - 1])
        need(callback >= last_callback, "original_prefix_callback_clock_regressed")
        last_callback = callback
        identifier = "prefix-%05d" % k
        mapped = {name: put(("derived/" + identifier + ".json" if name == "acquisition-series.json" else
                             "original/" + name), raw) for name, raw in prefix_files.items()}
        clock_mapping = []
        clock_counts = {}
        for asset, clock, receipt in pairs:
            ordinal = clock_counts.get(asset, 0)
            clock_counts[asset] = ordinal + 1
            clock_mapping.append({"asset_id": asset,
                "clock_blob": put(f"clocks/{asset}-{ordinal:03d}.json", clock),
                "receipt_blob": put(f"clocks/receipt-{asset}-{ordinal:03d}.json", receipt)})
        inventory = replay._input_inventory(prefix_files, pairs, family)
        checkpoints.append({"checkpoint_id": identifier, "series_files": mapped,
                            "clock_pairs": clock_mapping, "input_inventory_sha256": inventory})
        schedule.append({"kind": "source_callback", "source_id": "source", "checkpoint_id": identifier,
                         "admitted_at_epoch": callback, "pipeline_observed_epoch": callback})
        views.append({"checkpoint_id": identifier, "original_entry_count": k,
            "derived_manifest_sha256": sha(prefix_files["acquisition-series.json"]),
            "original_entry_and_capture_receipt_bytes_unchanged": True,
            "source_clock_pairs_by_asset": clock_counts, "logical_callback_epoch": callback})
    origin = replay.epoch(config["run_origin_epoch"])
    minimum_ticks = math.floor((last_callback - origin) / 2) + 1
    ticks = minimum_ticks if tick_count is None else tick_count
    need(type(ticks) is int and minimum_ticks <= ticks <= 2048, "registered_ticks_must_extend_past_original_final_callback")
    horizon = origin + ticks * 2.
    full_receipt_cutoff = max([value["complete_epoch"]] + [_received(r) for pairs in clocks.values() for _, r in pairs])
    if durable_pairs is not None:
        full_receipt_cutoff = max(full_receipt_cutoff, max(durable_pairs.values()))
    observer = provider.APIAsOfAdmissionV3(enrollment) if family == "api" else provider.NativeV3AsOfAdmission(enrollment)
    identities = {}
    for admission in observer.ingest(batch, admitted_at_epoch=full_receipt_cutoff):
        record = admission.authorized_record()
        identity = replay._from_admission(record, family)
        identities[replay._identity(identity)] = identity
    roster = [{"roster_id": "entity-%04d" % index, "source_id": "source", "identity": identity,
        "observation_start_epoch": origin, "observation_end_epoch": horizon,
        "session_open_interval_epoch": None, "session_end_interval_epoch": None}
        for index, (_, identity) in enumerate(sorted(identities.items()))]
    schedule += [{"kind": "tick", "tick_index": i, "emitted_at_epoch": origin + (i + 1) * 2.} for i in range(ticks)]
    schedule.sort(key=lambda s: (s.get("pipeline_observed_epoch", s.get("emitted_at_epoch")),
                                 0 if s["kind"] == "tick" else 1))
    source = {"source_id": "source", "family": family, "profile_blob": profile_blob,
        "profile_raw_sha256": sha(files["profile.json"]), "profile_canonical_sha256": sha(replay.canonical(profile)),
        "checkpoints": checkpoints}
    reservation = {"schema_version": 3, "kind": replay.RESERVATION_KIND, "mode": replay.MODE,
        "run": {k: config[k] for k in ("run_id", "reference_clock_id", "run_origin_epoch")},
        "tick_count": ticks, "roster": roster, "sources": [source],
        "blobs": {name: sha(raw) for name, raw in blobs.items()}, "schedule": schedule}
    reservation["run"]["window_seconds"] = 2.
    raw = replay.canonical(reservation)
    # Validate schema/capacity now; source capabilities are minted only by the
    # original full outer verifier above and original per-prefix replay below.
    replay._reservation(raw, sha(raw))
    need(sum(map(len, blobs.values())) <= replay.MAX_INPUT_BYTES, "prefix_recipe_unique_blob_capacity_exceeded")
    journal = None
    if family == "api":
        import base64
        last = replay.strict(files[entries[-1]["capture"]])
        journal = base64.b64decode(last["files_base64"]["requests-v3.jsonl"], validate=True)
    return PrefixReplayReservationV4(raw, sha(raw), blobs, {
        "kind": "derived_original_contiguous_source_prefix_replay_v4", "family": family,
        "full_outer_verification_required_and_executed": True, "full_outer_verification_pins": dict(verification_pins),
        "original_full_series_manifest_sha256": sha(files["acquisition-series.json"]),
        "original_profile_raw_sha256": sha(files["profile.json"]), "prefixes": views,
        "derived_manifest_is_not_claimed_as_original_collector_file": True,
        "roster_is_retrospective_public_identity_accounting_not_GT_or_session_lifetime": True,
        "logical_callbacks_are_original_receipt_cutoffs_not_measured_online_admission": True,
        "native_callbacks_include_actual_original_pair_metadata_fsync": durable_pairs is not None,
        "native_I_bounded_FIFO_retention_and_final_actual_exit_floor": durable_pairs is not None,
        "native_I_callback_floor_includes_FIFO_completion_publication": durable_pairs is not None,
        "final_batch_backdated_or_used_as_early_callback": False, "source_times_or_profiles_changed": False,
        "model_fits": 0, "oracle_loaded": False}, batch, journal)
