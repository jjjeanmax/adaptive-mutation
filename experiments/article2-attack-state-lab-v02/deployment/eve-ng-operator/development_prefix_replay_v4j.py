"""Original genuine J prefixes plus protected as-of source-opportunity quality.

Only unsigned manifests are derived. Dense actual queries are distinct from
nominal slots; original first receipts, captures and clock bytes stay unchanged.
The frozen I prefix constructor is reused with an explicit J verifier and N.
API-F keeps its existing separate sparse-clock prefix constructor.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, replace
import hashlib
import importlib
import json
from pathlib import Path

import development_prefix_replay_v4i as original
import source_opportunity_quality_v4j as quality_tools

HERE = Path(__file__).resolve().parent
ORIGINAL_SHA = "704dc7567e2f759bfb23f38f29c976aae75ac388a667796f89dbe1b84a3dc9fd"
need, sha, replay = original.need, original.sha, original.replay


def _source():
    path = HERE / "development_prefix_replay_v4i.py"
    need(Path(original.__file__).resolve() == path and sha(path.read_bytes()) == ORIGINAL_SHA,
         "unchanged_I_prefix_constructor_required")
    return path.read_text(encoding="utf-8")


def _inputs(directory, family, pins, source_quality):
    need(family == "native_delegated", "explicit_J_native_prefix_only_API_F_uses_existing_builder")
    expected = {"expected_artifact_inventory_sha256", "expected_admission_inventory_sha256",
                "expected_policy_sha256", "expected_native_profile_sha256", "expected_transport_profile_sha256"}
    need(type(pins) is dict and set(pins) == expected, "exact_original_J_verification_pins_required")
    batch = source_quality.batch()
    value = batch.authorized_record()
    directory = Path(directory).resolve(strict=True)
    inventory = replay.strict((directory/"admission-input-inventory.json").read_bytes())
    need(sha(replay.canonical(inventory)) == pins["expected_admission_inventory_sha256"] == value["input_inventory_sha256"],
         "full_genuine_J_input_inventory_required")
    locations = replay.strict((directory/"admission-input-locations.json").read_bytes())
    need(set(locations) == set(inventory), "complete_original_J_input_locations_required")
    files = {}
    for name, relative in locations.items():
        path = directory/relative
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory)
             and path.stat().st_size <= replay.MAX_BLOB_BYTES, "bounded_original_J_input_path_required")
        raw = path.read_bytes()
        need(sha(raw) == inventory[name], "original_J_input_changed_after_full_verification")
        files[name] = raw
    need(sum(map(len, files.values())) <= replay.MAX_INPUT_BYTES, "original_J_replay_byte_capacity_exceeded")
    count = len(source_quality.record()["actual_pairs"])
    clocks = {asset: [(files.pop(f"clock-{asset}-{i:03d}.json"),
                       files.pop(f"clock-receipt-{asset}-{i:03d}.json")) for i in range(count+1)]
              for asset in ("DMZ", "INTERNAL")}
    provider = replay._native()
    enrollment = provider.verify_enrollment(replay.strict(files["profile.json"]),
                                            expected_profile_sha256=pins["expected_native_profile_sha256"])
    return batch, provider, enrollment, files, clocks


@dataclass(frozen=True)
class PrefixReplayReservationV4j:
    original_recipe: object
    source_quality: quality_tools.VerifiedSourceOpportunityQualityV4j

    @property
    def reservation_raw(self): return self.original_recipe.reservation_raw
    @property
    def reservation_sha256(self): return self.original_recipe.reservation_sha256
    @property
    def blobs(self): return self.original_recipe.blobs
    @property
    def provenance(self):
        return {**self.original_recipe.provenance,
                "protected_J_quality_sha256": sha(quality_tools.canonical(self.source_quality.record())),
                "quality_projection_required_before_memory": True,
                "formal_capture_authorized": False}

    def run(self):
        return self.original_recipe.run()

    def project(self, replay_result):
        need(replay_result.authorized_record()["logical_result"]["reservation_raw_sha256"] == self.reservation_sha256,
             "original_J_recipe_replay_required_for_quality_projection")
        try:
            runtime = importlib.import_module("entity_runtime_v4j")
        except ImportError as error:
            raise ValueError("J_engineering_only_quality_runtime_not_implemented") from error
        return runtime.project(replay_result, source_qualities=[self.source_quality])


def build_prefix_reservation(directory, *, verification_pins, expected_outer_module_sha256, tick_count=None):
    quality = quality_tools.verify_source_quality(directory, verification_pins=verification_pins,
        expected_outer_module_sha256=expected_outer_module_sha256)
    actual = len(quality.record()["actual_pairs"])
    source = _source()
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
                and n.name == "build_prefix_reservation")
    body = ast.get_source_segment(source, node)
    replacements = [("set(range(22))", "set(range(J_ACTUAL_QUERIES))", 2),
                    ("durable_pairs[21]", "durable_pairs[J_ACTUAL_QUERIES-1]", 2),
                    ("native_I_bounded_FIFO_retention_and_final_actual_exit_floor",
                     "native_J_bounded_FIFO_retention_and_final_actual_exit_floor", 1),
                    ("native_I_callback_floor_includes_FIFO_completion_publication",
                     "native_J_callback_floor_includes_FIFO_completion_publication", 1)]
    changed = body
    for before, after, count in replacements:
        need(changed.count(before) == count, "one_explicit_J_actual_count_prefix_boundary_required")
        changed = changed.replace(before, after)
    inverse = changed
    for before, after, _ in reversed(replacements): inverse = inverse.replace(after, before)
    need(inverse == body, "only_actual_J_prefix_count_and_provenance_may_change")
    scope = dict(original.__dict__, J_ACTUAL_QUERIES=actual)
    scope["_inputs"] = lambda d, family, pins: _inputs(d, family, pins, quality)
    exec(compile(changed, "<same_genuine_prefix_factory_actual_J_count>", "exec"), scope)
    recipe = scope["build_prefix_reservation"](directory, family="native_delegated",
        verification_pins=verification_pins, tick_count=tick_count)
    recipe = replace(recipe, provenance={**recipe.provenance,
        "kind": "derived_original_contiguous_native_J_prefix_replay_v4",
        "actual_queries_per_asset": actual, "planned_active_opportunities": 21,
        "nominal_missing_slots_not_removed_from_quality_denominator": True,
        "outer_J_verifier_sha256": expected_outer_module_sha256})
    return PrefixReplayReservationV4j(recipe, quality)
