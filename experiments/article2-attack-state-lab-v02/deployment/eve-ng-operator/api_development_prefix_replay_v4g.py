"""API-G dense actual-prefix recipes with protected causal quality.

There are forty nominal opportunities, but no callback/query for a skipped
slot. Original signed captures, receipts and accepted clocks are unchanged.
The final batch is retrospective identity accounting, never an early callback.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
PUBLIC = (_HERE.parent if _HERE.name == 'eve-ng-operator' else
          _HERE.parent/'adaptive-mutation/experiments/article2-attack-state-lab-v02/deployment')
sys.path[:0] = [str(PUBLIC/'eve-ng-operator'), str(PUBLIC/'corporate-services-v3'), str(PUBLIC/'corporate-services-v4')]
import development_prefix_replay_v4f as parent
import api_source_opportunity_quality_v4g as quality_tools

PARENT_F_SHA = '67e0b2138348503f7769a2d6ccedd41c414a7692762ecf3eb80501350f1fa6ab'
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
replay, need, sha = parent.replay, parent.need, parent.sha

@dataclass(frozen=True)
class PrefixReplayReservationV4g:
    reservation_raw: bytes
    reservation_sha256: str
    blobs: dict
    provenance: dict
    verified_identity_batch: object
    original_API_journal: bytes
    source_quality: object
    def run(self):
        return replay.replay_reserved(self.reservation_raw, self.blobs,
            expected_reservation_raw_sha256=self.reservation_sha256)
    def project(self, replay_result):
        import entity_runtime_v4g as runtime
        need(replay_result.authorized_record()['logical_result']['reservation_raw_sha256'] == self.reservation_sha256,
             'original_G_recipe_replay_required')
        return runtime.project(replay_result, source_qualities=[self.source_quality],
            API_full_source_pairs=[(self.verified_identity_batch, self.original_API_journal)])

def _inputs(directory, pins, quality):
    batch = quality.batch(); value = batch.authorized_record()
    directory = Path(directory).resolve(strict=True)
    inventory = replay.strict((directory/'admission-input-inventory.json').read_bytes())
    need(sha(replay.canonical(inventory)) == pins['expected_admission_inventory_sha256'],
         'original_full_G_input_inventory_changed')
    locations = replay.strict((directory/'admission-input-locations.json').read_bytes())
    need(set(locations) == set(inventory), 'complete_original_G_location_map_required')
    files = {}
    for name, relative in locations.items():
        path = directory/relative
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory)
             and path.stat().st_size <= replay.MAX_BLOB_BYTES, 'bounded_original_G_input_path_required')
        raw = path.read_bytes(); need(sha(raw) == inventory[name], 'original_G_input_changed_after_verification')
        files[name] = raw
    need(sum(map(len, files.values())) <= replay.MAX_INPUT_BYTES, 'original_G_input_byte_capacity_exceeded')
    mapping = replay.strict((directory/'clock-query-capsule-map.json').read_bytes())
    pairs = []
    for item in mapping['capsules']:
        index = item['capsule_index']
        names = ('clock.json', 'clock-receipt.json') if index == 0 else (
            'clock-extra-%04d.json'%index, 'clock-receipt-extra-%04d.json'%index)
        pairs.append((item, files.pop(names[0]), files.pop(names[1])))
    profile = replay.strict(files['profile.json'])
    enrollment = replay.api.verify_enrollment(profile, expected_profile_sha256=pins['expected_profile_sha256'])
    attempts = replay.strict((directory/'attempt-accounting.json').read_bytes())['attempts']
    need(value['profile_sha256'] == pins['expected_profile_sha256'] and
         value['raw_acquisition_count'] == len(attempts), 'genuine_G_identity_batch_matches_all_actual_prefixes')
    return batch, enrollment, files, pairs, attempts, mapping, len(attempts), True

def build_prefix_reservation(directory, *, verification_pins, expected_outer_module_sha256, tick_count=None):
    path = Path(parent.__file__).resolve()
    need(path == PUBLIC/'eve-ng-operator/development_prefix_replay_v4f.py'
         and sha(path.read_bytes()) == PARENT_F_SHA, 'frozen_original_F_prefix_constructor_required')
    quality = quality_tools.verify_source_quality(directory, verification_pins=verification_pins,
        expected_outer_module_sha256=expected_outer_module_sha256)
    source = path.read_text(encoding='utf-8')
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == 'build_prefix_reservation')
    body = ast.get_source_segment(source, node)
    changes = [
        ('len(entries) == len(attempts) == 40', 'len(entries) == len(attempts) == identity_count'),
        ('for index in range(40):', 'for index in range(identity_count):'),
        ('item["after_poll"]', 'item["after_actual_capture_index"]'),
        ('attempts[index]["finished_reference_epoch"]', 'attempts[index]["durable_prefix_available_epoch"]'),
        ('"all40_original_source_polls_retained":True', '"all_actual_original_source_polls_retained":True'),
        ('"all40_source_polls_independently_admitted":complete', '"all_actual_source_polls_independently_admitted":complete'),
        ('"uncovered_final_raw_polls_not_removed_or_attributed_to_verified_identity_roster":40-identity_count',
         '"uncovered_final_raw_polls_not_removed_or_attributed_to_verified_identity_roster":len(attempts)-identity_count'),
        ('"derived_original_API_F_sparse_clock_prefix_replay_v4f"', '"derived_original_API_G_sparse_actual_prefix_replay_v4g"'),
    ]
    for before, after in changes:
        expected = 2 if before == 'item["after_poll"]' else 1
        need(body.count(before) == expected, 'one_closed_original_F_recipe_delta_required:'+before)
        body = body.replace(before, after)
    scope = dict(parent.__dict__)
    scope['_inputs'] = lambda directory, pins: _inputs(directory, pins, quality)
    exec(compile(body, '<same_genuine_prefix_recipe_actual_G_count_and_durable_asof>', 'exec'), scope)
    recipe = scope['build_prefix_reservation'](directory, verification_pins=verification_pins, tick_count=tick_count)
    views = recipe.provenance['prefixes']
    protected = quality.record()
    for view, prefix in zip(views, protected['actual_prefixes']):
        view.update(original_nominal_slot_index=prefix['nominal_slot_index'],
            protected_opportunities_snapshot_sha256=prefix['opportunities_snapshot_sha256'])
    provenance = {**recipe.provenance, 'API_G_quality_module_sha256': quality_tools.MODULE_SHA,
        'API_G_quality_record_sha256': sha(replay.canonical(protected)),
        'API_G_contract_sha256': quality_tools.CONTRACT_SHA,
        'actual_source_capture_count': len(views), 'planned_source_opportunities': 40,
        'no_callback_query_or_synthetic_feature_for_skipped_slot': True,
        'source_quality_applied_before_memory_and_TRAIN_selection': True,
        'live_consumer_delivery_or_admission_latency_measured': False,
        'formal_capture_authorized': False}
    return PrefixReplayReservationV4g(recipe.reservation_raw, recipe.reservation_sha256,
        recipe.blobs, provenance, recipe.verified_identity_batch, recipe.original_API_journal, quality)
