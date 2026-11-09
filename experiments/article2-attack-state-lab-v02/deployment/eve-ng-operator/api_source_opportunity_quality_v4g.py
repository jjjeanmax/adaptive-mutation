"""Protected API-G observation quality; no absent observation means q0.

This is a prospective source policy, not fitted state accuracy. The original
signed V3 factory runs before this capability is minted. Every prefix uses its
own durably retained opportunity snapshot and acquired clock capsules only.
Later prefixes cannot backdate a missed decision or refresh an old witness.
"""
from __future__ import annotations
import base64
import hashlib
import importlib
import json
import math
from pathlib import Path

MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
CONTRACT_SHA = '934a79a00fcf701de228f9c262845fbfaee5fdd7ed052b4f36c99b47ab34e877'
_TOKEN = object()

def need(value, reason):
    if not value: raise ValueError(reason)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def sha(raw): return hashlib.sha256(raw).hexdigest()

def epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
         'finite_nonnegative_API_G_quality_time_required')
    return float(value)

def _read(directory, name, inventory=None):
    path = directory/name
    need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory)
         and 0 < path.stat().st_size <= 4*1024*1024, 'bounded_original_G_metadata_required')
    raw = path.read_bytes()
    if inventory is not None:
        need(inventory.get(name) == {'bytes': len(raw), 'sha256': sha(raw)},
             'original_G_metadata_changed_after_genuine_verification')
    return json.loads(raw)

class VerifiedAPISourceOpportunityQualityV4g:
    __slots__ = ('_raw', '_batch', '_authority')
    def __init__(self, record, batch, *, _authority=None):
        need(_authority is _TOKEN, 'genuine_API_G_outer_factory_required')
        object.__setattr__(self, '_raw', canonical(record))
        object.__setattr__(self, '_batch', batch)
        object.__setattr__(self, '_authority', _TOKEN)
    def __setattr__(self, key, value): raise AttributeError('sealed API-G source quality is immutable')
    def record(self):
        need(self._authority is _TOKEN and sha(Path(__file__).read_bytes()) == MODULE_SHA,
             'API_G_quality_authority_or_implementation_changed')
        self._batch.authorized_record()
        return json.loads(self._raw)
    def batch(self): self.record(); return self._batch
    def matches(self, identity):
        value = self.record()
        return (identity.get('source_family') == 'api'
            and all(identity.get(k) == value['run'][k] for k in
                    ('run_id', 'reference_clock_id', 'run_origin_epoch'))
            and identity.get('session_source_epoch') == value['source_epoch'])
    def assess(self, identity, decision_epoch):
        t = epoch(decision_epoch); value = self.record()
        if not self.matches(identity):
            return {'applies': False, 'eligible': True, 'reason': None,
                    'source_family': identity.get('source_family'), 'decision_epoch': t}
        available = [p for p in value['actual_prefixes']
                     if p['available_epoch'] < t and p['genuine_clock_supported_prefix_count'] > 0]
        last = available[-1] if available else None
        expected = max((i for i, deadline in enumerate(value['nominal_handoff_deadlines_epoch'])
                        if deadline < t), default=-1)
        slot = -1 if last is None else last['latest_clock_supported_nominal_slot']
        missing = last is None or slot < expected
        return {'applies': True, 'eligible': not missing,
            'reason': 'API_G_source_opportunity_unobserved_as_of_decision' if missing else None,
            'source_family': 'api', 'decision_epoch': t,
            'latest_due_handoff_slot': expected, 'latest_observed_planned_slot': slot,
            'latest_actual_capture_index': None if last is None else last['actual_capture_index'],
            'latest_prefix_available_epoch': None if last is None else last['available_epoch'],
            'latest_prefix_availability_age_s': None if last is None else t-last['available_epoch'],
            'latest_supported_raw_receipt_age_s': None if last is None else t-last['supported_raw_receipt_epoch'],
            'missing_is_q0': False, 'later_prefix_backfills_this_decision': False,
            'quality_contract_sha256': value['quality_contract_sha256']}
    def breaks_between(self, identity, previous_epoch, decision_epoch):
        start, end = epoch(previous_epoch), epoch(decision_epoch)
        need(start < end, 'strictly_advancing_API_G_quality_decisions_required')
        if not self.matches(identity): return []
        return [b for b in self.record()['memory_break_events'] if start <= b['known_at_epoch'] < end]

def verify_source_quality(directory, *, verification_pins, expected_outer_module_sha256):
    """Full G source authority first; terminal PARTIAL cannot mint this type."""
    directory = Path(directory).resolve(strict=True)
    outer = importlib.import_module('api_development_collection_v4g')
    need(sha(Path(outer.__file__).read_bytes()) == expected_outer_module_sha256
         and outer.CONTRACT_SHA == CONTRACT_SHA, 'externally_reserved_exact_API_G_outer_required')
    batch = outer.verify_api_development_collection_v4g(directory, **verification_pins)
    verified = batch.authorized_record()
    inventory = _read(directory, 'sealed-artifact-inventory.json')
    need(sha(canonical(inventory)) == verification_pins['expected_artifact_inventory_sha256'],
         'externally_pinned_G_metadata_inventory_required')
    account = _read(directory, 'attempt-accounting.json', inventory)
    schedule = _read(directory, 'schedule.json', inventory)
    mapping = _read(directory, 'clock-query-capsule-map.json', inventory)
    locations = _read(directory, 'admission-input-locations.json', inventory)
    original_pins = _read(directory, 'admission-input-inventory.json', inventory)
    need(sha(outer.F.api_provider().canonical(original_pins)) == verification_pins['expected_admission_inventory_sha256'],
         'protected_G_original_inputs_required')
    files = {}
    for name, relative in locations.items():
        path = directory/relative
        need(not path.is_symlink() and path.resolve(strict=True).is_relative_to(directory),
             'G_quality_original_input_path_escape')
        files[name] = outer.F._read_pinned(path, original_pins[name])
    api = outer.F.api_provider()
    profile = api.strict(files['profile.json'])['api_capture_admission_v3']
    entries = api.strict(files['acquisition-series.json'])['entries']
    need(len(entries) == account['actual_capture_count'] == len(account['attempts']) == verified['raw_acquisition_count'],
         'genuine_G_dense_prefix_count_required')
    clocks = []
    for item in mapping['capsules']:
        i = item['capsule_index']
        names = ('clock.json', 'clock-receipt.json') if i == 0 else (
            'clock-extra-%04d.json'%i, 'clock-receipt-extra-%04d.json'%i)
        clocks.append((item, api._clock(files[names[0]], files[names[1]], profile)))
    # Same native-time scope used by the immutable genuine series factory.
    # A deferred clock cannot authorize its raw poll until an acquired later
    # good capsule actually covers the entire contiguous prefix.
    scopes = []
    for entry in entries:
        raw = api.strict(files[entry['capture']])
        rows = base64.b64decode(raw['files_base64']['requests-v3.jsonl'], validate=True).splitlines()
        start, end = raw['source_read_before_epoch_ns']/1e9, raw['source_read_after_epoch_ns']/1e9
        starts = [api.epoch(api.strict(line)['api_record_v2']['access']['time']) for line in rows]
        scopes.append((min([start, *starts]), end))
    prefixes = []
    for i, attempt in enumerate(account['attempts']):
        retained = _read(directory, 'prefix-%03d-retention.json'%i, inventory)
        available = epoch(attempt['durable_prefix_available_epoch'])
        acquired = [clock for item, clock in clocks
                    if item['after_actual_capture_index'] is None or item['after_actual_capture_index'] <= i]
        covered = 0
        for start, end in scopes[:i+1]:
            if not any(c['available_epoch'] <= available and c['start'] <= start <= end <= c['end'] for c in acquired): break
            covered += 1
        prefixes.append({'actual_capture_index': i, 'nominal_slot_index': attempt['nominal_slot_index'],
            'available_epoch': available, 'genuine_clock_supported_prefix_count': covered,
            'latest_clock_supported_nominal_slot': -1 if not covered else account['attempts'][covered-1]['nominal_slot_index'],
            'supported_raw_receipt_epoch': None if not covered else epoch(account['attempts'][covered-1]['original_raw_received_epoch']),
            'opportunities_snapshot': retained['opportunities_snapshot'],
            'opportunities_snapshot_sha256': retained['opportunities_snapshot_sha256'],
            'actual_start_late': attempt['late_actual_start']})
    deadlines = [epoch(schedule['reference_anchor_epoch'])+2*i+2.25 for i in range(40)]
    breaks, seen_skips = [], set()
    previous_slot = -1
    for prefix in prefixes:
        available = prefix['available_epoch']
        for row in prefix['opportunities_snapshot']:
            slot = row['nominal_slot_index']
            if row['status'] == 'skipped_expired_opportunity' and slot not in seen_skips:
                seen_skips.add(slot)
                breaks.append({'kind': 'missed_nominal_API_source_opportunity', 'planned_slot_index': slot,
                    'known_at_epoch': available, 'original_snapshot_sha256': prefix['opportunities_snapshot_sha256']})
        slot = prefix['latest_clock_supported_nominal_slot']
        if slot > previous_slot:
            # No feature need exist during a clock-pending interval. Reset at
            # recovery even then, if any newly supported nominal prefix missed
            # its prospective handoff deadline. This is an observation-policy
            # break, never an oracle phase boundary or manufactured likelihood.
            missed = [j for j in range(previous_slot+1, slot+1) if deadlines[j] < available]
            if missed:
                breaks.append({'kind': 'late_original_API_prefix_recovered', 'planned_slot_index': missed[0],
                    'known_at_epoch': available, 'original_snapshot_sha256': prefix['opportunities_snapshot_sha256']})
            previous_slot = slot
    record = {'kind': 'verified_API_G_opportunity_quality_v1', 'module_sha256': MODULE_SHA,
        'outer_module_sha256': expected_outer_module_sha256, 'verification_pins': dict(verification_pins),
        'run': {k: profile[k] for k in ('run_id', 'reference_clock_id', 'run_origin_epoch')},
        'source_epoch': verified['source_epoch'], 'actual_prefixes': prefixes,
        'nominal_handoff_deadlines_epoch': deadlines,
        'memory_break_events': sorted(breaks, key=lambda b:(b['known_at_epoch'], b['planned_slot_index'], b['kind'])),
        'quality_contract_sha256': CONTRACT_SHA,
        'source_quality_record_is_final_accounting_ONLY': True,
        'skip_visibility_uses_only_original_durable_prefix_snapshots': True,
        'inference_mode': 'retrospective_original_raw_clock_and_retention_availability',
        'live_consumer_delivery_or_admission_latency_measured': False,
        'new_quality_policy_not_old_V4_semantics': True,
        'source_evidence_or_GT_or_training_minima_rewritten': False, 'formal_capture_authorized': False}
    return VerifiedAPISourceOpportunityQualityV4g(record, batch, _authority=_TOKEN)
