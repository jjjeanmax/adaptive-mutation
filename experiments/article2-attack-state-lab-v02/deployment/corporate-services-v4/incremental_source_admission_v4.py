"""Retrospective provider-owned bounded snapshot cache and admission sessions.

This is a NEW authority, not a substitute for an original V3 capability. Frozen
V3 validation bodies below retain every manifest/clock/first-receipt check.
Only successfully validated immutable leaf snapshots may be reused. No cache
serialization/resume, online admission, source collection or V4 adapter exists.
"""
from __future__ import annotations

import base64
from collections import OrderedDict, defaultdict
import hashlib
import json
from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
DEPLOY = HERE.parent
sys.path[:0] = [str(DEPLOY / 'corporate-services-v3'), str(DEPLOY / 'native-state-sensor-v3')]
import api_capture_admission_v3 as _api
import evidence_v3 as _native

_OWN_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_API_ADMISSION_KIND = 'incremental_retrospective_API_proof_complete_event_v4'
_NATIVE_ADMISSION_KIND = 'incremental_retrospective_native_proof_complete_event_v4'
MAX_CACHE_BYTES = 64 * 1024 * 1024
MAX_CACHE_ENTRIES = 64
MAX_CALLBACKS = 4096
MAX_CALLBACK_METADATA_BYTES = 64 * 1024 * 1024
# Filled by the source-only generator from exact frozen C source bytes.
PINNED_VALIDATION_SOURCES = {'corporate-services-v3/api_capture_admission_v3.py': 'b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72', 'native-state-sensor-v3/evidence_v3.py': '68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286', 'native-state-sensor-v3/capture_v3.py': 'cb50871d867df26afe638bed5ab73c491d670ecedfddbe9cc76b02e0cdf1e06c', 'native-state-sensor-v3/contract_v3.py': 'b7d6a0d11dafca33454d0fae85b56a0c288d4c7b64199bdbd8bdf2e82650194a', 'native-state-sensor-v3/native_audit_index_v3b.py': '45c2ea7bb8cc3e552f8089da7ab1a1c66d4a1401d43af99f261e3106d2cdcb99', 'native-state-sensor-v3/native_client_v3.py': '46403ccf7c4578d9c337347c34f2b74a378ede1e947dc56042e086db02b1c0ac', 'native-state-sensor-v3/native_service_v3.py': 'b825ee8d49900175cdc6415285e03120c151a41bc03643784164f9f5edb42ce1', 'native-state-sensor-v3/producer_v3.py': '778d3bc5c22e27bde2f804ca34e7f5e17e76f8fe88bae8a0f9e4f0af939b2eb7', 'native-state-sensor-v3/lab02-data-agent-v3.service': '2c8cc1ee122d8873ca6b13099c77a4e674579d6a03710479861195bca915ab35', 'native-state-sensor-v3/lab02-native-capture-v3.service': '1eb26a629a6ca6dc34894a2fec2d33c7f522e2aa90551fb0b9dff511295d05d0', 'corporate-services-v3/request_response_correlation_v3.py': '3b02c3efaddd52a7a986585b796300d1044d1cd7fa11ee823a8949f802c43c93', 'corporate-services-v3/corporate_api_v3.py': 'b19033b07c4a571dd63db48aa3eda6c601bd60b2a65b12b9baf4b38b6b7a747b', 'corporate-services-v3/lab02-api-v3.service': '7bff256dc7b5a867e5fe587f608bf766698e339a4fcbd2d39eb6a333728c4ad6', 'corporate-services-v2/corporate_api_v2.py': '844737a1d38255915dfc436a8ae8a4bb48d5f4cfeddfd120e0c55f7a46e7d14e', 'corporate-services-v2/api_contract.py': 'f488585fff83aafe53d2a38476d6dbd44a8a201b8a8f001b5324a1e1bd4428f8', 'corporate-services/corporate_api.py': 'f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca', '../authz_context.py': 'd75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a'}
KERNEL_PROOF_CONTRACT = _native.KERNEL_PROOF_CONTRACT
c, p, capture = _native.c, _native.p, _native.capture


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _require(value, reason):
    if not value:
        raise ValueError(reason)


def _source_check():
    _require(_sha(Path(__file__).read_bytes()) == _MODULE_SHA, 'incremental_provider_source_changed')
    _require(Path(_api.__file__).resolve() == DEPLOY / 'corporate-services-v3/api_capture_admission_v3.py' and
             Path(_native.__file__).resolve() == DEPLOY / 'native-state-sensor-v3/evidence_v3.py',
             'incremental_original_provider_import_shadowed')
    for relative, digest in PINNED_VALIDATION_SOURCES.items():
        _require(_sha((DEPLOY / relative).read_bytes()) == digest,
                 'incremental_validation_source_pin_changed:' + relative)


class _OwnedProtected:
    __slots__ = ('_raw', '_digest', '_authority')
    def __init__(self, record, *, _token=None):
        _require(_token is _OWN_TOKEN, 'new_incremental_provider_factory_required')
        raw = _canonical(record)
        object.__setattr__(self, '_raw', raw)
        object.__setattr__(self, '_digest', _sha(raw))
        object.__setattr__(self, '_authority', _OWN_TOKEN)
    def __setattr__(self, name, value):
        raise AttributeError('immutable incremental provider capability')
    def authorized_record(self):
        _require(self._authority is _OWN_TOKEN and _sha(self._raw) == self._digest and
                 _sha(Path(__file__).read_bytes()) == _MODULE_SHA,
                 'incremental_provider_capability_or_implementation_changed')
        return json.loads(self._raw)


class IncrementalVerifiedAPIPrefixV4(_OwnedProtected):
    pass


class IncrementalVerifiedNativePrefixV4(_OwnedProtected):
    pass


class IncrementalAdmittedAPIEventV4(_OwnedProtected):
    pass


class IncrementalAdmittedNativeEventV4(_OwnedProtected):
    pass


def _freeze(value):
    """Internal-only tagged data. Every container is tagged, so no collisions."""
    if type(value) is bytes:
        return ['bytes', base64.b64encode(value).decode('ascii')]
    if type(value) is dict:
        return ['dict', [[key, _freeze(v)] for key, v in sorted(value.items())]]
    if type(value) is list:
        return ['list', [_freeze(v) for v in value]]
    if type(value) is tuple:
        return ['tuple', [_freeze(v) for v in value]]
    _require(value is None or type(value) in (bool, int, float, str),
             'validated_internal_snapshot_contains_unexpected_object')
    return ['scalar', value]


def _thaw(value):
    kind, data = value
    if kind == 'bytes':
        return base64.b64decode(data, validate=True)
    if kind == 'dict':
        return {key: _thaw(v) for key, v in data}
    if kind in ('list', 'tuple'):
        values = [_thaw(v) for v in data]
        return values if kind == 'list' else tuple(values)
    _require(kind == 'scalar', 'sealed_internal_snapshot_tag_changed')
    return data


def _within_cache_budget(value, maximum):
    # A conservative serialized-payload estimate avoids encoding an oversized
    # validated snapshot merely to discover it cannot be retained. Validator
    # working allocations retain their ORIGINAL source limits, separately.
    remaining = maximum
    stack = [value]
    while stack:
        v = stack.pop()
        if type(v) is dict:
            remaining -= 32 + sum(len(str(k).encode('utf-8')) + 32 for k in v)
            stack.extend(v.values())
        elif type(v) in (list, tuple):
            remaining -= 32 + len(v) * 16
            stack.extend(v)
        elif type(v) in (bytes, str):
            remaining -= len(v) * 6 + 32  # covers base64 and JSON escaping
        else:
            remaining -= 64
        if remaining < 0:
            return False
    return True


class _NativeSnapshotSeal:
    """Only the NEW provider seals an original validator's private result.

    Registry remains the original verifier-created object; it is never decoded
    from the internal cache data. Callers cannot supply or restore this seal.
    """
    __slots__ = ('raw', 'digest', 'registry', 'authority')
    def __init__(self, validated, cache_key, *, _token=None):
        _require(_token is _OWN_TOKEN, 'provider_owned_validated_native_snapshot_required')
        values = dict(validated)
        registry = values.pop('registry')
        raw = _canonical({'key': list(cache_key), 'state': _freeze(values)})
        object.__setattr__(self, 'raw', raw)
        object.__setattr__(self, 'digest', _sha(raw))
        object.__setattr__(self, 'registry', registry)
        object.__setattr__(self, 'authority', _OWN_TOKEN)
    def __setattr__(self, name, value):
        raise AttributeError('immutable provider-owned native snapshot cache')
    def value(self, cache_key):
        _require(self.authority is _OWN_TOKEN and _sha(self.raw) == self.digest,
                 'internal_native_snapshot_cache_changed')
        sealed = json.loads(self.raw)
        _require(sealed['key'] == list(cache_key), 'native_cached_snapshot_input_binding_changed')
        values = _thaw(sealed['state'])
        values['registry'] = self.registry
        return values


class _EpochCache:
    def __init__(self, enrollment, family, maximum):
        _require(type(maximum) is int and 0 <= maximum <= MAX_CACHE_BYTES,
                 'bounded_incremental_cache_payload_required')
        expected = _api.APIAdmissionEnrollmentV3 if family == 'api' else _native.NativeV3Enrollment
        _require(family in ('api', 'native_delegated') and type(enrollment) is expected,
                 'cache_requires_genuine_family_enrollment')
        self.enrollment, self.family = enrollment, family
        self.profile_sha = enrollment.authorized_record()['profile_sha256']
        config_name = 'api_capture_admission_v3' if family == 'api' else 'native_delegated_admission_v3'
        self.config_sha = _sha(_canonical(enrollment.authorized_record()['profile'][config_name]))
        self.maximum = maximum
        self._entries, self.bytes = OrderedDict(), 0
        self.hits = self.misses = self.evictions = self.uncached = 0
    def _get(self, key):
        value = self._entries.get(key)
        if value is None:
            self.misses += 1
            return None
        self._entries.move_to_end(key)
        self.hits += 1
        return value[0]
    def _put(self, key, value, size):
        if size > self.maximum or self.maximum == 0:
            self.uncached += 1
            return
        while self._entries and (self.bytes + size > self.maximum or len(self._entries) >= MAX_CACHE_ENTRIES):
            _, (_, old_size) = self._entries.popitem(last=False)
            self.bytes -= old_size
            self.evictions += 1
        self._entries[key] = (value, size)
        self.bytes += size
    def api_snapshot(self, capture_raw, clock_raw, receipt_raw, clock_receipt_raw, enrollment,
                     *, expected_input_inventory_sha256):
        _require(self.family == 'api' and enrollment is self.enrollment,
                 'cache_cannot_cross_enrollment_or_family')
        key = ('api', self.profile_sha, *map(_sha, (capture_raw, clock_raw, receipt_raw, clock_receipt_raw)),
               expected_input_inventory_sha256)
        value = self._get(key)
        if value is None:
            value = _api.verify_api_capture_v3(capture_raw, clock_raw, receipt_raw, clock_receipt_raw, enrollment,
                expected_input_inventory_sha256=expected_input_inventory_sha256)
            _require(type(value) is _api.VerifiedAPICaptureDiagnosticV3,
                     'original_genuine_API_diagnostic_factory_required')
            self._put(key, value, len(_canonical(value.authorized_record())))
        else:
            _require(type(value) is _api.VerifiedAPICaptureDiagnosticV3,
                     'cache_cannot_restore_API_JSON_as_capability')
            record = value.authorized_record()
            _require(record['profile_sha256'] == self.profile_sha and
                     record['input_inventory_sha256'] == expected_input_inventory_sha256 and
                     record['capture_sha256'] == _sha(capture_raw) and record['receipt_sha256'] == _sha(receipt_raw) and
                     record['clock_sha256'] == _sha(clock_raw) and record['clock_receipt_sha256'] == _sha(clock_receipt_raw),
                     'genuine_cached_API_diagnostic_input_binding_changed')
        return value
    def native_snapshot(self, raw, receipt, config, asset):
        _require(self.family == 'native_delegated' and _sha(_canonical(config)) == self.config_sha,
                 'cache_cannot_cross_native_profile_or_source_epoch')
        key = ('native_delegated', self.profile_sha, asset, _sha(raw), _sha(receipt))
        value = self._get(key)
        if value is not None:
            _require(type(value) is _NativeSnapshotSeal, 'provider_owned_native_cache_seal_required')
            return value.value(key)
        validated = _native._snapshot(raw, receipt, config, asset)
        payload = {key: value for key, value in validated.items() if key != 'registry'}
        if self.maximum and _within_cache_budget(payload, self.maximum):
            seal = _NativeSnapshotSeal(validated, key, _token=_OWN_TOKEN)
            self._put(key, seal, len(seal.raw))
        else:
            self.uncached += 1
        return validated
    def statistics(self):
        return {'hits': self.hits, 'misses': self.misses, 'evictions': self.evictions,
                'oversized_or_disabled_not_retained': self.uncached,
                'retained_payload_bytes': self.bytes, 'maximum_payload_bytes': self.maximum,
                'retained_entries': len(self._entries), 'maximum_entries': MAX_CACHE_ENTRIES,
                'bound_is_serialized_payload_not_total_validator_working_RAM': True}


class ReplayAdmissionCallbackV4(_OwnedProtected):
    __slots__ = ('_prefix', '_admissions')
    def __init__(self, record, prefix, admissions, *, _token=None):
        super().__init__(record, _token=_token)
        object.__setattr__(self, '_prefix', prefix)
        object.__setattr__(self, '_admissions', tuple(admissions))
    def prefix(self):
        self.authorized_record()
        return self._prefix
    def admissions(self):
        self.authorized_record()
        return self._admissions


class _ReplayAdmissionSession:
    """Single-consumer, one genuine enrollment and one source epoch only.

    Cache eviction never removes the observer's earliest-receipt/prefix/seen
    state. Missing clocks and native kernel/TLS prerequisites are re-evaluated
    by the unchanged validation algorithms at every next callback. The cache
    does not store negative verdicts or trusted objects supplied by a caller.
    """
    FAMILY = None
    def __init__(self, enrollment, *, cache_bytes=MAX_CACHE_BYTES, mode='offline_replay'):
        _require(mode == 'offline_replay', 'incremental_live_requires_new_durable_activation_and_runtime_adapter')
        expected = _api.APIAdmissionEnrollmentV3 if self.FAMILY == 'api' else _native.NativeV3Enrollment
        _require(type(enrollment) is expected, 'genuine_original_enrollment_capability_required')
        _source_check()
        self._enrollment = enrollment
        self._cache = _EpochCache(enrollment, self.FAMILY, cache_bytes)
        self._observer = _APIAsOfV4(enrollment) if self.FAMILY == 'api' else _NativeAsOfV4(enrollment)
        self._callback_watermark = self._observer._watermark
        self._halted, self._callback_metadata, self._callback_metadata_bytes = False, [], 0
        _source_check()
    def callback(self, files, clock_pairs, *, expected_input_inventory_sha256, admitted_at_epoch):
        """Return this provider's sealed outcome, never an old V3 lookalike.

        admitted_at_epoch remains an explicit COUNTERFACTUAL logical cutoff.
        Host CPU/write time is provenance only and is never substituted for it.
        No socket, reader, file collector, checkpoint resume or model is called.
        """
        _require(not self._halted, 'incremental_source_session_halted_after_refusal')
        _require(len(self._callback_metadata) < MAX_CALLBACKS, 'bounded_incremental_callback_count_required')
        started_wall, started_mono = time.time_ns(), time.monotonic_ns()
        before = self._cache.statistics()
        prefix, admissions = None, ()
        status, error = 'refused', None
        try:
            # Pending clock callbacks also consume logical time. The inner
            # observer only sees verified prefixes, so this outer watermark
            # must forbid a later completion from going behind a pending one.
            now = _api.epoch(admitted_at_epoch)
            _require(now >= self._callback_watermark, 'incremental_callback_reference_clock_regression')
            self._callback_watermark = now
            _source_check()
            # Freeze containers, not payload bytes. A caller cannot replace a
            # file/pair reference halfway through trusted validation.
            if isinstance(files, dict):
                files = dict(files)
            def frozen_pairs(pairs):
                return tuple(tuple(pair) if isinstance(pair, (tuple, list)) else pair for pair in pairs)
            if self.FAMILY == 'api' and isinstance(clock_pairs, (tuple, list)):
                clock_pairs = frozen_pairs(clock_pairs)
            elif self.FAMILY == 'native_delegated' and isinstance(clock_pairs, dict):
                clock_pairs = {asset: frozen_pairs(pairs) if isinstance(pairs, (tuple, list)) else pairs
                               for asset, pairs in clock_pairs.items()}
            # This is the original replay's conservative all-artifact cutoff,
            # including clocks not selected by the final event proof. Outer
            # H/I retention floors remain the caller's reserved-cutoff duty.
            receipts = [_api.strict(raw) for name, raw in files.items()
                        if re.fullmatch(r'receipt-[0-9]{5}\.json', name)]
            pairs_for_cutoff = clock_pairs if self.FAMILY == 'api' else [
                pair for pairs in clock_pairs.values() for pair in pairs]
            receipts.extend(_api.strict(pair[1]) for pair in pairs_for_cutoff)
            _require(receipts and all(_api.epoch(v['reference_received_epoch']) <=
                                     _api.epoch(admitted_at_epoch) for v in receipts),
                     'future_acquisition_in_counterfactual_callback')
            if self.FAMILY == 'api':
                _api.need(isinstance(clock_pairs, (list, tuple)), 'original_API_clock_pair_sequence_required')
                if not clock_pairs:
                    raise _api.AdmissionError('no_acquired_covering_api_clock_capsule')
                primary, extra = clock_pairs[0], clock_pairs[1:]
                _api.need(isinstance(primary, (list, tuple)) and len(primary) == 2,
                          'original_API_clock_pair_required')
                prefix = _verify_api_series(files, *primary, self._enrollment,
                    expected_input_inventory_sha256=expected_input_inventory_sha256,
                    additional_clock_pairs=extra, _cache=self._cache)
            else:
                prefix = _verify_native_series(files, clock_pairs, self._enrollment,
                    expected_input_inventory_sha256=expected_input_inventory_sha256, _cache=self._cache)
            admissions = self._observer.ingest(prefix, admitted_at_epoch=admitted_at_epoch)
            # The trusted validation boundary is explicitly checked on BOTH
            # sides; cached parsed data cannot hide a changed dependency.
            _source_check()
            status = 'verified'
        except Exception as exc:
            error = {'error_type': type(exc).__name__, 'reason': str(exc)}
            pending_clock = self.FAMILY == 'api' and str(exc) in (
                'no_acquired_covering_api_clock_capsule', 'api_prefix_lacks_acquired_covering_clock_capsule')
            status = 'pending' if pending_clock else 'refused'
            self._halted = not pending_clock
            prefix, admissions = None, ()
            try:
                _source_check()
            except Exception as changed:
                self._halted, status = True, 'refused'
                error = {'error_type': type(changed).__name__, 'reason': str(changed)}
        finished_mono, finished_wall = time.monotonic_ns(), time.time_ns()
        result = ReplayAdmissionCallbackV4({'schema_version': 4,
            'kind': 'provider_owned_incremental_retrospective_callback_v4', 'status': status,
            'source_family': self.FAMILY, 'profile_sha256': self._cache.profile_sha,
            'logical_admitted_at_epoch': admitted_at_epoch, 'error': error,
            'admitted_event_count': len(admissions), 'provider_module_sha256': _MODULE_SHA,
            'original_validation_sources_sha256': dict(PINNED_VALIDATION_SOURCES),
            'host_processing': {'started_wall_ns': started_wall, 'finished_wall_ns': finished_wall,
                'started_monotonic_ns': started_mono, 'finished_monotonic_ns': finished_mono,
                'elapsed_ns': finished_mono - started_mono, 'mapped_to_experiment_reference_clock': False},
            'cache_before': before, 'cache_after': self._cache.statistics(),
            'no_caller_serialized_authority_accepted': True,
            'old_V3_type_or_token_reused_for_new_mint': False,
            'existing_V3_scheduler_or_V4_runtime_accepts_this_new_type': False},
            prefix, admissions, _token=_OWN_TOKEN)
        _require(self._callback_metadata_bytes + len(result._raw) <= MAX_CALLBACK_METADATA_BYTES,
                 'bounded_incremental_callback_metadata_required')
        # Do not retain every cumulative prefix capability in the session.
        # The caller receives this one outcome; history is metadata only.
        self._callback_metadata.append(result._raw)
        self._callback_metadata_bytes += len(result._raw)
        return result
    def callbacks(self):
        """Diagnostic copies only, never reloadable source capabilities."""
        return tuple(json.loads(raw) for raw in self._callback_metadata)
    def statistics(self):
        return self._cache.statistics()


class APIReplayAdmissionSession(_ReplayAdmissionSession):
    FAMILY = 'api'


class NativeReplayAdmissionSession(_ReplayAdmissionSession):
    FAMILY = 'native_delegated'


# SOURCE-PINNED EQUIVALENT FACTORY/OBSERVER BODIES ARE APPENDED BY GENERATOR.


def _verify_api_series(files, clock_raw, clock_receipt_raw, enrollment, *, expected_input_inventory_sha256, additional_clock_pairs=(), _cache=None):
    """Recover earliest raw acquisition from the protected complete poll series.

    Clock/context completion may be later than several raw polls. Replaying the
    latest prefix alone would retime those rows; this boundary replays every
    contiguous acquisition and keeps each row's earliest raw receipt. The
    externally reserved series inventory, not a supplied 'first' flag, enrolls
    this collector epoch. Raw and proof completion remain separate.
    """
    _api.need(type(enrollment) is _api.APIAdmissionEnrollmentV3, 'protected_api_enrollment_required')
    _require(type(_cache) is _EpochCache and _cache.family == 'api' and _cache.enrollment is enrollment,
             'provider_owned_API_cache_required_no_caller_validator')
    _source_check()
    enrolled = enrollment.authorized_record()
    config = enrolled['profile']['api_capture_admission_v3']
    _api.need(isinstance(files, dict) and all((isinstance(name, str) and isinstance(raw, bytes) for name, raw in files.items())) and all((len(raw) <= 12 * 1024 * 1024 for raw in files.values())) and (sum(map(len, files.values())) <= 128 * 1024 * 1024) and isinstance(clock_raw, bytes) and isinstance(clock_receipt_raw, bytes) and (0 < len(clock_raw) <= 65536) and (0 < len(clock_receipt_raw) <= 65536), 'bounded_original_api_acquisition_series_required')
    inventory = {name: _api.sha(raw) for name, raw in files.items()}
    _api.need(not set(inventory) & {'clock.json', 'clock-receipt.json'}, 'reserved_api_source_artifact_name')
    inventory.update({'clock.json': _api.sha(clock_raw), 'clock-receipt.json': _api.sha(clock_receipt_raw)})
    _api.need(isinstance(additional_clock_pairs, (list, tuple)) and len(additional_clock_pairs) <= 149, 'bounded_independent_api_clock_series_required')
    clock_pairs = [(clock_raw, clock_receipt_raw)]
    for ordinal, pair in enumerate(additional_clock_pairs, 1):
        _api.need(isinstance(pair, (list, tuple)) and len(pair) == 2 and all((isinstance(raw, bytes) and 0 < len(raw) <= 65536 for raw in pair)), 'bounded_independent_api_clock_series_required')
        names = ('clock-extra-%04d.json' % ordinal, 'clock-receipt-extra-%04d.json' % ordinal)
        _api.need(not set(names) & set(inventory), 'reserved_api_source_artifact_name')
        inventory.update({name: _api.sha(raw) for name, raw in zip(names, pair)})
        clock_pairs.append(tuple(pair))
    _api.need(isinstance(expected_input_inventory_sha256, str) and _api._SHA.fullmatch(expected_input_inventory_sha256) and (_api.sha(_api.canonical(inventory)) == expected_input_inventory_sha256), 'protected_api_input_inventory_pin_mismatch')
    _api.need(len({_api.sha(pair[0]) for pair in clock_pairs}) == len(clock_pairs), 'repeated_api_clock_capsule')
    clocks = [(raw, receipt, _api._clock(raw, receipt, config)) for raw, receipt in clock_pairs]
    clocks.sort(key=lambda item: (item[2]['available_epoch'], _api.sha(item[0])))
    _api.need('acquisition-series.json' in files and 'profile.json' in files, 'protected_api_acquisition_series_missing')
    _api.need(files['profile.json'] == _api.canonical(enrolled['profile']) + b'\n', 'api_series_profile_differs')
    manifest = _api.strict(files['acquisition-series.json'])
    _api.closed(manifest, {'schema_version', 'kind', 'profile_sha256', 'entries'})
    _api.need(type(manifest['schema_version']) is int and manifest['schema_version'] == 3 and (manifest['kind'] == 'durable_root_api_v3_acquisition_series') and (manifest['profile_sha256'] == enrolled['profile_sha256']) and isinstance(manifest['entries'], list) and (1 <= len(manifest['entries']) <= 4096), 'new_api_acquisition_series_enrollment_required')
    expected_names = {'acquisition-series.json', 'profile.json'}
    previous_entry = None
    previous_batch = None
    first_events = {}
    first_order = []
    last_receipt = None
    for sequence, entry in enumerate(manifest['entries'], 1):
        _api.closed(entry, {'sequence', 'previous_sha256', 'capture', 'receipt', 'capture_sha256', 'receipt_sha256'})
        capture_name, receipt_name, entry_name = ('capture-%05d.json' % sequence, 'receipt-%05d.json' % sequence, 'entry-%05d.json' % sequence)
        expected_names.update((capture_name, receipt_name, entry_name))
        _api.need(type(entry['sequence']) is int and entry['sequence'] == sequence and (entry['previous_sha256'] == (_api.sha(_api.canonical(previous_entry)) if previous_entry else None)) and (entry['capture'] == capture_name) and (entry['receipt'] == receipt_name) and ({capture_name, receipt_name, entry_name} <= set(files)), 'api_series_missing_or_reordered_poll')
        _api.need(files[entry_name] == _api.canonical(entry) + b'\n' and entry['capture_sha256'] == _api.sha(files[capture_name]) and (entry['receipt_sha256'] == _api.sha(files[receipt_name])), 'api_series_original_poll_pin_differs')
        candidate = _api.strict(files[capture_name])
        read_start, read_end = (candidate['source_read_before_epoch_ns'] / 1000000000.0, candidate['source_read_after_epoch_ns'] / 1000000000.0)
        raw_prefix = base64.b64decode(candidate['files_base64']['requests-v3.jsonl'], validate=True)
        raw_starts = [_api.epoch(_api.strict(line)['api_record_v2']['access']['time']) for line in raw_prefix.splitlines()]
        scope_start = min([read_start, *raw_starts])
        selected = next((item for item in clocks if item[2]['start'] <= scope_start <= read_end <= item[2]['end']), None)
        _api.need(selected is not None, 'api_prefix_lacks_acquired_covering_clock_capsule')
        selected_raw, selected_receipt, _ = selected
        local_inventory = {'capture.json': _api.sha(files[capture_name]), 'clock.json': _api.sha(selected_raw), 'receipt.json': _api.sha(files[receipt_name]), 'clock-receipt.json': _api.sha(selected_receipt)}
        batch = _cache.api_snapshot(files[capture_name], selected_raw, files[receipt_name], selected_receipt, enrollment, expected_input_inventory_sha256=_api.sha(_api.canonical(local_inventory))).authorized_record()
        receipt = _api.strict(files[receipt_name])
        if last_receipt is not None:
            _api.need(_api.epoch(receipt['reference_before_epoch']) >= last_receipt, 'api_raw_acquisition_series_clock_regression')
        last_receipt = _api.epoch(receipt['reference_received_epoch'])
        if previous_batch is not None:
            _api.need(batch['binding'] == previous_batch['binding'] and batch['source_epoch'] == previous_batch['source_epoch'] and (len(batch['prefix_record_hashes']) >= len(previous_batch['prefix_record_hashes'])) and (batch['prefix_record_hashes'][:len(previous_batch['prefix_record_hashes'])] == previous_batch['prefix_record_hashes']), 'api_series_source_epoch_or_prefix_changed')
        for event in batch['events']:
            event_id = event['fact']['event_id']
            if event_id not in first_events:
                first_events[event_id] = event
                first_order.append(event_id)
        previous_entry, previous_batch = (entry, batch)
    _api.need(set(files) == expected_names, 'api_acquisition_series_inventory_differs')
    result = previous_batch
    result['kind'] = 'verified_root_api_v3_prefix_batch'
    result['events'] = [first_events[event_id] for event_id in first_order]
    result['input_inventory_sha256'] = expected_input_inventory_sha256
    result['raw_acquisition_series_sha256'] = _api.sha(files['acquisition-series.json'])
    result['raw_acquisition_count'] = len(manifest['entries'])
    _source_check()
    return IncrementalVerifiedAPIPrefixV4(result, _token=_OWN_TOKEN)

def _verify_native_series(files, clock_pairs, enrollment, *, expected_input_inventory_sha256, _cache=None):
    """Only the full contiguous durable poll series mints an admissible batch.

    Every original complete audit line keeps its earliest acquired receipt.
    Only exact required positive subsets are used; no whole-group closure is
    claimed and ordinary auditd disk logs need not contain EOE records.
    Missing kernel/TLS/clock prerequisites stay pending. Later proof completion
    cannot change occurrence time or rewrite a previously admitted event.
    """
    _native.need(type(enrollment) is _native.NativeV3Enrollment, 'protected_native_v3_enrollment_required')
    _require(type(_cache) is _EpochCache and _cache.family == 'native_delegated' and _cache.enrollment is enrollment,
             'provider_owned_native_cache_required_no_caller_validator')
    _source_check()
    enrolled = enrollment.authorized_record()
    config = enrolled['profile']['native_delegated_admission_v3']
    _native.need(isinstance(files, dict) and all((isinstance(k, str) and isinstance(v, bytes) for k, v in files.items())) and all((len(v) <= capture.MAX_REPLY for v in files.values())) and (sum(map(len, files.values())) <= 128 * 1024 * 1024), 'bounded_native_v3_acquisition_series_required')
    _native.need(isinstance(clock_pairs, dict) and set(clock_pairs) <= set(config['sources']), 'separate_asset_clock_series_required')
    inventory = {name: c.sha(raw) for name, raw in files.items()}
    clocks = {}
    for asset, pairs in clock_pairs.items():
        _native.need(isinstance(pairs, (list, tuple)) and 1 <= len(pairs) <= 32, 'bounded_native_v3_clock_series_required')
        parsed = []
        seen = set()
        for index, pair in enumerate(pairs):
            _native.need(isinstance(pair, (tuple, list)) and len(pair) == 2 and all((isinstance(raw, bytes) and 0 < len(raw) <= 65536 for raw in pair)), 'original_native_v3_clock_bytes_required')
            names = (f'clock-{asset}-{index:03}.json', f'clock-receipt-{asset}-{index:03}.json')
            _native.need(not set(names) & set(inventory), 'reserved_native_v3_clock_artifact_name')
            for name, raw in zip(names, pair):
                inventory[name] = c.sha(raw)
            _native.need(c.sha(pair[0]) not in seen, 'repeated_native_v3_clock_capsule')
            seen.add(c.sha(pair[0]))
            parsed.append(_native.clock_capsule(*pair, config, asset, config['sources'][asset]['boot_id']))
        clocks[asset] = sorted(parsed, key=lambda item: (item['available'], item['sha256']))
    _native.digest(expected_input_inventory_sha256)
    _native.need(c.sha(c.canonical(inventory)) == expected_input_inventory_sha256, 'protected_native_v3_input_inventory_pin_mismatch')
    _native.need(files.get('profile.json') == c.canonical(enrolled['profile']) + b'\n' and 'acquisition-series.json' in files, 'complete_protected_native_v3_series_required')
    manifest = c.strict_json(files['acquisition-series.json'])
    _native.closed(manifest, {'schema_version', 'kind', 'profile_sha256', 'entries'})
    _native.need(type(manifest['schema_version']) is int and manifest['schema_version'] == 3 and (manifest['kind'] == capture.SERIES_KIND) and (manifest['profile_sha256'] == enrolled['profile_sha256']) and isinstance(manifest['entries'], list) and (1 <= len(manifest['entries']) <= 4096), 'new_native_v3_complete_series_required')
    names = {'profile.json', 'acquisition-series.json'}
    previous = None
    states = {}
    first_rows = {}
    first_audit_records = {}
    last_receipt = None
    prefix_hashes = {}
    pending = []
    artifact_received = []
    for sequence, entry in enumerate(manifest['entries'], 1):
        _native.closed(entry, {'sequence', 'asset_id', 'previous_sha256', 'capture', 'receipt', 'capture_sha256', 'receipt_sha256'})
        asset = entry['asset_id']
        _native.need(asset in config['sources'], 'native_v3_source_not_enrolled')
        expected_capture, expected_receipt, entry_name = ('capture-%05d.json' % sequence, 'receipt-%05d.json' % sequence, 'entry-%05d.json' % sequence)
        _native.need(type(entry['sequence']) is int and entry['sequence'] == sequence and (entry['previous_sha256'] == (c.sha(c.canonical(previous)) if previous else None)) and (entry['capture'] == expected_capture) and (entry['receipt'] == expected_receipt), 'missing_or_reordered_native_v3_acquisition')
        names.update((expected_capture, expected_receipt, entry_name))
        _native.need({expected_capture, expected_receipt, entry_name} <= set(files) and files[entry_name] == c.canonical(entry) + b'\n' and (c.sha(files[expected_capture]) == entry['capture_sha256']) and (c.sha(files[expected_receipt]) == entry['receipt_sha256']), 'original_native_v3_poll_bytes_required')
        state = _cache.native_snapshot(files[expected_capture], files[expected_receipt], config, asset)
        value = state['snapshot']
        receipt = c.strict_json(files[expected_receipt])
        _native.need(last_receipt is None or state['received'] >= last_receipt, 'native_v3_acquisition_reference_clock_regression')
        last_receipt = state['received']
        artifact_received.append(last_receipt)
        row_hashes = [c.sha(c.canonical(detail['row'])) for detail in state['rows']]
        if asset in states:
            prior = states[asset]
            _native.need(value['listener_binding'] == prior['snapshot']['listener_binding'] and value['custody'] == prior['snapshot']['custody'] and state['files']['audit.log'].startswith(prior['files']['audit.log']) and (row_hashes[:len(prefix_hashes[asset])] == prefix_hashes[asset]), 'native_v3_process_context_or_prefix_changed')
        prefix_hashes[asset] = row_hashes
        for detail in state['rows']:
            key = (asset, detail['row']['__CURSOR'])
            if key not in first_rows:
                first_rows[key] = detail
        for record in state['audit_records']:
            key = (asset, record['absolute_start'])
            if key not in first_audit_records:
                first_audit_records[key] = {'raw_receipt_epoch': state['received'], 'sha256': record['raw_sha256'], 'capture_sha256': c.sha(files[expected_capture]), 'receipt_sha256': c.sha(files[expected_receipt]), 'absolute_end': record['absolute_end']}
            else:
                _native.need(first_audit_records[key]['sha256'] == record['raw_sha256'] and first_audit_records[key]['absolute_end'] == record['absolute_end'], 'native_v3a_original_kernel_line_changed')
        states[asset] = state
        previous = entry
    _native.need(set(files) == names, 'native_v3_series_inventory_differs')
    _native.need(sum((len(state['rows']) for state in states.values())) <= config['max_events'], 'native_v3_source_inventory_capacity')
    auths = {}
    opens = {}
    by_session = defaultdict(list)
    details = {}
    proofs = {}
    selected_clocks = {}
    for asset, state in states.items():
        for current in state['rows']:
            detail = first_rows[asset, current['row']['__CURSOR']]
            native = detail['native']
            key = (asset, native['boot_id'], native['process_ref'], native['session_id'])
            by_session[key].append(detail)
            details[asset, detail['row']['__CURSOR']] = detail
            if native['operation'] == 'authentication' and native['result'] == 'success':
                _native.need(key not in auths, 'duplicate_native_v3_actual_authentication')
                _native.need(native.get('tls_version') in {'TLSv1.2', 'TLSv1.3'} and any((item['ip'] == native['socket']['client'][0] and item['certificate_sha256'] == native['peer_certificate_sha256'] for item in state['transport']['allowed_peers'])), 'actual_native_v3_TLS_peer_mapping_required')
                auths[key] = detail
            if native['operation'] == 'session_open' and native['result'] == 'success':
                _native.need(key not in opens and native['auth_session_id'] == native['session_id'] and (native['connection_id'] == c.connection_id(native['socket']['client'], native['socket']['server'])), 'actual_native_v3_single_session_open_required')
                opens[key] = detail
    for key, items in by_session.items():
        asset = key[0]
        state = states[asset]
        auth = auths.get(key)
        peer = auth['native']['peer_certificate_sha256'] if auth else None
        for detail in items:
            native = detail['native']
            envelope = detail['envelope']
            expected_auth = {'method': 'mutual_tls', 'peer_certificate_sha256': peer, 'server_session_id': native['session_id'], 'authentication_record_key': p.auth_key(native, peer) if peer else None}
            target, operation = (asset, p.ACTION_MAP[native['operation']])
            observation = {'asset_id': target, 'operation': operation, 'server_epoch': native['occurred_epoch']}
            assessment = p.authz_module().assess_context(state['registry'], peer_certificate_sha256=peer, **observation)
            _native.need(envelope['authenticator'] == expected_auth and envelope['operation_observation'] == observation and (envelope['producer_assessment'] == assessment.to_dict()) and (envelope['registry_reference'] == p.registry_reference(state['registry'])), 'native_v3_TLS_or_signed_context_claim_mismatch')
            if native['operation'] != 'remote_connection':
                _native.need(envelope['selected_outgoing_certificate_sha256'] is None, 'unexpected_native_v3_outgoing_credential_claim')
            if native['result'] != 'success':
                continue
            _native.need(auth is not None and auth['native']['socket'] == native['socket'] and (0 <= native['occurred_epoch'] - auth['native']['occurred_epoch'] <= c.SESSION_SECONDS + 1), 'native_v3_own_session_authentication_required')
            row_key = (asset, detail['row']['__CURSOR'])
            scope_start = min(native['occurred_epoch'], int(detail['row']['__REALTIME_TIMESTAMP']) / 1000000.0, detail['capture_raw_start_epoch'])
            scope_end = max(native['occurred_epoch'], int(detail['row']['__REALTIME_TIMESTAMP']) / 1000000.0, detail['capture_raw_end_epoch'])
            clock = next((item for item in clocks.get(asset, []) if item['start'] <= scope_start <= scope_end <= item['end']), None)
            if clock is None:
                pending.append({'asset_id': asset, 'cursor': detail['row']['__CURSOR'], 'reason': 'independent_clock_not_available'})
                continue
            _native.need(config['run_origin_epoch'] <= detail['capture_raw_start_epoch'] + clock['offset'] - clock['uncertainty'] and detail['root_reference_before_epoch'] <= detail['capture_raw_read_start_epoch'] + clock['offset'] + clock['uncertainty'] and (detail['capture_raw_end_epoch'] + clock['offset'] - clock['uncertainty'] <= detail['raw_receipt_epoch']), 'native_v3_raw_capture_reference_scope_invalid')
            selected_clocks[row_key] = clock
            try:
                proofs[row_key] = _native._kernel_proofs(detail, state)
            except _native.AdmissionError as exc:
                if not str(exc).startswith('pending_'):
                    raise
                pending.append({'asset_id': asset, 'cursor': detail['row']['__CURSOR'], 'reason': str(exc)})

    def row_key(detail, asset):
        return (asset, detail['row']['__CURSOR'])

    def own_ready(key):
        asset = key[0]
        return auths.get(key) is not None and opens.get(key) is not None and (row_key(auths[key], asset) in proofs) and (row_key(opens[key], asset) in proofs)

    def parent_chain(child_key):
        if child_key[0] != 'INTERNAL' or not own_ready(child_key):
            return None
        child_auth = auths[child_key]
        child_open = opens[child_key]
        child = child_open['native']
        matches = []
        for key, items in by_session.items():
            if key[0] != 'DMZ' or not own_ready(key):
                continue
            for remote in items:
                native = remote['native']
                if native['operation'] != 'remote_connection' or row_key(remote, 'DMZ') not in proofs:
                    continue
                if native['auth_session_id'] != child['session_id'] or native['connection_id'] != child['connection_id'] or native['remote_socket'] != child['socket']:
                    continue
                original_peer = auths[key]['native']['peer_certificate_sha256']
                child_peer = child_auth['native']['peer_certificate_sha256']
                mapping = [item for item in states['DMZ']['context']['outgoing_credentials'] if item['peer_certificate_sha256'] == original_peer]
                _native.need(len(mapping) == 1 and mapping[0]['certificate_sha256'] == child_peer and (remote['envelope']['selected_outgoing_certificate_sha256'] == child_peer), 'native_v3_actual_delegation_certificate_mismatch')
                matches.append((key, [auths[key], opens[key], remote, child_auth, child_open]))
        _native.need(len(matches) <= 1, 'ambiguous_native_v3_actual_parent_chain')
        return matches[0] if matches else None
    chains = {key: parent_chain(key) for key in by_session if key[0] == 'INTERNAL'}
    events = []
    for key, items in by_session.items():
        asset = key[0]
        state = states[asset]
        for detail in items:
            native = detail['native']
            current_key = row_key(detail, asset)
            operation = native['operation']
            if native['result'] != 'success' or current_key not in proofs:
                continue
            if operation in {'authentication', 'response_queued'} and asset != 'INTERNAL':
                continue
            if operation == 'response_queued':
                continue
            if operation != 'authentication' and (not own_ready(key)):
                pending.append({'asset_id': asset, 'cursor': detail['row']['__CURSOR'], 'reason': 'own_actual_session_open_pending'})
                continue
            needed = [(asset, detail), (asset, auths[key])]
            if key in opens:
                needed.append((asset, opens[key]))
            origin_key = key
            origin_status = 'direct_actual_server_session'
            if asset == 'INTERNAL':
                origin_status = 'origin_unresolved_actual_child_transport'
            if operation == 'remote_connection':
                child_keys = [child_key for child_key, value in chains.items() if value and value[0] == key and any((item is detail for item in value[1]))]
                if len(child_keys) != 1:
                    pending.append({'asset_id': asset, 'cursor': detail['row']['__CURSOR'], 'reason': 'actual_child_session_chain_pending'})
                    continue
                needed.extend((('INTERNAL', item) for item in (auths[child_keys[0]], opens[child_keys[0]])))
            refs = []
            availability = []
            valid = True
            for needed_asset, item in needed:
                item_key = row_key(item, needed_asset)
                if item_key not in proofs or item_key not in selected_clocks:
                    valid = False
                    break
                clock = selected_clocks[item_key]
                availability.extend((item['raw_receipt_epoch'], clock['available']))
                refs.append({'asset_id': needed_asset, 'cursor': item['row']['__CURSOR'], 'journal_sha256': item['journal_sha256'], 'capture_sha256': item['capture_sha256'], 'raw_receipt_sha256': item['receipt_sha256'], 'clock_sha256': clock['sha256'], 'clock_receipt_sha256': clock['receipt_sha256']})
                for audit in proofs[item_key]:
                    for record in audit['records']:
                        first = first_audit_records[needed_asset, record['absolute_start']]
                        availability.append(first['raw_receipt_epoch'])
                        refs.append({'asset_id': needed_asset, 'audit_id': audit['id'], 'record_type': record['type'], 'raw_sha256': first['sha256'], 'absolute_byte_start': record['absolute_start'], 'absolute_byte_end': record['absolute_end'], 'raw_receipt_epoch': first['raw_receipt_epoch'], 'capture_sha256': first['capture_sha256'], 'raw_receipt_sha256': first['receipt_sha256']})
            if not valid:
                continue
            clock = selected_clocks[current_key]
            occurred = native['occurred_epoch'] + clock['offset']
            complete = max(availability)
            _native.need(config['run_origin_epoch'] <= occurred - clock['uncertainty'] <= occurred + clock['uncertainty'] <= complete, 'native_v3_occurrence_interval_outside_proof')
            canonical_operation = {'authentication': 'remote_authentication', 'session_open': 'remote_session_open' if asset == 'INTERNAL' else 'session_open', 'fixture_read': 'collection_action'}.get(operation, operation)
            original_peer = auths[key]['native']['peer_certificate_sha256']
            action = {'remote_authentication': 'open_session', 'remote_session_open': 'open_session', 'collection_action': 'read_fixture'}.get(canonical_operation, p.ACTION_MAP[operation])
            assessment = p.authz_module().assess_context(state['registry'], peer_certificate_sha256=original_peer, asset_id=asset, operation=action, server_epoch=native['occurred_epoch'])
            transport_assessment = p.authz_module().assess_context(state['registry'], peer_certificate_sha256=auths[key]['native']['peer_certificate_sha256'], asset_id=asset, operation=p.ACTION_MAP[operation], server_epoch=native['occurred_epoch'])
            event_id = 'native-v3-' + c.sha(c.canonical({'asset': asset, 'boot': native['boot_id'], 'producer': state['context']['producer_id'], 'cursor': detail['row']['__CURSOR']}))
            fact = {'schema_version': 3, 'event_id': event_id, 'sensor_id': asset.lower() + '-native-delegated-v3', 'asset_id': asset, 'source': 'auth' if canonical_operation in {'remote_authentication', 'remote_session_open'} else 'endpoint', 'operation': canonical_operation, 'result': native['result'], 'occurred_epoch': occurred, 'session_id': native['session_id'], 'process_ref': native['process_ref'], 'boot_id': native['boot_id'], 'execution_unit': c.UNIT, 'native_record_id': detail['row']['__CURSOR'], 'source_context': assessment.source_context, 'remote_delivery_proven': False}
            if canonical_operation in {'remote_connection', 'remote_authentication', 'remote_session_open'}:
                channel = native['remote_socket'] if operation == 'remote_connection' else native['socket']
                fact.update(source_asset_id='DMZ', target_asset_id='INTERNAL', connection_id=c.connection_id(channel['client'], channel['server']), auth_session_id=native.get('auth_session_id', native['session_id']))
            if canonical_operation == 'collection_action':
                fact['claim_kind'] = 'collection_only_no_remote_completion'
            origin = {'status': origin_status, 'physical_client_agent_proved': False, 'origin_asset_id': origin_key[0] if asset == 'DMZ' else None, 'origin_boot_id': origin_key[1] if asset == 'DMZ' else None, 'origin_process_ref': origin_key[2] if asset == 'DMZ' else None, 'origin_server_session_id': origin_key[3] if asset == 'DMZ' else None, 'actual_transport_server_session_id': native['session_id'], 'actual_transport_peer_certificate_sha256': auths[key]['native']['peer_certificate_sha256'], 'origin_peer_certificate_sha256': original_peer if asset == 'DMZ' else None}
            events.append({'record_type': 'activity', 'fact': fact, 'transport_assessment': transport_assessment.to_dict(), 'entity': {'asset_id': asset, 'boot_id': native['boot_id'], 'producer_id': state['context']['producer_id'], 'process_ref': native['process_ref'], 'server_session_id': native['session_id']}, 'event_id': event_id, 'occurred_epoch': occurred, 'source_epoch': {'asset_id': asset, 'boot_id': native['boot_id'], 'producer_id': state['context']['producer_id']}, 'origin_attribution': origin, 'occurred_interval_lower_epoch': occurred - clock['uncertainty'], 'occurred_interval_upper_epoch': occurred + clock['uncertainty'], 'raw_receipt_epoch': detail['raw_receipt_epoch'], 'proof_complete_epoch': complete, 'proof': {'kernel_proof_contract': KERNEL_PROOF_CONTRACT, 'whole_audit_event_completeness_claimed': False, 'prerequisites': refs, 'actual_transport_socket': native['socket'], 'actual_worker_sequence': detail['envelope']['worker_sequence'], 'authorization': assessment.to_dict(), 'computed_application_result_is_not_delivery': True}})
    for child_key, chain in chains.items():
        if chain is None:
            continue
        parent_key, chain_rows = chain
        refs = []
        availability = []
        raw_receipts = []
        valid = True
        for item in chain_rows:
            item_asset = 'DMZ' if item['native']['socket']['server'][0] == c.ASSETS['DMZ'] else 'INTERNAL'
            item_key = row_key(item, item_asset)
            if item_key not in proofs or item_key not in selected_clocks:
                valid = False
                break
            clock = selected_clocks[item_key]
            availability.extend((item['raw_receipt_epoch'], clock['available']))
            raw_receipts.append(item['raw_receipt_epoch'])
            refs.append({'asset_id': item_asset, 'cursor': item['row']['__CURSOR'], 'journal_sha256': item['journal_sha256'], 'capture_sha256': item['capture_sha256'], 'raw_receipt_sha256': item['receipt_sha256'], 'clock_sha256': clock['sha256'], 'clock_receipt_sha256': clock['receipt_sha256']})
            for audit in proofs[item_key]:
                for record in audit['records']:
                    first = first_audit_records[item_asset, record['absolute_start']]
                    availability.append(first['raw_receipt_epoch'])
                    raw_receipts.append(first['raw_receipt_epoch'])
                    refs.append({'asset_id': item_asset, 'audit_id': audit['id'], 'record_type': record['type'], 'raw_sha256': first['sha256'], 'absolute_byte_start': record['absolute_start'], 'absolute_byte_end': record['absolute_end'], 'raw_receipt_epoch': first['raw_receipt_epoch'], 'capture_sha256': first['capture_sha256'], 'raw_receipt_sha256': first['receipt_sha256']})
        if not valid:
            continue
        child = opens[child_key]['native']
        clock = selected_clocks[row_key(opens[child_key], 'INTERNAL')]
        occurred = child['occurred_epoch'] + clock['offset']
        complete = max(availability)
        child_epoch = {'asset_id': 'INTERNAL', 'boot_id': child['boot_id'], 'producer_id': states['INTERNAL']['context']['producer_id']}
        entity = {**child_epoch, 'process_ref': child['process_ref'], 'server_session_id': child['session_id']}
        parent_peer = auths[parent_key]['native']['peer_certificate_sha256']
        origin = {'status': 'verified_parent_child_TLS_chain', 'physical_client_agent_proved': False, 'origin_asset_id': 'DMZ', 'origin_boot_id': parent_key[1], 'origin_process_ref': parent_key[2], 'origin_server_session_id': parent_key[3], 'origin_peer_certificate_sha256': parent_peer, 'actual_transport_server_session_id': child['session_id'], 'actual_transport_peer_certificate_sha256': auths[child_key]['native']['peer_certificate_sha256']}
        update_id = 'native-v3-lineage-' + c.sha(c.canonical({'child': entity, 'parent': list(parent_key), 'connection_id': child['connection_id']}))
        events.append({'record_type': 'lineage_update', 'fact': None, 'event_id': update_id, 'entity': entity, 'occurred_epoch': occurred, 'source_epoch': child_epoch, 'origin_attribution': origin, 'occurred_interval_lower_epoch': occurred - clock['uncertainty'], 'occurred_interval_upper_epoch': occurred + clock['uncertainty'], 'raw_receipt_epoch': max(raw_receipts), 'proof_complete_epoch': complete, 'proof': {'kernel_proof_contract': KERNEL_PROOF_CONTRACT, 'whole_audit_event_completeness_claimed': False, 'prerequisites': refs, 'context_only': True, 'effective_only_from_admission': True, 'actual_child_connection_id': child['connection_id'], 'source_context_rewrite_prohibited': True}})
    result = {'schema_version': 3, 'kind': 'verified_native_v3a_positive_record_series', 'kernel_proof_contract': KERNEL_PROOF_CONTRACT, 'profile_sha256': enrolled['profile_sha256'], 'input_inventory_sha256': expected_input_inventory_sha256, 'series_sha256': c.sha(files['acquisition-series.json']), 'prefix_record_hashes': prefix_hashes, 'events': events, 'pending': pending, 'complete_epoch': max([*artifact_received, *[event['proof_complete_epoch'] for event in events]]), 'all_record_count': sum((len(s['rows']) for s in states.values())), 'source_epochs': {asset: {'asset_id': asset, 'boot_id': s['context']['source_boot_id'], 'producer_id': s['context']['producer_id']} for asset, s in states.items()}, 'listener_bindings': {asset: s['snapshot']['listener_binding'] for asset, s in states.items()}}
    _native.need(len(c.canonical(result)) <= config['max_bytes'], 'native_v3_verified_inventory_capacity')
    _source_check()
    return IncrementalVerifiedNativePrefixV4(result, _token=_OWN_TOKEN)

class _APIAsOfV4:
    """Bounded deterministic offline observer; a new instance is not live restart."""

    def __init__(self, enrollment, *, mode='offline_replay'):
        _api.need(type(enrollment) is _api.APIAdmissionEnrollmentV3, 'protected_api_enrollment_required')
        _api.need(mode == 'offline_replay', 'live_api_observer_requires_durable_epoch_activation_or_full_checkpoint')
        self._enrolled = enrollment.authorized_record()
        self._config = self._enrolled['profile']['api_capture_admission_v3']
        self.admission_stream_id = 'api-incremental-admission-v4-' + _api.sha(_api.canonical({'profile_sha256': self._enrolled['profile_sha256'], 'observer_epoch_id': self._config['observer_epoch_id'], 'provider_module_sha256': _MODULE_SHA}))
        self._mode, self._watermark, self._sequence = (mode, self._config['run_origin_epoch'], 0)
        self._prefix, self._binding, self._source_epoch = ([], None, None)
        self._seen, self._bytes, self._halted = ({}, 0, False)

    def _fatal(self, reason):
        self._halted = True
        raise _api.AdmissionError(reason)

    def ingest(self, batch, *, admitted_at_epoch):
        _api.need(not self._halted, 'api_admission_stream_halted')
        _api.need(type(batch) is IncrementalVerifiedAPIPrefixV4, 'protected_api_batch_required')
        value = batch.authorized_record()
        now = _api.epoch(admitted_at_epoch)
        if now < self._watermark:
            self._fatal('api_coordinator_reference_clock_regression')
        self._watermark = now
        _api.need(value['profile_sha256'] == self._enrolled['profile_sha256'] and value['run_id'] == self._config['run_id'] and (value['reference_clock_id'] == self._config['reference_clock_id']) and (value['run_origin_epoch'] == self._config['run_origin_epoch']), 'api_batch_run_or_enrollment_differs')
        _api.need(now >= value['complete_epoch'], 'api_proof_not_available_at_admission')
        prefix = value['prefix_record_hashes']
        if len(prefix) < len(self._prefix) or prefix[:len(self._prefix)] != self._prefix:
            self._fatal('api_prefix_mutation_or_truncation')
        if self._binding is not None and (value['binding'] != self._binding or value['source_epoch'] != self._source_epoch):
            self._fatal('api_source_process_or_inode_changed')
        for event in value['events']:
            prior = self._seen.get(event['fact']['event_id'])
            if prior is not None and event['raw_receipt_epoch'] < prior.authorized_record()['raw_receipt_epoch']:
                self._fatal('api_earlier_raw_acquisition_omitted_from_prior_admission')
        unseen = [event for event in value['events'] if event['fact']['event_id'] not in self._seen]
        size = sum((len(_api.canonical(event)) for event in unseen))
        if len(prefix) > self._config['max_total_events'] or self._bytes + size > self._config['max_total_bytes']:
            self._fatal('api_admission_capacity_exceeded')
        output = []
        for event in unseen:
            fact, claim = (event['fact'], event['actual_claim'])
            self._sequence += 1
            selector = {'namespace': 'api_actual_server_session_v3', 'sensor_id': claim['sensor_id'], 'server_session_id': claim['server_session_id']}
            record = {'schema_version': 3, 'kind': _API_ADMISSION_KIND, 'record_type': 'activity', 'admission_mode': self._mode, 'admission_stream_id': self.admission_stream_id, 'admission_sequence': self._sequence, 'event_id': fact['event_id'], 'public_entity_id': 'api-entity-v3-' + _api.sha(_api.canonical(selector)), 'server_session_id': claim['server_session_id'], 'target_scope_id': fact['asset_id'], 'source_epoch': value['source_epoch'], 'reference_clock_id': value['reference_clock_id'], 'run_id': value['run_id'], 'run_origin_epoch': value['run_origin_epoch'], 'occurred_epoch': fact['occurred_epoch'], 'occurred_interval_lower_epoch': event['occurred_interval_lower_epoch'], 'occurred_interval_upper_epoch': event['occurred_interval_upper_epoch'], 'raw_receipt_epoch': event['raw_receipt_epoch'], 'proof_complete_epoch': event['proof_complete_epoch'], 'admitted_at_epoch': now, 'age_at_admission_s': now - fact['occurred_epoch'], 'physical_client_agent_proved': False, 'provider_module_sha256': _MODULE_SHA, 'origin_attribution': {'status': 'actual_server_session', 'physical_client_agent_proved': False, 'authentication_ref': claim['authentication_ref']}, 'payload': {'api_fact': fact, 'api_source_proof': {key: event[key] for key in ('source_sequence', 'record_sha256', 'envelope_sha256', 'assessment')}, 'server_record_correlation_projection': claim, 'input_inventory_sha256': value['input_inventory_sha256'], 'clock_sha256': event['clock_sha256'], 'clock_receipt_sha256': event['clock_receipt_sha256'], 'root_capture_sha256': event['root_capture_sha256'], 'raw_receipt_sha256': event['raw_receipt_sha256']}}
            protected = IncrementalAdmittedAPIEventV4(record, _token=_OWN_TOKEN)
            self._seen[fact['event_id']] = protected
            output.append(protected)
        self._prefix = prefix
        self._binding = value['binding']
        self._source_epoch = value['source_epoch']
        self._bytes += size
        return tuple(output)

class _NativeAsOfV4:
    """Offline replay only; actual source epochs cannot be reset by fresh UUIDs."""

    def __init__(self, enrollment, *, mode='offline_replay'):
        _native.need(type(enrollment) is _native.NativeV3Enrollment, 'protected_native_v3_enrollment_required')
        _native.need(mode == 'offline_replay', 'native_v3_live_requires_independent_durable_checkpoint_activation')
        self._enrolled = enrollment.authorized_record()
        self._config = self._enrolled['profile']['native_delegated_admission_v3']
        self.admission_stream_id = 'native-incremental-admission-v4-' + c.sha(c.canonical({'profile': self._enrolled['profile_sha256'], 'provider': _MODULE_SHA, 'observer': self._config['observer_epoch_id']}))
        self._prefix = {}
        self._epochs = {}
        self._bindings = {}
        self._seen = {}
        self._sequence = 0
        self._watermark = self._config['run_origin_epoch']
        self._halted = False
        self._bytes = 0

    def _fatal(self, reason):
        self._halted = True
        raise _native.AdmissionError(reason)

    def ingest(self, batch, *, admitted_at_epoch):
        _native.need(not self._halted, 'native_v3_stream_halted')
        _native.need(type(batch) is IncrementalVerifiedNativePrefixV4, 'complete_protected_native_v3_series_required')
        value = batch.authorized_record()
        now = _native.epoch(admitted_at_epoch)
        if now < self._watermark:
            self._fatal('native_v3_coordinator_clock_regression')
        _native.need(value['profile_sha256'] == self._enrolled['profile_sha256'] and now >= value['complete_epoch'], 'native_v3_proof_not_available_at_callback')
        for asset, prefix in self._prefix.items():
            new = value['prefix_record_hashes'].get(asset, [])
            if new[:len(prefix)] != prefix or value['source_epochs'].get(asset) != self._epochs[asset] or value['listener_bindings'].get(asset) != self._bindings[asset]:
                self._fatal('native_v3_source_epoch_or_prefix_changed')
        for event in value['events']:
            prior = self._seen.get(event['event_id'])
            if prior is not None:
                original = prior.authorized_record()
                if event['raw_receipt_epoch'] < original['raw_receipt_epoch']:
                    self._fatal('native_v3_prior_raw_acquisition_omitted')
                if event['proof_complete_epoch'] < original['proof_complete_epoch']:
                    self._fatal('native_v3_prior_proof_acquisition_omitted')
                if event['occurred_epoch'] != original['occurred_epoch'] or event['fact'] != original['payload']['native_fact']:
                    self._fatal('native_v3_prior_occurrence_or_own_activity_changed')
        unseen = [event for event in value['events'] if event['event_id'] not in self._seen]
        size = sum((len(c.canonical(event)) for event in unseen))
        if value['all_record_count'] > self._config['max_events'] or self._bytes + size > self._config['max_bytes']:
            self._fatal('native_v3_admission_capacity')
        output = []
        for event in sorted(unseen, key=lambda item: (item['proof_complete_epoch'], item['occurred_epoch'], item['event_id'])):
            fact = event['fact']
            origin = event['origin_attribution']
            self._sequence += 1
            selector = event['entity']
            record = {'schema_version': 3, 'kind': _NATIVE_ADMISSION_KIND, 'kernel_proof_contract': KERNEL_PROOF_CONTRACT, 'record_type': event['record_type'], 'admission_mode': 'offline_replay', 'admission_stream_id': self.admission_stream_id, 'admission_sequence': self._sequence, 'run_id': self._config['run_id'], 'reference_clock_id': self._config['reference_clock_id'], 'run_origin_epoch': self._config['run_origin_epoch'], 'event_id': event['event_id'], 'public_entity_id': 'native-entity-v3-' + c.sha(c.canonical(selector)), 'server_session_id': selector['server_session_id'], 'target_scope_id': selector['asset_id'], 'source_epoch': event['source_epoch'], 'occurred_epoch': event['occurred_epoch'], 'occurred_interval_lower_epoch': event['occurred_interval_lower_epoch'], 'occurred_interval_upper_epoch': event['occurred_interval_upper_epoch'], 'raw_receipt_epoch': event['raw_receipt_epoch'], 'proof_complete_epoch': event['proof_complete_epoch'], 'admitted_at_epoch': now, 'age_at_admission_s': now - event['occurred_epoch'], 'origin_attribution': origin, 'provider_module_sha256': _MODULE_SHA, 'payload': {'native_fact': fact, 'native_source_proof': event['proof'], 'transport_assessment': event.get('transport_assessment'), 'context_only': event['record_type'] == 'lineage_update', 'input_inventory_sha256': value['input_inventory_sha256'], 'series_sha256': value['series_sha256']}}
            protected = IncrementalAdmittedNativeEventV4(record, _token=_OWN_TOKEN)
            self._seen[event['event_id']] = protected
            output.append(protected)
        self._prefix = value['prefix_record_hashes']
        self._epochs = value['source_epochs']
        self._bindings = value['listener_bindings']
        self._watermark = now
        self._bytes += size
        return tuple(output)

GENERATED_ORIGINAL_VALIDATION_AST = {'_verify_api_series': {'original_AST_sha256': '740fa56232b9629c1f8f7b732e2e1295e465e692c7c436346a6f3bc20377c527', 'original_name': 'verify_api_capture_series_v3'}, '_verify_native_series': {'original_AST_sha256': '23f59a72233bd7c204dc48773c2254a29e86b689e33af579ad705514a02acd48', 'original_name': 'verify_native_series_v3'}, '_APIAsOfV4': {'original_AST_sha256': '180ae4a53bdad9ab6bb557c888d0907607dd86151ae1fc2ec3eda20e033c04ea', 'original_name': 'APIAsOfAdmissionV3'}, '_NativeAsOfV4': {'original_AST_sha256': '4bcea4d2abc5dcf0aac35d6f781aa6c202b38f114efd98daf46f1e4d1b7393d7', 'original_name': 'NativeV3AsOfAdmission'}}
