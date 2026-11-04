"""Capture orchestration fixtures; no real SSH key, guest, clock or stimulus."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).parents[1]/'deployment/native-state-sensor-v2/operator_capture.py'
SPEC = importlib.util.spec_from_file_location('native_v2_operator_capture', SOURCE)
operator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(operator)


class FakeClock:
    def __init__(self):self.value = 1700000000000000000
    def wall(self):
        self.value += 1000000
        return self.value
    def now(self):return self.value/1e9
    def finish(self, epoch):self.value = max(self.value, int(epoch*1e9)+1000000)


class Fixture:
    def __init__(self, root, *, unknown_before=False, unknown_after=False, ready_bad=False, reject_clock=False):
        self.root = root;self.clock = FakeClock();self.unknown_before = unknown_before;self.unknown_after = unknown_after
        self.ready_bad = ready_bad;self.reject_clock = reject_clock
        self.pins = {name: hashlib.sha256(name.encode()).hexdigest() for name in operator.SOURCE_NAMES}
        stage = {'schema_version': 2, 'kind': 'public_native_v2_source_staging_not_activation', 'module_sha256': self.pins,
                 'targets': {asset: {'asset_id': asset, 'module_metadata': {name: {'sha256': value} for name, value in self.pins.items()}}
                             for asset in operator.TARGETS}}
        self.stage = root/'staging.json';self.stage.write_text(json.dumps(stage))
        self.stage_sha = hashlib.sha256(self.stage.read_bytes()).hexdigest()
        (root/'raw').mkdir();(root/'control').mkdir()
        self.source_checks = [];self.capture_calls = [];self.native_files = {};self.manifests = {};self.created_channels = []
        self.callback = Mock(return_value={'status': 'fixed_client_returned', 'native_evidence': False})

    def client(self):
        fixture = self
        class Client:
            def connect(self, host, **kwargs):self.asset = next((asset for asset, ip in operator.TARGETS.items() if ip == host), 'SOC')
            def get_transport(self):return SimpleNamespace(open_channel=lambda *args, **kwargs: object())
            def close(self):pass
            def exec_command(self, command, **kwargs):
                fixture.capture_calls.append((self.asset, command))
                assert '--seconds 14' in command and operator.RUNTIME+'/collector.py' in command
                start = fixture.clock.now();end = start+14.
                files = {name: ('independent-raw-'+self.asset+'-'+name).encode() for name in operator.RAW_NAMES-{'capture.json'}}
                manifest = {'schema_version': 2, 'kind': 'root_native_authorization_capture_v2', 'asset_id': self.asset,
                    'boot_id': 'boot-'+self.asset, 'native_unit': 'lab02-data-agent-v2.service',
                    'native_start_epoch': start, 'native_end_epoch': end,
                    'protected_custody_before': {}, 'protected_custody_after': {},
                    'artifacts': [{'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} for name, raw in files.items()]}
                files['capture.json'] = json.dumps(manifest).encode()
                fixture.native_files[self.asset] = files;fixture.manifests[self.asset] = manifest
                asset = self.asset
                class Stream:
                    channel = SimpleNamespace(settimeout=lambda *_: None, recv_exit_status=lambda: 0)
                    def readline(self, *_):
                        return json.dumps({'status': 'wrong_ready' if fixture.ready_bad and asset == 'INTERNAL' else 'native_authorization_capture_ready_v2',
                            'asset_id': asset, 'boot_id': 'boot-'+asset}).encode()
                    def read(self, *_):fixture.clock.finish(end);return b'capture complete\n'
                return SimpleNamespace(close=lambda: None), Stream(), SimpleNamespace(read=lambda *_: b'')
        return Client()

    def channel(self, guest, wall):
        fixture = self;fixture.created_channels.append(guest.asset)
        class Channel:
            def sample(self, phase):
                before = wall()/1e9;after = wall()/1e9
                return {'phase': phase, 'query_id': 1, 'reference_before_epoch': before, 'reference_after_epoch': after,
                    'rtt_s': after-before, 'accepted': not fixture.reject_clock,
                    'native': {'boot_id': 'boot-'+guest.asset, 'native_epoch': (before+after)/2}}
            def close(self):pass
        return Channel()

    def read(self, guest, source, data, **kwargs):
        if source == operator.CHECK_SOURCE:
            asset = data['asset'];self.source_checks.append(asset)
            pins = dict(self.pins)
            if self.unknown_before or self.unknown_after and len(self.source_checks) > 2:pins['service.py'] = 'f'*64
            return json.dumps({'asset_id': asset, 'source_sha256': pins, 'boot_id': 'boot-'+asset}).encode()
        if source == operator.CAPTURE_METADATA:
            files = self.native_files[guest.asset]
            return json.dumps({'root': data['root'], 'manifest': self.manifests[guest.asset],
                'files': {name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'uid': 0, 'mode': '0o600'} for name, raw in files.items()}}).encode()
        if source == operator.FETCH_ONE:return base64.b64encode(self.native_files[guest.asset][data['name']])
        raise AssertionError('unexpected remote operation')

    def run(self):
        evidence = operator.pilot.imported('native_v2_fixture_clock_validation', operator.V1/'evidence.py')
        modules = {'native_v2_operator_precise_clock': SimpleNamespace(operator_wall_ns=self.clock.wall),
                   'native_v2_operator_clock_validation': evidence}
        fake_paramiko = SimpleNamespace(Ed25519Key=SimpleNamespace(from_private_key_file=lambda *_: object()))
        with patch.dict(sys.modules, {'paramiko': fake_paramiko}), \
             patch.object(operator.pilot, 'pinned_client', side_effect=self.client), \
             patch.object(operator.pilot, 'root_command', side_effect=self.read), \
             patch.object(operator.pilot, 'ClockChannel', side_effect=self.channel), \
             patch.object(operator.pilot, 'imported', side_effect=lambda name, _: modules[name]):
            return operator.run(self.callback, episode_id='opaque-fixture', staging_receipt=self.stage,
                staging_receipt_sha256=self.stage_sha, raw_base=self.root/'raw', control_base=self.root/'control')


class NativeV2OperatorTests(unittest.TestCase):
    def test_unknown_source_stops_before_clock_capture_or_callback(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory).resolve(), unknown_before=True)
            report = json.loads(fixture.run().read_bytes())
            self.assertEqual(report['status'], 'failed_or_refused_preserved')
            self.assertFalse(report['stimulus_attempted'])
            self.assertEqual(fixture.created_channels, []);self.assertEqual(fixture.capture_calls, [])
            fixture.callback.assert_not_called()

    def test_both_ready_one_callback_and_original_seven_file_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory).resolve())
            path = fixture.run();report = json.loads(path.read_bytes())
            self.assertEqual(report['status'], 'actual_raw_capture_complete')
            fixture.callback.assert_called_once_with()
            self.assertEqual(len(fixture.capture_calls), 2)
            self.assertEqual(fixture.source_checks, ['DMZ', 'INTERNAL', 'DMZ', 'INTERNAL'])
            clocks = json.loads((path.parent/'clock-queries.json').read_bytes())
            for asset in operator.TARGETS:
                self.assertEqual([row['phase'] for row in clocks[asset]], ['before']*6+['after']*6)
                root = Path(report['raw_root'])/asset.lower()
                receipt = json.loads((root/'operator-receipt.json').read_bytes())
                calibration = json.loads((root/'clock-calibration.json').read_bytes())
                self.assertEqual(set(receipt['files']), operator.RAW_NAMES)
                self.assertEqual(receipt['schema_version'], 2)
                self.assertEqual(receipt['receipt_kind'], 'first_complete_operator_raw_authorization_acquisition_v2')
                self.assertEqual(calibration['valid_raw_start_epoch'], fixture.manifests[asset]['native_start_epoch'])
                self.assertEqual(calibration['valid_raw_end_epoch'], fixture.manifests[asset]['native_end_epoch'])
                for name, raw in fixture.native_files[asset].items():
                    self.assertEqual((root/name).read_bytes(), raw)
                    self.assertEqual(receipt['files'][name]['sha256'], hashlib.sha256(raw).hexdigest())
                    self.assertLessEqual(receipt['files'][name]['reference_received_epoch'], receipt['reference_received_epoch'])
                self.assertLessEqual(max(sample['reference_after_epoch'] for sample in calibration['samples']), receipt['reference_received_epoch'])

    def test_partial_readiness_and_callback_refusal_preserve_actual_raw_independently(self):
        for ready_bad, callback_bad in ((True, False), (False, True)):
            with self.subTest(ready_bad=ready_bad), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory).resolve(), ready_bad=ready_bad)
                if callback_bad:fixture.callback.side_effect = RuntimeError('must not expose private exception text')
                path = fixture.run();report = json.loads(path.read_bytes())
                self.assertEqual(report['status'], 'failed_or_refused_preserved')
                if ready_bad:fixture.callback.assert_not_called()
                else:fixture.callback.assert_called_once()
                self.assertTrue(list(Path(report['raw_root']).rglob('capture.json')))
                self.assertNotIn('must not expose private exception text', path.read_text())

    def test_changed_after_source_and_bad_clock_never_become_success(self):
        for mode in ('unknown_after', 'reject_clock'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                fixture = Fixture(Path(directory).resolve(), **{mode: True})
                path = fixture.run();report = json.loads(path.read_bytes())
                self.assertEqual(report['status'], 'failed_or_refused_preserved')
                if mode == 'reject_clock':
                    fixture.callback.assert_not_called();self.assertFalse(fixture.capture_calls)
                else:
                    fixture.callback.assert_called_once()
                    self.assertEqual(len(list(Path(report['raw_root']).rglob('capture.json'))), 2)

    def test_staging_receipt_pin_and_fixed_raw_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Fixture(Path(directory).resolve())
            with self.assertRaisesRegex(ValueError, 'unreviewed'):
                operator.source_pins(fixture.stage, 'f'*64)
            self.assertEqual(len(operator.RAW_NAMES), 7)
            self.assertEqual(operator.CAPTURE_SECONDS, 14)
            self.assertEqual(operator.RTT_BUDGET_S, .25)
            for body in (operator.CAPTURE_METADATA, operator.FETCH_ONE):
                compile(body, '<fixed-read>', 'exec')
                self.assertNotIn('private_key_path', body)


if __name__ == '__main__':
    unittest.main()
