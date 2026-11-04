import copy
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'deployment/corporate-services/prepare_measured_stream.py'
sys.path.insert(0, str(SOURCE.parent))
SPEC = importlib.util.spec_from_file_location('measured_stream_adapter', SOURCE)
stream = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stream)


def row(identifier, when):
    return {'time': when, 'remote_addr': '10.10.10.10', 'sensor_id': 'internal-api',
        'host': 'api-backend.lab.test', 'request_id': identifier, 'uri': '/api/session',
        'request_method': 'GET', 'status': 200, 'body_bytes_sent': 25,
        'request_time': .01, 'http_x_forwarded_for': '10.10.20.10'}


def binding(identifier, when):
    return {'verified': True, 'authority': 'application', 'namespace': 'lab.test',
        'valid_from_epoch': when, 'valid_until_epoch': when + .1,
        'selector': {'sensor_id': 'internal-api', 'request_id': identifier},
        'entity_kind': 'server_session', 'issuer_sensor_id': 'internal-api',
        'server_session_id': 'one-server-issued-session'}


def captured(http, when, bindings=()):
    # load_capture has its own independent custody/schema tests. These fixtures
    # isolate first-receipt and causal enrichment after that verified boundary.
    return ({'producer': {'boot_id': 'boot1', 'pid': 1},
        'transport': {'host_key_fingerprints': {'soc': 'pin1', 'target': 'pin2'}},
        'files': {}}, {'used_target_epoch': when, 'point_target_epoch': when},
        {'api-access.jsonl': copy.deepcopy(http), 'iam-observations.jsonl': [],
         'api-bindings.jsonl': copy.deepcopy(list(bindings))}, {'http': 'a'*64})


class MeasuredStreamTests(unittest.TestCase):
    def assemble(self, *values):
        specs = [{'directory': f'/capture/{i}', 'manifest_sha256': str(i)*64} for i in range(len(values))]
        with patch.object(stream.batch, 'load_capture', side_effect=values):
            return stream.assemble(specs)

    def test_baseline_excluded_and_first_receipt_never_replaced(self):
        old, first, later = row('old', 100), row('first', 102), row('later', 104)
        events, windows, record = self.assemble(captured([old], 101),
            captured([old, first], 103, [binding('first', 102)]),
            captured([old, first, later], 105, [binding('first', 102), binding('later', 104)]))
        self.assertEqual([e['occurred_epoch'] for e in events], [102, 104])
        self.assertEqual([e['received_s'] for e in events], [3, 5])
        self.assertEqual(record['baseline_events_excluded'], 1)
        self.assertEqual([w['window_index'] for w in windows], [3, 5])
        self.assertEqual(len({w['family_id'] for w in windows}), 1)
        self.assertFalse(record['ground_truth_used'])

    def test_later_binding_cannot_repair_an_earlier_unresolved_event(self):
        old, first, later = row('old', 100), row('first', 102), row('later', 104)
        _, windows, _ = self.assemble(captured([old], 101), captured([old, first], 103),
            captured([old, first, later], 105, [binding('first', 102), binding('later', 104)]))
        by_index = {w['window_index']: w for w in windows}
        self.assertFalse(by_index[3]['correlation']['entity_verified'])
        self.assertTrue(by_index[5]['correlation']['entity_verified'])

    def test_prefix_mutation_rotation_and_boot_change_refuse(self):
        baseline = captured([row('old', 100)], 101)
        for changed in (captured([], 103), captured([row('old', 99)], 103)):
            with self.assertRaisesRegex(ValueError, 'prefix'):
                self.assemble(baseline, changed)
        changed = captured([row('old', 100), row('next', 102)], 103)
        changed[0]['producer']['boot_id'] = 'boot2'
        with self.assertRaisesRegex(ValueError, 'Producer'):
            self.assemble(baseline, changed)

    def test_receipt_regression_and_impossible_future_occurrence_refuse(self):
        baseline = captured([row('old', 100)], 101)
        for changed, reason in ((captured([row('old', 100), row('next', 100.5)], 101), 'increase'),
                (captured([row('old', 100), row('next', 110)], 103), 'ordering')):
            with self.assertRaisesRegex(ValueError, reason):
                self.assemble(baseline, changed)

    def test_repeated_snapshot_is_not_new_traffic(self):
        with self.assertRaisesRegex(ValueError, 'No new'):
            self.assemble(captured([row('old', 100)], 101), captured([row('old', 100)], 103))

    def test_same_entity_window_collision_refuses_instead_of_duplicating_indices(self):
        old, one, two = row('old', 100), row('one', 102), row('two', 102.2)
        with self.assertRaisesRegex(ValueError, 'collide'):
            self.assemble(captured([old], 101), captured([old, one], 103.1, [binding('one', 102)]),
                captured([old, one, two], 103.5, [binding('one', 102), binding('two', 102.2)]))


if __name__ == '__main__':
    unittest.main()
