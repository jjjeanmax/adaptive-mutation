import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from workflow_fd_v1.admission import _label, _rows


class CausalInputTests(unittest.TestCase):
    def test_strict_receipt_binds_to_original_tick_and_failed_sample_stops_persistence(self):
        registration = {'run_id': 'example', 'boot': 'test-boot'}
        spec = {'tick_offsets_ns': [10, 20, 30, 40, 100000000]}
        session = {'sid': 's', 'pid': 43, 'pid_start': 7, 'origin_ns': 0,
                   'ticks': spec['tick_offsets_ns'],
                   'samples': [{'lower_ns': 8, 'received_ns': 10, 'a': 1, 'b': 0, 'ok': True},
                               {'lower_ns': 19, 'received_ns': 20, 'a': None, 'b': None, 'ok': False},
                               {'lower_ns': 29, 'received_ns': 30, 'a': 0, 'b': 0, 'ok': True}]}
        target = {'roster_complete': True, 'truth': {'A': [[3, 5, 28, 33]], 'B': []}}
        rows = list(_rows(registration, 'g000', 'TRAIN', spec, session, target, (0, 100000000)))
        self.assertEqual([r['X']['directory_fd_count'] for r in rows], [None, 1, None, 0, None])
        self.assertEqual([r['Y']['A'] for r in rows], [1, 1, None, 0, 0])
        self.assertEqual([r['source_gaps'] for r in rows], [
            ['no_received_sample'], [], ['descriptor_sample_failed'], [], ['stale_sample']])
        blind = list(_rows(registration, 'g000', 'TRAIN', spec, session, None, (0, 100000000)))
        for a, b in zip(rows, blind):
            self.assertEqual(a['X'], b['X'])
            self.assertEqual(b['Y'], {'A': None, 'B': None})

    def test_missing_boundary_and_incomplete_roster_never_manufacture_absence(self):
        self.assertEqual(_label([[5, 7, None, None]], 4, True), 0)
        self.assertIsNone(_label([[5, 7, None, None]], 9, True))
        self.assertIsNone(_label([], 9, False))
        self.assertEqual(_label([[5, 7, 12, 14]], 9, False), 1)


if __name__ == '__main__':
    unittest.main()
