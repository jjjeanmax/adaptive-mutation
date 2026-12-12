import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from workflow_fd_v2.admission import _rows, _samples, datasets


class KernelPositionTests(unittest.TestCase):
    def test_scoped_progress_must_be_observed_on_an_actual_matching_descriptor(self):
        counts = dict(a=1, b=0, a_progress=0, b_progress=1, ok=True, lower_ns=4, received_ns=5)
        with self.assertRaises(datasets.DatasetContractError):
            _samples({'samples': [counts]}, (0, 1000000000))

    def test_preexisting_descriptor_one_read_carries_progress_but_does_not_create_target(self):
        ticks = [10, 20]
        sample = dict(a=1, b=0, a_progress=1, b_progress=0, ok=True, lower_ns=6, received_ns=10)
        session = dict(sid='s', pid=23, pid_start=7, origin_ns=0, ticks=ticks, samples=[sample])
        target = dict(roster_complete=True, truth={'A': [], 'B': []})
        rows = list(_rows(dict(run_id='example', boot='b'), 'g000', 'TRAIN',
                          {'tick_offsets_ns': ticks}, session, target, (0, 100)))
        self.assertIsNone(rows[0]['X']['directory_progressed_fd_count'])
        self.assertEqual(rows[1]['X']['directory_progressed_fd_count'], 1)
        self.assertEqual(rows[1]['Y']['A'], 0)


if __name__ == '__main__':
    unittest.main()
