"""Synthetic invariants of the local recipient audit, not a stand run."""
from hashlib import sha256
import unittest

from check import delivery, unique


class Checks(unittest.TestCase):
    def setUp(self):
        self.open = dict(clock_id='c', run_id='r', block='b', task='t', session='s', operation='o',
                         side='additional', deadline_ns=3_000_000_000, seq=1, mono_ns=0)
        self.coverage = [dict(self.open, event='heartbeat', seq=10*i, mono_ns=250_000_000*i)
                         for i in range(1, 13)]
        self.parts = [dict(self.open, event='part', seq=i+1, part=i, tick=i+2, mono_ns=1_000*i,
                           payload_sha256=sha256(f't:part{i}'.encode()).hexdigest(), payload_bytes=7)
                      for i in range(1, 4)]

    def test_loss_before_deadline_differs_from_non_delivery(self):
        for records, outcome in ((self.coverage, 'not_delivered'),
                                 (self.coverage[:-1], 'unknown'),
                                 (self.coverage[1:], 'unknown')):
            self.assertEqual(delivery(self.open, self.parts[:2], records)['outcome'], outcome)

    def test_boundary_and_duplicate_bytes(self):
        for delta, expected in ((-1, 'delivered'), (0, 'delivered'), (1, 'not_delivered')):
            terminal = dict(self.parts[-1], mono_ns=3_000_000_000+delta, seq=119 if delta <= 0 else 121)
            result = delivery(self.open, [terminal]+self.parts[:2], self.coverage)
            self.assertEqual(result['outcome'], expected)
        self.assertEqual(delivery(self.open, self.parts[:2]+[dict(self.parts[1], seq=4)],
                                  self.coverage)['outcome'], 'not_delivered')

    def test_bad_content_or_task_is_not_delivery(self):
        for changes in (dict(part=4), dict(task='neighbor'), dict(payload_sha256='0'*64),
                        dict(payload_bytes=0), dict(clock_id='other')):
            with self.assertRaises(ValueError):
                delivery(self.open, self.parts[:2]+[dict(self.parts[2], **changes)], self.coverage)

    def test_coverage_from_a_different_block_is_invalid(self):
        with self.assertRaises(ValueError):
            delivery(self.open, self.parts[:2], [dict(self.coverage[0], block='other')])

    def test_repeated_request_id_is_a_data_error(self):
        with self.assertRaises(ValueError):
            unique([{'id':'one'}, {'id':'one'}], lambda r:r['id'])
