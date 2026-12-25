"""Boundary checks for the independent read-only audit of a completed series."""
import unittest
from main150 import DEADLINE, check_client, delivery, report


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.ids = dict(block='b', task='t', operation='o', session='s')
        self.decl = dict(**self.ids, open_message_sha256='m',
                         parts=[dict(part=j, sha256=str(j)) for j in (1, 2, 3)])
        self.rec = [dict(**self.ids, clock_id='r', event='open', seq=1,
                         mono_ns=0, message_sha256='m')]
        for i in (1, 2):
            self.rec.append(dict(**self.ids, clock_id='r', event='part', seq=i+1, part=i,
                                 mono_ns=i, payload_sha256=str(i)))
        self.rec += [dict(clock_id='r', event='heartbeat', seq=7, mono_ns=DEADLINE),
                     dict(**self.ids, clock_id='r', event='deadline_covered', covering_seq=7,
                          open_seq=1, seq=8, since_open_mono_ns=DEADLINE)]
        self.coord = [dict(**self.ids, event='coverage_confirmed', covered_seq=8, covering_seq=7,
                           recipient_clock_id='r', since_open_mono_ns=DEADLINE)]

    def read(self):
        return delivery(self.rec, self.coord, self.decl)

    def test_confirmed_absence(self):
        self.assertFalse(self.read()['delivered'])

    def test_no_confirmation(self):
        self.coord.clear()
        with self.assertRaises(ValueError):
            self.read()

    def test_other_task(self):
        self.coord[0]['task'] = 'another'
        with self.assertRaises(ValueError):
            self.read()

    def test_wrong_payload(self):
        self.rec[1]['payload_sha256'] = 'wrong'
        with self.assertRaises(ValueError):
            self.read()

    def test_open_clock_mismatch(self):
        self.rec[0]['clock_id'] = 'other'
        with self.assertRaises(ValueError):
            self.read()

    def part(self, stamp):
        self.rec.insert(3, dict(**self.ids, clock_id='r', event='part', seq=4,
                                part=3, mono_ns=stamp, payload_sha256='3'))

    def test_inside_deadline(self):
        self.part(DEADLINE-1)
        self.assertTrue(self.read()['delivered'])

    def test_outside_supported_range(self):
        self.part(DEADLINE+1)
        with self.assertRaises(ValueError):
            self.read()

    def test_incomplete_group(self):
        with self.assertRaises(ValueError):
            report([])

    def test_receipt_must_match_part(self):
        replies = [dict(**self.ids, event='answer', action='attempt', ack_seq=j+1, part=j,
                        recipient_clock_id='r', status=200) for j in (1, 2)]
        self.assertEqual(check_client(replies, self.rec, self.decl), 2)
        replies[1]['part'] = 1
        with self.assertRaises(ValueError):
            check_client(replies, self.rec, self.decl)

    def test_receipt_cannot_be_reused(self):
        row = dict(**self.ids, event='answer', action='attempt', ack_seq=2, part=1,
                   recipient_clock_id='r', status=200)
        with self.assertRaises(ValueError):
            check_client([row, row], self.rec, self.decl)
