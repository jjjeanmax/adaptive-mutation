import random
import unittest

from buffer89 import shift,release


def item(at,t):
    return dict(source='auth',success=True,occurred_s=at,received_s=t)


class BufferTests(unittest.TestCase):
    def test_strict_bounds_and_reorder(self):
        observations = [item(.197,.199),item(.17,.21),item(.2,.22)]
        batch,tail = release(observations,[],0,.2,'buffer')
        self.assertEqual([x['received_s'] for x in batch],[.17,.197])
        self.assertEqual(observations[0]['received_s'],.199)
        self.assertEqual(len(tail),1)
        self.assertEqual(release([],tail,.2,.25,'buffer'),([item(.2,.2)],[]))
        with self.assertRaises(ValueError):
            release([item(.2,.251)],[],0,.2,'buffer')
        with self.assertRaises(ValueError):
            release([item(.15,.202)],[],0,.2,'buffer')

    def test_raw_receipts(self):
        batch,tail = release([item(.15,.199)],[],0,.2,'arrival')
        self.assertEqual(batch,[item(.15,.199)])
        self.assertFalse(tail)

    def test_shift_is_label_independent(self):
        raw = [item(.06,.08),item(.13,.14)]
        for kind in ('jitter','blocks'):
            moved,_ = shift(raw,kind,random.Random(3))
            self.assertTrue(all(.08<=x['received_s']<=.19 for x in moved))
            self.assertEqual([x['received_s'] for x in raw],[.08,.14])
