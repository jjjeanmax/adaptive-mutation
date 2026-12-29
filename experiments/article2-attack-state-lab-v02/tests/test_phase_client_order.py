import unittest

from phase_client_order import OrderedHistory, MS


class TestOrderedHistory(unittest.TestCase):
    def test_base_cold_start(self):
        h = OrderedHistory()
        self.assertIsNone(h.enter(0, 0))
        v = h.enter(72*MS, 1)
        self.assertEqual(len(v), 99)
        self.assertEqual(v[:6], [1, 0, -1, 72, -1, -1])
        self.assertEqual(v[21:27], [1, 0, 1, 0, 0, 0])

    def test_return_without_opening(self):
        h = OrderedHistory()
        h.returned(20*MS, 15*MS, 403)
        v = h.enter(41*MS, 0)
        self.assertEqual(v[:6], [0, -1, 1, 26, 5, 21])
        self.assertEqual(v[21:27], [0, 1, 0, 0, 1, 0])
        self.assertEqual(v[6:11], [-2]*5)

    def test_same_start_separate_service_and_idle(self):
        v = []
        for finish in (5, 8):
            h = OrderedHistory()
            h.enter(0, 0)
            h.returned(finish*MS, 0, 200)
            v.append(h.enter(12*MS, 0))
        self.assertEqual(v[0][:6], [0, 0, 0, 12, 5, 7])
        self.assertEqual(v[1][:6], [0, 0, 0, 12, 8, 4])
        self.assertEqual(v[0][6:], v[1][6:])

    def test_no_later_status(self):
        h = OrderedHistory()
        h.enter(0, 0)
        h.returned(MS, 0, 200)
        v = h.enter(2*MS, 1)
        h.returned(3*MS, 2*MS, 404)
        self.assertEqual(v[:6], [1, 0, 0, 2, 1, 1])
        self.assertEqual(h.enter(6*MS, 1)[1:6], [1, 2, 4, 1, 3])

    def test_bins_from_call_not_now(self):
        h = OrderedHistory()
        h.enter(0, 1)
        h.returned(7*MS, 0, 200)
        h.enter(15*MS, 0)
        v = h.enter(102*MS, 1)
        self.assertEqual(v[6:11], [1, 0, 4, 3, 4])
        self.assertEqual(v[21:27], [2, 0, 1, 1, 0, 1])

    def test_old_prefix_has_no_weight(self):
        h, other = OrderedHistory(), OrderedHistory()
        for i in range(90):
            for lane in ([h] if i<74 else [h, other]):
                lane.enter(i*MS, i%2)
                lane.returned(i*MS+1, i*MS, 200)
        a,b = (x.enter(91*MS, 0) for x in (h,other))
        self.assertEqual(a,b)
        self.assertEqual(a[-6:], [16, 0, 0, 16, 0, 8])

    def test_cutoff(self):
        h = OrderedHistory()
        h.enter(0, 0)
        self.assertIsNotNone(h.enter(2000*MS, 0, retain=False))
        self.assertIsNone(h.enter(2000*MS+1, 0))

    def test_bad_key_poisoned_until_reset(self):
        h = OrderedHistory()
        self.assertEqual(h.decide(None, 0, 0, bound=False), (6, 0))
        with self.assertRaises(ValueError):
            h.enter(MS, 0)

    def test_out_of_order(self):
        h = OrderedHistory()
        h.enter(0, 0)
        h.returned(3*MS, 0, 200)
        with self.assertRaises(ValueError):
            h.enter(3*MS, 0)

    def test_reject_methodless_variant(self):
        with self.assertRaises(ValueError):
            OrderedHistory().enter(0, 0, methods=False)
