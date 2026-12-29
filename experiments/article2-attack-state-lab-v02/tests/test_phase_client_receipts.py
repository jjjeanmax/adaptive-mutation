import unittest

from phase_client_receipts import MS, ReceiptHistory


class TestReceiptHistory(unittest.TestCase):
    def test_only_prior_data(self):
        a = ReceiptHistory()
        b = ReceiptHistory()
        self.assertIsNone(a.enter(1, 0))
        self.assertIsNone(b.enter(1, 1))
        self.assertEqual(a.enter(2, 0, methods=False), b.enter(2, 0, methods=False))

    def test_two_views(self):
        a = ReceiptHistory()
        b = ReceiptHistory()
        a.enter(1, 1)
        for h in (a, b):
            h.returned(2*MS, 1, 200)
        x = a.enter(4*MS, 0)
        y = b.enter(4*MS, 0)
        self.assertEqual(x[:6], [3, 2, 0, 0, 1, 0])
        self.assertEqual(y[:6], x[:6])
        self.assertEqual((len(x), x[42], y[42]), (88, 1, -1))
        self.assertEqual(a.enter(6*MS, 0, methods=False), b.enter(6*MS, 0, methods=False))

    def test_unmatched_and_missing(self):
        a = ReceiptHistory()
        a.enter(0, 0)
        a.returned(6*MS, 5*MS, 403)
        y = a.enter(7*MS, 1)
        self.assertEqual(y[4:6], [2, 1])
        self.assertEqual(y[38:48], [1, 1, 5, -1, -1, -1, -1, -1, -1, 0])

    def test_delivery_before_expiry(self):
        a = ReceiptHistory()
        a.enter(0, 1, retain=False)
        a.returned(20*MS, 0, 409)
        x = a.enter(2000*MS, 1, retain=False, methods=False)
        self.assertEqual(len(x), 70)
        self.assertEqual(x[30:34], [3, 1980, -1, -1])
        self.assertIsNone(a.enter(2000*MS+1, 0))

    def test_cost_excludes_inflight(self):
        a = ReceiptHistory()
        a.returned(4*MS, MS, 200)
        a.returned(7*MS, 6*MS, 200)
        self.assertEqual(a.enter(8*MS, 0)[38:43], [0, 1, 5, 2, -1])

    def test_duplicate_invalidates(self):
        a = ReceiptHistory()
        a.returned(2, 1, 200)
        with self.assertRaises(ValueError):
            a.returned(3, 1, 200)
        with self.assertRaises(ValueError):
            a.enter(5, 0)

    def test_open_binding_lost(self):
        a = ReceiptHistory()
        self.assertEqual(a.decide(None, 0, 0, bound=False), (6, 0))
        with self.assertRaises(ValueError):
            a.enter(2, 0)

    def test_strict_order(self):
        for t in (2, 3):
            a = ReceiptHistory()
            a.returned(3, 1, 200)
            with self.assertRaises(ValueError):
                a.enter(t, 0)

    def test_out_of_order_return(self):
        a = ReceiptHistory()
        a.enter(1, 0)
        a.enter(2, 1)
        with self.assertRaises(ValueError):
            a.returned(3, 1, 200)

    def test_invalid(self):
        for t, m in [(0, True), (2, 2), (-1, 1)]:
            with self.assertRaises(ValueError):
                ReceiptHistory().enter(t, m)
        for k in (True, 99, 600):
            with self.assertRaises(ValueError):
                ReceiptHistory().returned(2, 1, k)
