import unittest

from phase_case_specificity_fit420 import Fit, Alert, LABELS, without_roles, bucket


class TestSpecificityFit(unittest.TestCase):
    def setUp(self):
        self.user = Alert('c', 'a', (('user', 'x'),))
        self.peer = Alert('c', 'a', (('user', 'y'),))
        self.counts = (1000, 100, 100, 20)

    def test_partial_input(self):
        f = Fit()
        f.add(((self.user, self.counts),), LABELS[0])
        m = f.freeze()
        base = m.predict(self.user, self.counts)
        self.assertEqual(m.predict(self.user, None), (base[0],)*4)
        self.assertEqual(m.predict(self.peer, self.counts)[0], m.predict(self.peer, None)[-1])

    def test_frequency_and_tail(self):
        f = Fit()
        f.add(((self.user, self.counts),), LABELS[0])
        f.add(((self.user, (1000, 200, 200, 20)),), LABELS[1])
        m = f.freeze()
        a = m.predict(self.user, self.counts)
        b = m.predict(self.user, (1000, 200, 200, 20))
        self.assertEqual(a[:3], b[:3])
        self.assertGreater(a[3][0], b[3][0])
        self.assertAlmostEqual(a[3][0], (a[2][0]*20+1)/21)
        for p in (*a, *b):
            self.assertAlmostEqual(sum(p), 1.0)

    def test_bad_signal_does_not_change_fit(self):
        f = Fit()
        f.add(((self.user, self.counts),), LABELS[1])
        for bad in ((1000, 100, 100, 101), (1, 1, 1, False), (1, 0), (1.0, 1, 1, 1)):
            with self.assertRaises(ValueError):
                f.add(((self.user, self.counts), (self.peer, bad)), LABELS[0])
        self.assertEqual(list(f.layers[2].values()), [[0.0, 1.0, 0.0]])

    def test_no_role(self):
        self.assertEqual(without_roles(self.user), without_roles(self.peer))
        a = Alert('c', 'a', (('user', 'x'), ('user', 'y')))
        self.assertEqual(without_roles(a), without_roles(self.peer))

    def test_weight_and_frozen(self):
        f = Fit()
        f.add(((self.user, self.counts), (self.peer, self.counts)), LABELS[1])
        obj = f.freeze()
        before = obj.predict(self.user, self.counts)
        for layer in obj.layers:
            self.assertEqual(list(layer.values()), [(0., .5, 0.)]*2)
        f.add(((self.user, self.counts),), LABELS[0])
        self.assertEqual(obj.predict(self.user, self.counts), before)
        self.assertNotEqual(f.freeze().predict(self.user, self.counts), before)

    def test_bins(self):
        self.assertEqual([bucket(x) for x in (0, 1, 2, 3, 4, 15, 16, 63, 64, 255, 256)],
                         [0, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6])
