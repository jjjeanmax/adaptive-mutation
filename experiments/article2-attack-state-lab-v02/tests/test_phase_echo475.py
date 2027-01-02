import unittest

from phase_echo475 import Echo


class Toy:
    rows = [{op: (1 << (i + 2*j), {200: 0, 403: 1, None: 0})
             for j, op in enumerate('LR')} for i in range(2)]


class EchoTest(unittest.TestCase):
    def pair(self, **kw):
        x = Echo(Toy(), **kw)
        x.notice(4000, 0, 'L', 200)
        x.notice(4100, 4100, 'R', 403)
        return x

    def test_unknown_stays_joint(self):
        x = self.pair(recover=True)
        self.assertEqual(x.receipt(4200, 1, 5000, None), (5, 5, 2))
        self.assertEqual(x.receipt(4400, 0, 6000, 200), (1, 1, 1))
        self.assertEqual(x.notice(5000, 4900, 'L', 200), 3)
        self.assertEqual(x.receipt(5100, 1, 500, 200), (2, 3, 1))
        x.finish()

    def test_timing_tolerance(self):
        for d, timed, answer in ((2999, True, 4), (3000, True, 5), (0, False, 5)):
            self.assertEqual(self.pair(timed=timed).receipt(4200, 1, d, None)[0], answer)

    def test_previous_receipt(self):
        x = Echo(Toy())
        x.notice(4000, 0, 'R', 403)
        x.receipt(4100, 1, 5000, 403)
        self.assertEqual(x.notice(4500, 3000, 'L', 200), 1)
        with self.assertRaises(ValueError):
            x.receipt(5200, 1, 4000, 200)
        with self.assertRaises(ValueError):
            x.receipt(5300, 0, 4000, 200)

    def test_no_current_status_in_prediction(self):
        for recover, expected in ((True, 2), (False, 1)):
            x = Echo(Toy(), recover=recover)
            x.notice(100, 50, 'L', 403)
            self.assertEqual(x.receipt(120, 0, 70, None)[0], 1)
            x.notice(140, 130, 'L', 200)
            self.assertEqual(x.receipt(170, 0, 100, 200)[0], expected)
            x.finish()

    def test_no_silent_drops(self):
        with self.assertRaises(ValueError):
            self.pair().finish()
        with self.assertRaises(ValueError):
            self.pair().notice(4200, 4050, 'L', 403)
        with self.assertRaises(ValueError):
            self.pair().receipt(4100, 0, 4200, None)
        with self.assertRaises(ValueError):
            self.pair().receipt(5100, 1, 5000, 503)
