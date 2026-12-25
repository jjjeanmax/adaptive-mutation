import unittest

from phase_run_support import SupportMonitor, MS, STEP, active_background, continuation
from phase_boundary import Lane, DELAY


LIMITS = (11*STEP, 37*STEP, 36*STEP, 36*STEP, 38*STEP, 34*STEP)


def pair(tick, group_size, gap, age, status=200):
    end = tick*STEP - DELAY
    lanes = (Lane(), Lane())
    for i in range(4):
        t = end - age - (3-i)*(gap+MS)
        lanes[0].groups.append((t-MS, t, group_size, status))
    return lanes, end


def feed(m, tick, q, frame=None, available=True):
    return m.step(tick, frame, q, available=available, recent=False)


class Support(unittest.TestCase):
    def test_strict_edges(self):
        for size, q in [(1, 3), (2, 4), (2, 1)]:
            for age in [STEP-1, STEP]:
                lanes, end = pair(40, size, 2*STEP, age)
                for sides in [lanes, lanes[::-1]]:
                    self.assertEqual(continuation(sides, end, q),
                                     (age < STEP, age >= STEP and q != 3))
                lanes[1].groups = lanes[0].groups[:]
                self.assertEqual(continuation(lanes, end, q), (False, False))
            for gap, status in [(2*STEP+1, 200), (2*STEP, 404)]:
                lanes, end = pair(40, size, gap, 1, status)
                self.assertEqual(continuation(lanes, end, q)[0], q == 3 and status == 200)

    def test_renewal_needs_positive_sightings(self):
        reader = SupportMonitor(LIMITS)
        for t in range(4, 40):
            self.assertEqual(feed(reader, t, 3), (3,)*5)
        self.assertEqual(feed(reader, 40, 3), (6,)*5)
        end = 41*STEP-DELAY
        events = [[end-i*40*MS, 200] for i in (4, 3, 2, 1)]
        parts = [dict(count=4, tail=events), dict(count=0, tail=[])]
        self.assertEqual(feed(reader, 41, 3, dict(until=end, parts=parts)), (6, 3, 6, 3, 3))
        self.assertEqual(feed(reader, 42, 3), (6,)*5)
        self.assertEqual(feed(reader, 43, 3, dict(until=end, parts=parts)), (6,)*5)
        self.assertFalse(reader.valid)
        self.assertEqual(feed(reader, 44, 5), (6,)*5)

    def test_repeated_triples(self):
        m = SupportMonitor(LIMITS)
        for t in range(4, 7):
            feed(m, t, 0)
        first = dict(count=1, tail=[[5*MS, 200]])
        def snap(t, times, count):
            return dict(until=t*STEP-DELAY, parts=[first, dict(
                count=count, tail=[[v*MS, 200] for v in times])])
        self.assertEqual(feed(m, 7, 6, snap(7, [300, 305, 310], 3)), (6,)*5)
        self.assertEqual(feed(m, 8, 6, snap(8, [310, 350, 355, 360], 6)), (6, 6, 0, 0, 0))
        self.assertEqual(feed(m, 9, 6, snap(9, [360, 405, 410, 415], 9)), (6, 6, 0, 0, 0))
        self.assertEqual(feed(m, 10, 6, snap(10, [415, 460, 465, 470], 12)), (6,)*5)
        self.assertTrue(active_background(m.base.lanes, 10*STEP-DELAY))
        self.assertTrue(m.valid)

    def test_loss_invalidates_extension(self):
        m = SupportMonitor(LIMITS)
        feed(m, 4, 0)
        self.assertEqual(feed(m, 5, 0, available=False), (6,)*5)
        self.assertEqual(m.base.series.last, 6)
        self.assertEqual(feed(m, 6, 6, dict(until=6*STEP-DELAY, parts=[None, None])), (6,)*5)
        self.assertTrue(m.valid)
