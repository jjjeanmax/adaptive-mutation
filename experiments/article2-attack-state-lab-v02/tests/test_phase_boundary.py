"""Check source permutations, missing watermarks and independent expiry rules."""
import unittest
from phase_boundary import Boundary, Lane, evidence, NAMES, MS


def part(values):
    return {'count': len(values), 'tail': [[t*MS, 200] for t in values[-4:]]}


def frame(tick, left, right):
    return dict(until=(tick*50-10)*MS, parts=[left, right])


def play(tick, engine, fresh, a, b):
    return engine.step(tick, [], frame(tick, a, b), fresh, True)


def group(t, size=1, status=200):
    return (t*MS, (t+5*(size-1))*MS, size, status)


class BoundaryTest(unittest.TestCase):
    def test_used_all_phases(self):
        for k in range(7):
            self.assertEqual(play(4, Boundary(), k, part([]), part([])), [k]*len(NAMES))

    def test_pause_is_not_data_loss(self):
        a = [10, 70, 130, 180]
        b = [201, 202, 203]
        x, y = Boundary(), Boundary()
        for tick in range(4, 8):
            left = part(a)
            right = part(b if tick > 4 else [])
            if tick == 7:
                left = None
            self.assertEqual(play(tick, x, 3, left, right), [3]*3)
            self.assertEqual(play(tick, y, 3, right, left), [3]*3)
        self.assertEqual(play(8, x, 3, part(a), part(b)), [0, 0, 6])
        self.assertEqual(play(8, y, 3, part(b), part(a)), [0, 0, 6])

    def test_absence_does_not_confirm_routine(self):
        groups = [group(i) for i in [40, 100, 160, 220]]
        for other in ([], [group(210, 3)], [group(380, 2)]):
            self.assertEqual(evidence(groups, other, 460*MS, 3, 3), (False, False))

    def test_stale_evidence(self):
        groups = [group(i) for i in [40, 100, 160, 220]]
        self.assertFalse(evidence(groups, [group(970, 3)], 990*MS, 6, 3)[0])
        self.assertFalse(evidence(groups, [group(390, 3)], 420*MS, 2, 3)[0])

    def test_denial_changes(self):
        g = [group(i, 1, 401) for i in (10, 60, 110)] + [group(170)]
        self.assertEqual(evidence(g, [], 190*MS, 2, 2), (False, True))
        self.assertEqual(evidence(g, [], 190*MS, 2, 1), (False, False))

    def test_expiry_only(self):
        g = [group(50*i, 2) for i in range(16)]
        self.assertEqual(evidence(g, [], 795*MS, 1, 1), (False, True))
        self.assertEqual(evidence(g, [], 794*MS, 1, 1), (False, False))
        self.assertEqual(evidence(g, [], 795*MS, 0, 1), (False, False))

    def test_gap_resets_history(self):
        x = Lane()
        x.advance(part([10, 70, 130, 180]), 190*MS)
        x.advance(part([10, 70, 130, 180, 191, 200, 201, 202, 204]), 240*MS)
        self.assertEqual(x.groups, [(200*MS, 204*MS, 3, 200)])
        self.assertEqual(x.run(), [])

    def test_no_self_confirmation(self):
        x = Boundary()
        for tick in range(4, 11):
            decision = play(tick, x, 3 if tick < 7 else 6, part([10, 70, 130, 180]),
                            part([201, 202, 203]) if tick >= 5 else part([]))
        self.assertEqual(decision[0], 6)
        self.assertEqual((x.at, x.recent), (6, 3))

    def test_overlap_corruption_persists(self):
        x = Boundary()
        play(4, x, 1, part([60]), part([]))
        self.assertEqual(play(5, x, 1, part([65]), part([])), [6]*3)
        self.assertEqual(play(6, x, 1, part([60]), part([])), [6]*3)

    def test_missing_service(self):
        self.assertEqual(Boundary().step(4, [], None, 2, False), [6]*3)

    def test_future_and_misordered_ticks(self):
        with self.assertRaises(ValueError):
            Boundary().step(4, [dict(received_s=.2, occurred_s=.19)], None, 1, True)
        with self.assertRaises(ValueError):
            Boundary().step(5, [], None, 0, True)
