"""Thresholds are integer inequalities on received timestamps."""
import unittest
from phase_local_pause import LocalPause, compare, MS


def frame(at, a, b):
    parts = [None if v is None else dict(count=len(v), tail=[[t*MS, 200] for t in v[-4:]])
             for v in (a, b)]
    return dict(until=(50*at-10)*MS, parts=parts)


class PauseTests(unittest.TestCase):
    def test_exact_thresholds(self):
        groups = [(85*i*MS, (85*i+5)*MS, 2, 200) for i in range(17)]
        end = groups[-1][1]
        for gap, expected in [(59, [4]*3), (60, [6,4,6]), (79, [6,4,6]), (80,[6]*3)]:
            self.assertEqual(compare(groups, [], end+gap*MS, 4, 4, [6,4,6]), expected)

    def test_does_not_restore_change_of_category(self):
        groups = [(85*i*MS, 85*i*MS, 1, 200) for i in range(4)]
        self.assertEqual(compare(groups, [], 260*MS, 2, 2, [6,2,6]), [6]*3)

    def test_positive_evidence_can_persist(self):
        for swap in (True, False):
            for missing, expected in [(0,[3]*3), (1,[0,3,3]), (2,[0,0,0])]:
                state = LocalPause()
                for tick in range(4, 9):
                    a, b = [10,70,130,180], [201,202,203] if tick > 4 else []
                    if tick == 8:
                        if missing == 0:
                            a = None
                        if missing == 1:
                            b = None
                    if swap:
                        a,b = b,a
                    row = state.step(tick, [], frame(tick, a, b), 3, True)
                self.assertEqual(row, expected)

    def test_expired_positive_cannot_confirm_pause(self):
        state = LocalPause()
        for tick in range(4, 11):
            a = [10,70,130,180]
            b = [] if tick == 4 else [201,202,203] if tick == 5 else None
            row = state.step(tick, [], frame(tick, a, b), 3, True)
        self.assertEqual(row, [3]*3)

    def test_bad_snapshot_remains_invalid(self):
        state = LocalPause()
        self.assertEqual(state.step(4, [], frame(4, [191], []), 2, True), [6]*3)
        self.assertEqual(state.step(5, [], frame(5, [210], []), 2, True), [6]*3)

    def test_no_service(self):
        self.assertEqual(LocalPause().step(4, [], None, 2, False), [6]*3)
