"""Only diagnostic code sees the time of the true phase change."""
import unittest
import boundary107 as b


class BoundaryTests(unittest.TestCase):
    def row(self, phase_start, arrival=210, code=1, times=(211,)):
        # Test fixture uses milliseconds, analysis uses nanoseconds.
        scale = 1_000_000
        end = 211 * scale
        times = [n*scale for n in times]
        start = phase_start*scale
        occurred = 190*scale
        clock = [arrival*scale], [occurred], [-1, occurred]
        key = ('x',2,0)
        calls = [(200*scale, end, code, 0, code)]
        return b.inspect(calls, [[0,0,0,1,1]], times, clock,
                         [0,start],[0,2],'x',{key})[key]

    def test_strictly_prior_to_cut(self):
        self.assertEqual(self.row(190,199)['same_q1_immediate_visible'],1)
        self.assertEqual(self.row(190,200)['same_q1_during_processing'],1)
        self.assertEqual(self.row(190,211)['same_q1_none_by_receipt'],1)

    def test_reference_change(self):
        for start in (200,205,211):
            c = self.row(start)
            self.assertEqual(c['same_interval'],0)
            self.assertEqual(c['all_later_interval'],1)

    def test_unknown_counts(self):
        c = self.row(190,code=6)
        self.assertEqual((c['n'],c['unknown'],c['wrong']),(1,1,0))

    def test_reject_changed_receipt(self):
        with self.assertRaises(ValueError):
            self.row(190,times=(210,))
