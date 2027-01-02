import unittest

from phase_reserve486e import Calibration, METHODS


def model():
    cal = Calibration()
    cal.add('r04', 0, [[('G', 0), ('C', 1)], [('G', 0), ('C', 1)]])
    cal.add('r04', 1, [[('D', 0), ('C', 3)]])
    cal.add('r05', 0, [[('G', 0), ('C', 0)]])
    cal.add('r05', 1, [[('G', 0), ('C', 0)]])
    return cal


class ReserveTests(unittest.TestCase):
    def test_primary_is_unchanged(self):
        s = model().freeze().stream()
        self.assertEqual(s.issue('G', 'G', 3, 1), (3,) * len(METHODS))
        self.assertEqual(s.issue('C', None, 2, 1), (2,) * len(METHODS))

    def test_distinct_records_not_lines_for_support(self):
        g = model().freeze()
        self.assertEqual(g.tables[0]['G', 'C'], (2, 1))
        self.assertEqual(g.masks(('G', 'C')), (3, 3, 3, 11))
        self.assertEqual(g.masks(('D', 'C')), (8, 9, 11, 11))

    def test_always_expands_and_never_uses_result_as_input(self):
        a = model().freeze().stream()
        b = model().freeze().stream()
        a.issue('G', None, 3, 2)
        b.issue(None, 'G', 8, 1)
        expected = (8, 12, 11, 11, 11, 11)
        self.assertEqual(a.issue(None, 'C', 8, 4), expected)
        self.assertEqual(b.issue(None, 'C', 8, 4), expected)
        for mask in range(1, 64):
            self.assertTrue(all(x & mask == mask for x in a.issue(None, 'G', mask, 2)))

    def test_missing_does_not_invent_or_bridge_an_operation(self):
        s = model().freeze().stream()
        s.issue('D', None, 1, 1)
        self.assertEqual(s.issue(None, None, 0, 0), (0,) * len(METHODS))
        self.assertEqual(s.issue(None, 'C', 2, 2), (2, 2, 11, 11, 11, 11))

    def test_unknown_suffix_and_unseen_operation(self):
        self.assertEqual(model().freeze().masks(('H', 'D', 'C')), (8, 9, 11, 11))
        self.assertEqual(model().freeze().masks(('O',)), (63, 63, 63, 63))

    def test_bad_training_never_updates_table(self):
        cal = model()
        for source, j, label in (('r06', 1, 0), ('r04', 0, 0), ('r04', 8, True),
                                 ('r04', 8, 6), ('r05', -1, 1)):
            with self.assertRaises(ValueError):
                cal.add(source, j, [[('R', label)]])
        self.assertNotIn(('R',), cal.freeze().tables[0])
        with self.assertRaises(ValueError):
            Calibration().freeze()

    def test_freeze_is_a_snapshot(self):
        cal = model()
        guard = cal.freeze()
        cal.add('r04', 4, [[('G', 0), ('C', 2)]])
        self.assertEqual(guard.tables[0]['G', 'C'], (2, 1))
        with self.assertRaises(TypeError):
            guard.tables[0]['G', 'C'] = (1, 5)

    def test_invalid_operation_or_mask_does_not_advance(self):
        s = model().freeze().stream()
        s.issue('D', None, 1, 1)
        for args in ((None, None, 1, 1), ('G', 'D', 1, 2), ('D', None, 64, 2),
                     ('C', None, 0, 0), ('G', 'G', True, 1), (None, 'L', 1, 2)):
            with self.assertRaises(ValueError):
                s.issue(*args)
        self.assertEqual(s.issue(None, 'C', 8, 2), (8, 10, 8, 9, 11, 11))


if __name__ == '__main__':
    unittest.main()
