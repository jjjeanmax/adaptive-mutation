import unittest

from phase_request_idle_history import IdleHistory, LIMIT
from test_phase_request_read_history import get, Hint, Link


class IdleTest(unittest.TestCase):
    def test_strict_gap_with_two_members(self):
        for split in (False,True):
            h = IdleHistory(split=split)
            first = h.begin(0,(get('r'),),complete=True)
            after, = h.close((Link('r','u'),),{},verified=True)
            self.assertNotEqual(first.fields[0].query.before,after.after)
            next_group = h.begin(LIMIT,(get('s','u'),),complete=True)
            self.assertEqual(next_group.gaps,(False,))
            self.assertEqual(next_group.fields[0].query.before,after.after)
            h.close((Link('s','u'),),{},verified=True)
            group = h.begin(2*LIMIT+1,(get('x','u'),Hint('y','u','GET',1)),complete=True)
            self.assertEqual(group.gaps,(True,True))
            self.assertEqual(group.fields[0].query.before,group.fields[1].before)
            self.assertEqual(group.fields[1].before==after.after,not split)

    def test_rotation_does_not_resurrect(self):
        h = IdleHistory(split=True)
        h.begin(0,(get('a'),),complete=True)
        h.close((Link('a','s'),),{},verified=True)
        self.assertIsNone(h.begin(LIMIT+1,(get('c'),),complete=True))
        self.assertFalse(h.valid)

    def test_activity_is_local(self):
        h = IdleHistory(split=True)
        g = h.begin(0,(get('f'),get('g','n')),complete=True)
        h.close((Link('f','t'),Link('g','n')),{},verified=True)
        h.begin(LIMIT,(get('r'),),complete=True)
        h.close((Link('r','t'),),{},verified=True)
        z = h.begin(LIMIT+1,(get('m'),get('s','n')),complete=True)
        self.assertEqual(z.gaps,(False,True))
        self.assertEqual(g.fields[0].query.before,z.fields[0].query.before)
        self.assertNotEqual(g.fields[1].query.before,z.fields[1].query.before)

    def test_failure_retired(self):
        h = IdleHistory(split=True)
        h.begin(0,(get('a'),),complete=True)
        self.assertIsNone(h.close((Link('r','t'),),{},verified=True))
        self.assertIsNone(h.begin(1,(get('b'),),complete=True))
