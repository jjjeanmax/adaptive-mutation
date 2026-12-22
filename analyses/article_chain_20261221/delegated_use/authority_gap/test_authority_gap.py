"""Software controls for the counterfactual replay. No guest or service access."""
import json
import sqlite3
import unittest

if __package__:
    from . import replay
else:
    import replay


class AuthorityGapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay.replay(replay.checked_archive())
        cls.table = cls.report['comparisons']

    def test_pinned_outcomes_and_complete_denominators(self):
        self.assertEqual(self.report, json.loads((replay.HERE / 'result.json').read_bytes()))
        self.assertEqual((self.report['permitted'], self.report['forbidden']), (54, 426))
        self.assertEqual(len(self.table), 9)
        for policies in self.table.values():
            self.assertEqual(set(policies), set(replay.POLICIES))
            for kept, lost, forbidden in policies.values():
                self.assertEqual(kept + lost, 54)
                self.assertIn(forbidden, range(427))

    def test_silent_recipient_loss_needs_more_than_generation(self):
        cells = self.table['silent/current']
        self.assertEqual(cells['local'], [54, 0, 162])
        self.assertEqual(cells['generation'], [54, 0, 108])
        self.assertEqual(cells['joint'], [54, 0, 0])

    def test_common_loss_and_detected_unavailability_are_different(self):
        self.assertEqual(self.table['silent/silent']['joint'], [54, 0, 162])
        self.assertEqual(self.report['joint_forbidden_both_silent'], dict(early=54, late=54, replacement=54))
        for mode, policies in self.table.items():
            if 'missing' in mode:
                self.assertEqual(policies['joint'], [0, 54, 0])

    def test_same_operation_and_both_permissions_are_required(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('CREATE TABLE delivered(payload)')
        req = dict(op='a', selected=True, actual='lookup', payload='test')
        good = ('a', 1, 1, 'lookup')
        for bad in [('b', 1, 1, 'lookup'), ('a', 0, 1, 'lookup'),
                    ('a', 1, 2, 'lookup'), ('a', 1, 1, 'retain')]:
            self.assertFalse(replay.transfer(db, req, good, bad, 'joint'))
            self.assertFalse(replay.transfer(db, req, bad, good, 'joint'))
        self.assertFalse(replay.transfer(db, dict(req, selected=False), good, good, 'joint'))
        self.assertTrue(replay.transfer(db, req, good, good, 'joint'))
        self.assertEqual(db.execute('SELECT * FROM delivered').fetchall(), [('test',)])


if __name__ == '__main__':
    unittest.main()
