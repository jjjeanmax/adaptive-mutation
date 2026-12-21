from unittest import TestCase

from . import eve_linked_score as report


class LinkedTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = report.load()

    def test_first_and_renewed(self):
        arms = report.score(self.data)['arms']
        for name,expected in [('first',16),('repeat',64)]:
            self.assertEqual(arms[name]['counts']['authorized_complete'],expected)
            self.assertEqual(arms[name]['counts']['withdrawn_complete'],0)
        self.assertEqual(arms['initial']['counts']['q0_but_withdrawn_at_gate'],128)

    def test_foreign_or_missing_never_reuses_first_registration(self):
        for row in self.data['ticks']:
            if row['sources'] and row['sources']['right'] in ('foreign_or_invalid','missing'):
                self.assertNotEqual(row['decision']['phases'],['q0'])

    def test_detect_mismatched_results(self):
        first, *rest = self.data['repeat_closed']
        logs = dict(self.data,repeat_closed=[dict(first,complete=not first['complete']),*rest])
        with self.assertRaisesRegex(ValueError,'gate and outcome'):
            report.outcomes(logs,'repeat')
        tick = dict(self.data['ticks'][0],issued_ns=1)
        with self.assertRaisesRegex(ValueError,'gate mismatch'):
            report.reproduce(dict(self.data,ticks=[tick]))
        with self.assertRaisesRegex(ValueError,'incomplete'):
            report.reproduce(dict(self.data,calls=[]))
