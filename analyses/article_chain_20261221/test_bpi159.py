"""Only invented events and saved aggregates. Raw BPI archives are optional."""
import json
from itertools import permutations
import unittest

import bpi159 as b


def row(t, kind):
    return b.Event(t, kind, kind + '-' + str(t))


def revised():
    return [row(1, 'submit'), row(2, 'grant'), row(3, 'reject'),
            row(4, 'submit'), row(5, 'grant'), row(65, 'use')]


class ApprovalTests(unittest.TestCase):
    def test_strict_cut_at_use_and_no_future(self):
        before = [row(1, 'submit'), row(5, 'use')]
        flags, result = b.replay(before + [row(5, 'grant')])
        self.assertEqual(flags['tied_only'], 1)
        self.assertEqual(result['clean', 'latest'], 'unknown')
        self.assertEqual(result['clean', 'revision'], 'unknown')
        self.assertEqual(b.replay(before), b.replay(before + [row(6, 'grant'), row(7, 'submit')]))

    def test_same_document_required(self):
        a = [row(1, 'submit'), row(2, 'grant')]
        r = b.aggregate([a, [row(1, 'submit'), row(4, 'use')]])
        self.assertEqual(r['counts']['without_request'], 1)
        self.assertEqual(r['counts']['requests'], 1)
        self.assertEqual(r['counts']['no_grant_by_request'], 1)
        self.assertEqual(r['comparisons']['clean']['latest']['unknown'], 1)
        self.assertEqual(r['comparisons']['clean']['revision']['unknown'], 1)
        self.assertNotIn('grant-2', json.dumps(r))

    def test_repeated_application(self):
        f, v = b.replay(revised())
        self.assertEqual((f['loss_cases'], f['resubmitted'], f['supported']), (1, 1, 1))
        for mode, pair in {
            'clean': ('matches', 'matches'),
            'delay60': ('stale', 'unknown'),
            'lost_grant': ('stale', 'unknown'),
            'lost_suffix': ('stale', 'stale'),
            'reported_gap': ('stale', 'unknown'),
        }.items():
            self.assertEqual(tuple(v[mode, rule] for rule in b.RULES), pair)
        _, after = b.replay(revised()[:-1] + [row(66, 'use')])
        self.assertEqual(after['delay60', 'revision'], 'matches')

    def test_untouched_controls_and_permutations(self):
        trace = [row(1, 'submit'), row(3, 'grant'), row(4, 'use')]
        for records in permutations(trace):
            f, v = b.replay(records)
            self.assertEqual(f['loss_cases'], 0)
            for mode in ('lost_grant', 'lost_suffix', 'reported_gap'):
                self.assertEqual(v[mode, 'revision'], 'matches')
                self.assertEqual(v[mode, 'latest'], 'matches')

    def test_rejection_or_revision_invalidates_previous_grant(self):
        for kind in ('submit', 'reject'):
            _, v = b.replay([row(1, 'submit'), row(2, 'grant'), row(3, kind), row(4, 'use')])
            self.assertEqual(v['clean', 'latest'], 'unconfirmed')
            self.assertEqual(v['clean', 'revision'], 'unknown')

    def test_unordered_seconds_and_no_ordering_by_reference(self):
        tied = [row(1, 'submit'), row(1, 'grant')]
        for prefix in (tied, list(reversed(tied))):
            self.assertIsNone(b.predict(prefix)[1])
            self.assertIsNone(b.audit_reference(prefix))
        duplicates = [row(1, 'submit'), row(2, 'grant'), b.Event(2, 'grant', 'different')]
        self.assertEqual(b.predict(duplicates), (None, None))
        self.assertIsNone(b.audit_reference(duplicates))
        self.assertEqual(b.predict([row(1, 'submit'), row(2, 'grant')], complete=False),
                         ('grant-2', None))

    def test_multiple_uses_not_in_protocol(self):
        with self.assertRaises(ValueError):
            b.replay(revised() + [row(66, 'use')])

    def test_two_approvals_for_one_revision_do_not_confirm_a_unique_basis(self):
        prefix = [row(1, 'submit'), row(2, 'grant'), row(3, 'grant')]
        self.assertEqual(b.predict(prefix), ('grant-3', None))
        self.assertIsNone(b.audit_reference(prefix))
        flags, result = b.replay(prefix + [row(4, 'use')])
        self.assertEqual(flags['other_ambiguous'], 1)
        self.assertEqual(result['clean', 'latest'], 'unconfirmed')

    def test_submission_tied_with_a_grant_and_rejection_after_grant(self):
        for conflict in (row(3, 'submit'), row(4, 'reject')):
            prefix = [row(1, 'submit'), row(3, 'grant'), conflict]
            self.assertIsNone(b.predict(prefix)[1])
            self.assertIsNone(b.audit_reference(prefix))

    def test_snapshot_denominators(self):
        saved = json.loads((b.HERE / 'bpi159.json').read_text(encoding='utf-8'))
        combined = saved['pooled']
        self.assertEqual(combined['counts']['requests'], 16343)
        self.assertEqual(combined['counts']['supported'], 16312)
        self.assertEqual(combined['counts']['loss_cases'], 78)
        for group in [*saved['logs'].values(), combined]:
            for mode in b.MODES:
                for rule in b.RULES:
                    counts = group['comparisons'][mode][rule]
                    self.assertEqual(sum(counts.values()), group['counts']['requests'])
                    self.assertEqual(set(counts), set(b.CATEGORIES))
        for mode in b.MODES:
            for rule in b.RULES:
                for k, n in combined['comparisons'][mode][rule].items():
                    self.assertEqual(n, sum(g['comparisons'][mode][rule][k] for g in saved['logs'].values()))


if __name__ == '__main__':
    unittest.main()
