"""Synthetic traces and frozen BPI aggregates. No archive required."""
import json
import unittest

from bpi159 import Event
import bpi275 as b


def trace(*events):
    return [Event(t, kind, f'private-{i}') for i, (t, kind) in enumerate(events)]


class RevisionTests(unittest.TestCase):
    def test_strict_prefix_even_if_grant_and_use_tied(self):
        events = trace((1, 'submit'), (2, 'grant'), (3, 'reject'), (4, 'submit'),
                       (5, 'grant'), (5, 'use'))
        r = b.replay(events)
        self.assertEqual(r, b.replay(events[::-1]))
        self.assertEqual(r['tied_probe'], 1)
        self.assertEqual(r['grants_in_both_adjacent_revisions'], 1)
        self.assertEqual(r['carry_latest'], 1)
        self.assertEqual(r['carry_reset_submit'], 0)
        self.assertEqual(r['carry_missing_submit'], 1)
        self.assertEqual(r['carry_missing_submit_reset_reject'], 0)
        alt = b.replay(events[:4] + trace((5, 'reject')))
        for key in b.KEYS:
            if key.startswith('carry_'):
                self.assertEqual(r[key], alt[key])
        self.assertEqual(alt['grants_in_both_adjacent_revisions'], 0)

    def test_rejection_before_grant_does_not_invalidate_later_grant(self):
        events = trace((1, 'submit'), (2, 'reject'), (3, 'grant'), (4, 'submit'),
                       (5, 'reject'))
        self.assertEqual(b.replay(events)['carry_missing_submit_reset_reject'], 1)
        self.assertFalse(b.carry(events[:3] + trace((3, 'reject')), reset_reject=True))

    def test_only_one_marker_masked(self):
        events = trace((1, 'submit'), (2, 'grant'), (3, 'submit'), (4, 'submit'),
                       (5, 'grant'), (6, 'submit'))
        r = b.aggregate([events])
        self.assertEqual(r['resubmissions'], 3)
        self.assertEqual(r['probes'], 1)
        self.assertEqual(r['next_submit_without_probe'], 1)
        self.assertEqual(r['end_without_probe'], 1)
        self.assertEqual(r['carry_latest'], 1)
        self.assertEqual(r['carry_missing_submit'], 0)
        self.assertEqual(r['grants_in_both_adjacent_revisions'], 0)

    def test_no_order_for_tied_boundary_or_grants(self):
        events = trace((1, 'submit'), (2, 'submit'), (2, 'grant'), (3, 'use'))
        self.assertEqual(b.replay(events)['tied_boundary'], 1)
        self.assertEqual(b.replay(events)['probes'], 0)
        tied = trace((1, 'submit'), (2, 'grant'), (2, 'grant'), (3, 'submit'), (4, 'use'))
        self.assertEqual(b.replay(tied)['carry_latest'], 0)
        self.assertEqual(b.replay(tied)['carry_missing_submit'], 0)

    def test_same_document_only_and_no_identifiers(self):
        r = b.aggregate([trace((1, 'submit'), (2, 'grant')),
                         trace((1, 'submit'), (3, 'submit'), (4, 'use')), []])
        self.assertEqual((r['documents'], r['revised_documents'], r['probes']), (3, 1, 1))
        self.assertEqual(r['carry_latest'], 0)
        self.assertNotIn('private-', json.dumps(r))

    def test_adjacent_pairs_can_share_a_document(self):
        events = trace((1, 'submit'), (2, 'grant'), (3, 'submit'), (4, 'grant'),
                       (5, 'submit'), (6, 'grant'))
        r = b.replay(events)
        self.assertEqual(r['grants_in_both_adjacent_revisions'], 2)
        self.assertEqual(r['documents_with_grant_pair'], 1)

    def test_archive_totals(self):
        saved = json.loads(b.OUT.read_text(encoding='utf-8'))
        self.assertIsNone(saved['phase_labels'])
        self.assertIsNone(saved['delivery'])
        r = saved['pooled']
        self.assertEqual(set(r), set(b.KEYS))
        self.assertEqual(set(saved['logs']), set(b.PINS))
        for key in b.KEYS:
            self.assertEqual(r[key], sum(row[key] for row in saved['logs'].values()))
        self.assertEqual((r['documents'], r['revised_documents'], r['resubmissions']),
                         (17386, 1630, 1856))
        self.assertEqual((r['probes'], r['grants_in_both_adjacent_revisions']), (1852, 82))
        self.assertEqual(r['documents_with_grant_pair'], 76)
        self.assertEqual((r['carry_latest'], r['carry_reset_submit'],
                          r['carry_missing_submit'], r['carry_missing_submit_reset_reject']),
                         (90, 0, 86, 0))


if __name__ == '__main__':
    unittest.main()
