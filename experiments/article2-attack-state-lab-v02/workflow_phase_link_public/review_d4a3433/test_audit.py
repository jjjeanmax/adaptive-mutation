import unittest
from unittest.mock import patch

from ..pan_edits.audit import analyze
from ..pan_edits.blind import build_tables
from ..pan_edits.test_audit import example
from .audit import pan_summary, primary_pan


class ReviewAuditTests(unittest.TestCase):
    def setUp(self):
        edits, gold, ballots = example()
        # A surplus ordinary edit on the mixed page, with its own independently voted row.
        edits.append(dict(edits[0], editid='4', oldrevisionid='20', newrevisionid='22'))
        gold.append(dict(gold[0], editid='4'))
        ballots.extend([dict(b, editid='4') for b in ballots if b['editid'] == '1'])
        self.tables = {'edits.csv': edits, 'gold-annotations.csv': gold, 'annotations.csv': ballots}
        summary, pairs = analyze(edits, gold, ballots)
        self.saved = {'summary': summary, 'pairs': pairs}

    def test_pair_sampling_and_page_majority_use_different_denominators(self):
        inputs = pan_summary(self.saved)
        primary = primary_pan(self.tables, self.saved)
        self.assertEqual(primary['retained_rows_on_mixed_pages_before_pairing'], 3)
        self.assertEqual(inputs['paired_rows'], 2)
        self.assertEqual(inputs['constant_regular_correct_paired'], 1)
        self.assertEqual(primary['retrospective_page_majority_correct_retained'], 3)
        self.assertEqual(inputs['retrospective_page_majority_correct_retained'], 3)

    def test_votes_and_join_key_stay_out_of_features(self):
        observations, labels = build_tables(self.saved['pairs'])
        for field in ('votes', 'join_key', 'row_index'):
            with self.subTest(field=field):
                injected = dict(observations[0], features=dict(observations[0]['features'], **{field: 1}))
                with patch(__package__ + '.audit.build_tables', return_value=([injected, observations[1]], labels)):
                    with self.assertRaisesRegex(ValueError, 'unexpected input'):
                        pan_summary(self.saved)
