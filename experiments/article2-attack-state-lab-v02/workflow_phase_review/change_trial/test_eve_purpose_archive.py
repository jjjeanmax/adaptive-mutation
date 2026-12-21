"""Falsification checks against the frozen one-receiver deployment."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from . import eve_purpose_score as s, eve_purpose_journals as j

ARCHIVE = Path(__file__).with_name('eve_purpose_measured')


class PurposeArchiveTest(TestCase):
    def setUp(self):
        self.rows = s.read(ARCHIVE / 'raw.jsonl')
        self.original = s.read(ARCHIVE / 'frozen.jsonl')

    def test_ceiling_and_shared_error(self):
        data = s.score(ARCHIVE)
        self.assertEqual([(x['max_correct'], x['n']) for x in data['empirical_ceiling']],
                         [(32, 64), (40, 64), (52, 64)])
        self.assertEqual(data['observed_control']['common']['agreement'],
                         dict(correct=0, wrong=4, unknown=4, late=0, not_observed=0))
        self.assertEqual(data['matched_parts']['retain'], {'3/0/0': 24, '3/3/0': 8})
        self.assertTrue(all(len(r['decision']['phases']) == 6 for r in self.rows))

    def test_interleaving_does_not_transfer_evidence(self):
        self.rows[0]['probe'] = self.rows[1]['probe']
        with self.assertRaises(ValueError):
            j.audit(ARCHIVE, self.rows)

    def test_result_must_match_even_if_both_copies_change(self):
        for log in (self.rows, self.original):
            log[0]['decision']['phases'] = ['q5']
        with self.assertRaises(ValueError):
            s.validate(self.rows, self.original)

    def test_after_the_fact_edits_fail(self):
        self.rows[0]['issued_ns'] += 1
        with self.assertRaises(ValueError):
            s.validate(self.rows, self.original)

    def test_attempt_cannot_precede_observation(self):
        self.rows[0]['attempts'][0]['at_ns'] = self.rows[0]['tick_ns']
        with self.assertRaises(ValueError):
            s.validate(self.rows, self.original)

    def test_missing_or_foreign_retained_object(self):
        read = j._load
        for missing in (True, False):
            def corrupt(path):
                data = read(path)
                if path.name == 'stored.jsonl':
                    if missing:
                        data.pop()
                    else:
                        data[0]['operation'] = data[1]['operation']
                return data
            with patch.object(j, '_load', corrupt), self.assertRaises(ValueError):
                j.audit(ARCHIVE, self.rows)

    def test_missing_outcome_is_not_a_negative(self):
        truth = j.audit(ARCHIVE, self.rows)
        blocked = [r for r in self.rows if not r['parts']]
        self.assertEqual(len(blocked), 96)
        for method in s.METHODS:
            counts = s.compare(blocked, truth, method, actual=True)
            self.assertEqual(counts['not_observed'], 96)
            self.assertEqual(counts['correct'], 0)

    def test_received_on_deadline_does_not_count(self):
        truth = j.audit(ARCHIVE, self.rows)
        row = next(r for r in self.rows if r['condition'] == 'direct' and r['policy'] == 'control')
        row['received_ns'] = row['start_ns'] + s.p.BUDGET
        self.assertEqual(s.compare([row], truth, 'agreement', actual=True)['late'], 1)
