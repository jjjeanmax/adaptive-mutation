"""Fail closed on altered chronology, enrollment, lookups, outcomes and policy effects."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from . import eve_effect_score as audit, eve_effect_journals as journals

ARCHIVE = Path(__file__).with_name('eve_effect_measured')


class EffectArchiveTest(TestCase):
    def setUp(self):
        self.rows = audit.lines(ARCHIVE / 'raw.jsonl')
        self.frozen = audit.lines(ARCHIVE / 'frozen.jsonl')

    def test_decision_replay_with_all_raw_data(self):
        audit.validate(self.rows, self.frozen)
        audit.check_lookups(ARCHIVE, self.rows)
        roles, completed = journals.verify_effect(ARCHIVE, self.rows)
        self.assertEqual(len(completed), 256)
        self.assertEqual(len(roles), 256)

    def test_query_cannot_be_substituted(self):
        row = next(r for r in self.rows if r['queries'])
        row['queries'][0]['reply']['lookup'] = row['transfers'][0]['source']['nonce']
        with self.assertRaises(ValueError):
            audit.check_lookups(ARCHIVE, self.rows)

    def test_edited_after_freeze(self):
        self.rows[0]['tick_ns'] += 1
        with self.assertRaises(ValueError):
            audit.validate(self.rows, self.frozen)

    def test_replay_does_not_trust_two_copies(self):
        self.rows[0]['result']['latest']['phase'] = 'q2'
        self.frozen[0]['result']['latest']['phase'] = 'q2'
        with self.assertRaises(ValueError):
            audit.validate(self.rows, self.frozen)

    def test_incomplete_operation_may_not_be_marked_complete(self):
        read = journals._outcomes

        def forged(path):
            rows = read(path)
            if path.name.endswith('_closed.jsonl'):
                next(row for row in rows if not row['complete'])['complete'] = True
            return rows

        with patch.object(journals, '_outcomes', forged), self.assertRaises(ValueError):
            journals.verify_effect(ARCHIVE, self.rows)

    def test_no_outcome_on_missing_close(self):
        with patch.object(journals, '_outcomes', return_value=[]), self.assertRaises(ValueError):
            journals.verify_effect(ARCHIVE, self.rows)

    def test_enforced_policy_and_actual_transfers_must_match(self):
        self.rows[0]['hold'] = not self.rows[0]['hold']
        with self.assertRaises(ValueError):
            audit.validate(self.rows, self.frozen)
        with self.assertRaises(ValueError):
            journals.verify_effect(ARCHIVE, self.rows)
