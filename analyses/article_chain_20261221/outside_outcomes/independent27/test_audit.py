"""Regression checks for the public evidence eligibility audit."""
import json
import unittest

import audit


def inputs():
    return json.loads((audit.HERE/'aggregates.json').read_text('utf-8'))


class Eligibility(unittest.TestCase):
    def test_calendar_and_timestamp_differ(self):
        r = audit.classify(inputs())
        self.assertEqual((r['jobs']['rows_sharing_day'],
                          r['jobs']['rows_sharing_literal_timestamp']), (17,14))
        self.assertEqual((r['fleet']['rows_sharing_day'],r['fleet']['links']['both']), (4,4))
        self.assertEqual(r['catalog']['year']+r['catalog']['month'], 10329)

    def test_ledger_projects_away_source_strings(self):
        row = dict.fromkeys(audit.LEDGERS['fleet'].split(), 'private')
        row['date'] = '2026-09-10'
        self.assertNotIn('private', json.dumps(audit.ledger('fleet',json.dumps(row))))
        row['task_id'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'ledger fields'):
            audit.ledger('fleet',json.dumps(row))

    def test_missing_is_unassessed(self):
        data = inputs()
        self.assertEqual(audit.classify(data)['catalog']['kev_unknown'],15980)
        data['catalog']['kev']['False'] = 1
        data['catalog']['missing_kev'] -= 1
        with self.assertRaisesRegex(ValueError,'KEV'):
            audit.classify(data)

    def test_bins_changed(self):
        data = inputs()
        data['catalog']['date_lengths']['bin_edges'][-1] += 1
        with self.assertRaisesRegex(ValueError,'date bins'):
            audit.classify(data)

    def test_no_blind_time_split(self):
        x = audit.classify(inputs())['gx']
        self.assertTrue(x['test_dates_inside_train_range'])
        self.assertEqual(x['common_stage_rows'],543)
        self.assertEqual(x['train_labels_absent_in_test'],
                         ['language_corruption','scheduler_starvation'])

    def test_revision_and_completeness(self):
        with self.assertRaisesRegex(ValueError, 'revision'):
            audit.verify_asset('train', b'{}', 'wrong')
        with self.assertRaisesRegex(ValueError, 'checksum'):
            audit.verify_asset('train', b'{}', audit.GX_REV)
        with self.assertRaisesRegex(ValueError, 'partial'):
            audit.stats('{"partial": true}')
        data = inputs()
        data['gx']['test']['n'] += 1
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            audit.classify(data)

    def test_changed_task_metadata_requires_review(self):
        data = inputs()
        data['catalog']['columns'].append('task_id')
        with self.assertRaisesRegex(ValueError, 'new task fields'):
            audit.classify(data)
