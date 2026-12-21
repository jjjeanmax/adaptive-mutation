import json
from unittest import TestCase

from verify_public_clocks import OBS, measure


class PublicClocks(TestCase):
    def setUp(self):
        self.data = json.loads(OBS.read_bytes())['inputs']

    def test_denominators(self):
        actual = measure(self.data)
        rows = actual['steps']
        self.assertEqual(rows['listed'], rows['skipped']+rows['zero_duration']+rows['positive_duration'])
        self.assertEqual(rows['possible_wrong_links'], 238)
        self.assertEqual(rows['wrong_links_matching_number_and_start'], 30)
        self.assertEqual(rows['wrong_ref_accepted'], 0)
        self.assertEqual(actual['matching_start_histogram'], {'1':25, '2':20, '3':5})
        self.assertEqual(actual['jobs_at_visibility'], 6)

    def test_missing_check(self):
        target = self.data['jobs'][0]['id']
        self.data['checks'] = [r for r in self.data['checks'] if r['id'] != target]
        with self.assertRaises(ValueError):
            measure(self.data)

    def test_clock_mismatch(self):
        self.data['jobs'][0]['started_at'] = '2026-11-23T18:25:00Z'
        with self.assertRaises(ValueError):
            measure(self.data)

    def test_duplicate_step(self):
        job = self.data['jobs'][0]
        job['steps'].append(job['steps'][0])
        with self.assertRaises(ValueError):
            measure(self.data)

    def test_observation_at_end_is_not_active(self):
        job = self.data['jobs'][0]
        end = job['completed_at']
        job['steps'][0].update(started_at=end, completed_at='2026-11-23T18:30:00Z')
        with self.assertRaises(ValueError):
            measure(self.data)
