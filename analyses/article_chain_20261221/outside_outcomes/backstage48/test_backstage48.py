import json
import unittest
from unittest.mock import patch

import source
import verify


class Linking(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(verify.SNAPSHOT.read_text(encoding='utf-8'))

    def test_exact_precision(self):
        a = source.nanos('2026-01-01T00:00:01.576688949Z')
        self.assertEqual(a - source.nanos('2026-01-01T00:00:00Z'), 1576688949)
        with self.assertRaises(ValueError):
            source.nanos('2026-01-01T00:00:01.576688949')

    def test_half_open(self):
        job = {'gh': [10, 12]}
        self.assertFalse(verify.covers(job, 'gh', 9))
        self.assertTrue(verify.covers(job, 'gh', 10))
        self.assertFalse(verify.covers(job, 'gh', 12))

    def test_reported(self):
        values = verify.verify(self.data)['reported']
        self.assertEqual(values['gh'], values['source'])
        self.assertEqual(values['gh'], dict(
            runs=10, jobs=20, visible=20, cancelled=2,
            same_start=20, same_end=19, same_status=19, rows=712,
            inside=712, unique_run=91, unique_all=19, matched=19,
            matched_jobs=19, matched_cancelled=1, matched_unique=0, matched_inside=19))
        for mode, expected in [('expanded', (712, 86)), ('contracted', (704, 92))]:
            out = values[mode]
            self.assertEqual((out['inside'], out['unique_run']), expected)
            self.assertEqual((out['matched_inside'], out['matched_unique']), (19, 0))

    def test_incomplete_is_not_a_control(self):
        out = verify.verify(self.data)['earlier']['gh']
        self.assertEqual((out['jobs'], out['visible'], out['rows']), (6, 2, 54))
        self.assertEqual((out['matched'], out['inside'], out['unique_run']), (0, 54, 12))

    def test_snapshot_mutation(self):
        self.data['reported'][0][0]['events'][0] += 1
        with self.assertRaises(ValueError):
            verify.verify(self.data)

    def test_neighbour_is_not_a_match(self):
        t = '2026-01-01T00:00:01Z'
        jobs = [dict(id=i, run_id=1, started_at=t, completed_at=t, conclusion='success')
                for i in (2, 3)]
        public = {i: dict(startedAt=t, completedAt=t, conclusion='success', steps=[])
                  for i in (2, 3)}
        public[2]['steps'].append(dict(stepUrl='https://github.com/backstage/backstage/'
                                      'actions/runs/1/job/3#step:1:1'))
        reply = json.dumps(dict(jobs=jobs, total_count=2))
        with patch.object(source, 'metadata', return_value=reply), \
                patch.object(source, 'observed', return_value=public):
            with self.assertRaisesRegex(ValueError, 'different job'):
                source.jobs(1, None, 'reported')

    def test_duplicate_job(self):
        row = dict(jobId=1, startedAt='t', steps=[])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            source.observed(json.dumps([row, row]))


if __name__ == '__main__':
    unittest.main()
