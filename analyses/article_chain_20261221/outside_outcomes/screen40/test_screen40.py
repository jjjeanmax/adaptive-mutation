from copy import deepcopy
import json
from unittest import TestCase
from unittest.mock import patch

from check import HERE, overlaps, summarize
import overlap


class TestScreening(TestCase):
    def setUp(self):
        snapshot = json.loads((HERE/'public.json').read_bytes())
        self.rows = snapshot['records']
        self.index = snapshot['index']

    def test_calendar(self):
        view = summarize(self.rows)
        self.assertEqual(view['incident_to_first_ms'],65)
        self.assertEqual(view['first_to_update_ms'],66181803)
        self.assertEqual(view['update_to_resolved_ms'],266108756)
        self.assertEqual(view['first_to_resolved_ms'],332290559)

    def test_same_version_different_boundaries(self):
        releases = summarize(self.rows)['releases']
        self.assertEqual([r['job_duration_ms'] for r in releases], [8000,5000,7000])
        self.assertEqual([r['during_status'] for r in releases], [False,True,False])
        self.assertEqual([r['registry_minus_end_ms'] for r in releases], [15382,1359,-10935])
        self.assertEqual(releases[-1]['registry_minus_start_ms'],-3935)
        self.assertTrue(all(r['github_within'] and not r['registry_within'] for r in releases))

    def test_invalid_times_and_jobs(self):
        for field in ('job_end','run'):
            damaged = deepcopy(self.rows)
            r = damaged['runs'][1]
            r[field] = r['job_start'] if field == 'job_end' else 0
            with self.assertRaises(ValueError):
                summarize(damaged)

    def test_operator_time_and_index(self):
        result = overlaps(self.index, self.rows)
        self.assertEqual([self.index[k] for k in ('names','pairs','matched_names','matched_pairs')],
                         [3025,3323,19,33])
        self.assertEqual(result['by_day'],{'2026-05-27':2,'2026-07-07':31})
        self.assertEqual([result[k] for k in ('before','during','after','unavailable')], [0,0,33,0])

    def test_missing_and_endpoint_times(self):
        index = dict(matched_pairs=4,created=[self.rows['started'], self.rows['updates'][0][0],
                                              self.rows['resolved']])
        result = overlaps(index, self.rows)
        self.assertEqual([result[k] for k in ('before','during','after','unavailable')], [1,1,1,1])

    def test_catalog_match_uses_id_and_date(self):
        parent = dict(report_id='a',report_date_utc='2026-05-13T04:05:06Z',disposition='included')
        copy = dict(parent,in_transluce_v5='true',timestamp_precision='second',matched_queries='x')
        new = dict(copy,in_transluce_v5='false',report_id='b')
        with patch.object(overlap,'rows',side_effect=[[parent], [copy,new]]):
            out = overlap.collect()
            self.assertEqual(out['additional_sharing_second_with_included'],1)
            self.assertEqual([out['previous'],out['combined']],[1,2])
        for bad in ([copy,copy], [new], [dict(copy,report_date_utc='2026-05-13T04:05:07Z')],
                    [dict(copy,in_transluce_v5='false')]):
            with patch.object(overlap,'rows',side_effect=[[parent],bad]), self.assertRaises(ValueError):
                overlap.collect()
