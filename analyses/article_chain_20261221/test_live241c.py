"""Audit only the recorded numeric controls."""
import copy
import json
import unittest

import score241c as s


class Seats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.read()
        cls.saved = json.loads(s.OUT.read_bytes())

    def test_exact_replay(self):
        self.assertEqual(s.pack(s.audit(self.data)),s.pack(self.saved))
        self.assertTrue(all(self.saved['checks'].values()))
        self.assertIsNone(self.saved['phase_accuracy'])

    def test_first_is_defined_by_execution(self):
        c = self.saved['counts']
        for mode in s.MODES:
            row = c[mode]
            self.assertEqual(row['n'],row['correct']+row['wrong']+row['lost'])
            self.assertEqual(c[mode+'/first']['n'],108)
            first = c[mode+'/actual_first']
            later = c[mode+'/actual_repeat']
            self.assertEqual((first['n'],first['all_six'],first['applied']),(60,60,0))
            self.assertEqual(later['n'],156)
            self.assertEqual(later['applied_wrong'],0)

    def test_opposite_cost_of_single_missing_sources(self):
        c = self.saved['counts']
        for mode,n in [('old',0),('local',24)]:
            self.assertEqual(c[mode+'/missing_accept']['correct'],n)
            self.assertEqual(c[mode+'/missing_work']['correct'],24-n)
            self.assertEqual(c[mode+'/missing_both']['bound'],0)

    def test_shared_error_remains_an_error(self):
        c = self.saved['counts']
        self.assertEqual(c['local/common_pair']['wrong'],0)
        self.assertEqual(c['old/common_pair']['wrong'],24)
        for mode in s.MODES:
            row = c[mode+'/common_all']
            self.assertEqual((row['wrong'],row['wrong_single'],row['gap_at_close']),(24,12,24))

    def test_no_result_in_projection(self):
        record = self.data['runs'][0]['records'][0]
        prefix = s.input_only(record['inputs'])
        self.assertEqual(set(prefix),{'issued','bind','accepted','entered','intake','work',
                                      'before','fields','seen','issue'})
        self.assertEqual(s.input_only({**record['inputs'],'closed':0,'actual':1234}),prefix)

    def test_reject_modified_timestamps_occupancy_or_mask(self):
        for kind in ('seat','who','mask','seal','receipt'):
            run = copy.deepcopy(self.data['runs'][0])
            event = run['records'][0]
            if kind=='seat':
                run['seats'][2][1]=1
            if kind=='who':
                event['actual']['who']=1
            if kind=='mask':
                event['masks']['local'][2]=1
            if kind=='seal':
                event['seal']='0'*64
            if kind=='receipt':
                event['actual']['read']=event['inputs']['sealed']
            with self.assertRaises(ValueError):
                s.audit(dict(self.data,runs=[run,*self.data['runs'][1:]]))


if __name__ == '__main__':
    unittest.main()
