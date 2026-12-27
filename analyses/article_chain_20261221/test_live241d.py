"""Audit only the recorded numeric controls."""
import copy
import json
import unittest

import score241d as s


class LocalSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.read()
        cls.saved = json.loads(s.OUT.read_bytes())

    def test_exact_replay(self):
        self.assertEqual(s.pack(s.audit(self.data)),s.pack(self.saved))
        self.assertTrue(all(self.saved['checks'].values()))
        self.assertIsNone(self.saved['phase_accuracy'])

    def test_prior_fields_only(self):
        entry = self.data['runs'][0]['records'][0]
        t,local = entry['inputs'],entry['local']
        prefix = s.local_prefix(t,local)
        self.assertEqual(set(prefix),{'source','local_seen','local_issue','accepted','entered',
                                      'intake','before','fields'})
        # The transmitted copy, final record, scenario and role cannot set the original slot.
        self.assertEqual(prefix,s.local_prefix(dict(t,work=[99,99],closed=0),
                                               dict(local,actual=0,seal='0',case='test')))

    def test_owner_defined_by_array_not_intent(self):
        for mode in s.MODES:
            row = self.saved['counts']
            self.assertEqual(row[mode+'/actual_first']['n'],60)
            self.assertEqual(row[mode+'/first']['n'],120)
            self.assertEqual(row[mode+'/actual_repeat']['n'],180)
            self.assertEqual(row[mode+'/actual_first']['all_six'],60)
            cells = row[mode]
            self.assertEqual(cells['n'],cells['correct']+cells['wrong']+cells['lost'])
            self.assertEqual(cells['applied'],cells['valid_use']+cells['applied_wrong'])

    def test_source_error_remains_an_error_even_when_closed(self):
        for mode in s.MODES:
            row = self.saved['counts'][mode+'/source_error']
            self.assertEqual((row['wrong'],row['applied_wrong'],row['gap_at_close']),(24,12,24))
        self.assertEqual(self.saved['counts']['direct/common_all']['conflict'],24)
        self.assertEqual(self.saved['counts']['direct/trusted']['wrong'],0)

    def test_lost_copies(self):
        rows = self.saved['counts']
        for key in ('missing_work','missing_both','old_seat'):
            self.assertEqual(rows['direct/'+key]['correct'],24)
            self.assertEqual(rows['local/'+key]['correct'],0)
        self.assertEqual(rows['direct/missing_accept']['correct'],24)
        self.assertEqual(rows['old/missing_accept']['correct'],0)

    def test_reject_modified_timestamps_occupancy_or_mask(self):
        for kind in ('seat','who','mask','seal','receipt','cell'):
            run = copy.deepcopy(self.data['runs'][0])
            event = run['records'][0]
            if kind=='seat':
                run['seats'][2][1]=1
            if kind=='who':
                event['actual']['who']=1
            if kind=='mask':
                event['masks']['direct'][2]=1
            if kind=='seal':
                event['local']['seal']='0'*64
            if kind=='receipt':
                event['local']['read']=event['local']['emit_direct']
            if kind=='cell':
                event['actual']['actions']['direct'][2]=1
            with self.assertRaises(ValueError):
                s.audit(dict(self.data,runs=[run,*self.data['runs'][1:]]))


if __name__ == '__main__':
    unittest.main()
