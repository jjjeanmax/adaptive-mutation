"""Audit without starting another process or repeating timings."""
import copy
import json
import unittest

import score241b as score


class Lifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = score.read()
        cls.saved = json.loads(score.OUT.read_bytes())

    def test_exact_record_replay(self):
        self.assertEqual(score.pack(score.audit(self.data)),score.pack(self.saved))
        for mode in score.MODES:
            row = self.saved['counts']['repeat/'+mode]
            self.assertEqual(row['active']+row['ended'],row['n'])
            self.assertEqual(row['before_end']+row['stale'],row['applied'])
            self.assertEqual(row['before_end']+row['nonuse'],row['active'])
            first = self.saved['counts']['first/'+mode]
            self.assertEqual((first['n'],first['unknown'],first['applied']),(120,120,0))
        self.assertIsNone(self.saved['phase_accuracy'])

    def test_replace_attempt_without_changing_operation(self):
        log = dict(begin=1,end=7,retry=9,retry_end=20)
        self.assertEqual([score.owner_at(log,x) for x in (4,7,8,9,10,20)],[0,-1,-1,-1,1,-1])
        task = dict(probe=dict(owner=0),mask=4,bound=True,read=3,issued=2)
        action = dict(owner=0,operation=1,decision=10,complete=11,change=True,cell=4)
        self.assertEqual(score.classify(log,task,action,1,'query')['on_retry'],1)
        with self.assertRaises(ValueError):
            score.classify(log,task,action,1,'locked')
        with self.assertRaises(ValueError):
            score.classify(log,task,dict(action,decision=6,complete=7),1,'cache')

    def test_wait_must_match_on_both_scales(self):
        stamps = [(dict(issued=0,emitted=1),dict(decision=999999)) for _ in score.STATES]
        stamps[-1][1]['decision'] += score.MATCH
        self.assertTrue(score.matched(stamps)[0])
        stamps[0][0]['emitted']+=1
        self.assertFalse(score.matched(stamps)[0])

    def test_reject_modified_ledger_and_cell(self):
        for kind in ('ledger','cell','query','mask'):
            changed = copy.deepcopy(self.data)
            sample = changed['blocks'][0]['sessions'][0]
            t = sample['records'][1]
            if kind=='ledger':
                sample['ledger']['end'] = t['issued']
            elif kind=='cell':
                t['actions']['locked']['cell']+=1
            elif kind=='query':
                t['probe']['owner']+=1
            else:
                t['mask']=63
            with self.assertRaises(ValueError):
                score.audit(changed)

    def test_lost_current_application_is_failure(self):
        good = dict(live_single=1,ended=1,retained=1,stale=0,late=0)
        self.assertTrue(score.passed(good))
        for field in (dict(retained=0),dict(stale=1),dict(ended=0),dict(late=1)):
            self.assertFalse(score.passed(dict(good,**field)))


if __name__ == '__main__':
    unittest.main()
