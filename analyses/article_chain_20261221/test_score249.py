"""Audit counter evidence and strict times without requiring private archives."""
import json
import unittest

import budget249 as budget
import score249 as s
import score249b as b


class Evidence(unittest.TestCase):
    def setUp(self):
        self.public = [[[[0,4],[0,3]],3,[
            [0,1,1,0,500,False,True,False,63,63,5,7,9],
            [1,8,8,1,500,False,True,True,8,8,10,11,12]]]]
        self.ledger = [[-1,63,63,1],[1,8,8,1]]
        self.design = [[(0,(0,1,1,0,500)),(1,(1,8,8,1,500))]]
        self.refs = [(0,0,0,0),(0,0,0,3)]

    def evaluate(self):
        return s.verify_changes(self.public,self.ledger,self.design,self.refs,'restore',0,0)

    def test_scoped_restoration(self):
        cells = self.evaluate()
        self.assertEqual(cells['scoped']['kept_stale'],0)
        self.assertEqual(cells['scoped']['kept'],1)
        self.assertEqual(cells['global']['kept'],0)
        self.assertEqual(cells['values']['kept_stale'],1)

    def test_stale_output(self):
        self.public[0][2][0][8] = 1
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            self.evaluate()

    def test_missed_change(self):
        self.public[0][0].pop()
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            self.evaluate()

    def test_wrong_counter(self):
        self.ledger[0][-1] += 1
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            self.evaluate()

    def test_clock_reversal(self):
        self.public[0][2][0][11] = 4
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            self.evaluate()


class Timing(unittest.TestCase):
    def classify(self, limit, use=40, bit=1):
        row = [0,1,1,0,500,13,20,30,use,50,True,1,1,7]
        return budget.classify((10,row),limit,bit)

    def test_equal_deadline_is_late(self):
        for limit,stage in ((10,'receipt_late'),(20,'work_late'),(30,'check_late'),(31,'confirmed')):
            counts, lead = self.classify(limit)
            self.assertEqual(counts[stage],1)
            self.assertEqual(lead[1],max(0,31-limit))

    def test_tied_clocks(self):
        counts, _ = self.classify(31,use=30)
        self.assertEqual((counts['strict'],counts['tie'],counts['confirmed']),(1,1,0))

    def test_time_cannot_fix_wrong_mask(self):
        rows = [self.classify(31,bit=8),self.classify(31)]
        summary = budget.summarize(rows,dict(n=2,strict=1,confirmed=1))
        self.assertEqual(summary['deficit'],1)
        self.assertIsNone(summary['receipt_advance_ns'])

    def test_frozen_records(self):
        self.assertEqual(len(s.sealed()['records']),384)
        self.assertEqual(s.digest(s.OUT),'93a9e3d856081f91b226805a1e982729f85f663299786e5cdc3661fada1493ef')
        data = json.loads(budget.OUT.read_bytes())
        self.assertEqual(data['source'],s.digest(s.OUT))
        for k,r in data['timing'].items():
            self.assertEqual(r['per_phase']['target'],4872)
            self.assertEqual(sum(r['all'][f] for f in budget.STAGES),6088)
            self.assertEqual(r['all']['confirmed'],json.loads(s.OUT.read_bytes())['timing'][k]['all']['confirmed'])


class Journal(unittest.TestCase):
    def setUp(self):
        self.pairs = [(0,(1,1),500),(1,(8,8),500)]
        self.real = [[i,12,1] for i in range(1,5)]
        self.observed = [[3,63,63],[3,8,8]]
        self.results = [[True,False,i==1,True,p,7,8,9,10,500]
                        for i,p in enumerate(([63,63],[8,8]))]

    def test_rewrite(self):
        rows = list(b.positions('restore0',[1,1],self.real,self.observed,self.results,self.pairs))
        self.assertEqual([r[0] for r in rows],[True,False])
        self.observed[0] = [3,1,1]
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            list(b.positions('restore0',[1,1],self.real,self.observed,self.results,self.pairs))

    def test_wrong_journal(self):
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            list(b.positions('restore0',[2,2],self.real,self.observed,self.results,self.pairs))

    def test_stored_measurements(self):
        b.run(False)
        self.assertEqual(b.digest(b.OUT),'012c847c6fe1884dece7bc7231d47f49d768a2b2cd5edc728da40da15e6e6692')


if __name__=='__main__':
    unittest.main()
