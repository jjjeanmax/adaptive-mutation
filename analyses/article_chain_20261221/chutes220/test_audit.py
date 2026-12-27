"""Offline checks for the passive Chutes timing audit."""
from collections import Counter
import json
import unittest

import audit as a


class Tests(unittest.TestCase):
    def test_exact_time_and_order(self):
        day = '1970-01-01T00:00:00'
        self.assertEqual(a.stamp(day+'.000001')-a.stamp(day),1)
        self.assertEqual([a.stratify(t) for t in (249999,250000,999999,1000000)],[0,1,1,2])
        self.assertEqual([a.predict(t,['both']*3)[1] for t in (249999,250000)],
                         [a.ACTIVE,a.DONE])
        with self.assertRaises(ValueError):
            a.stratify(0)

    def test_tied_and_missing(self):
        self.assertEqual([a.truth(3,5,t) for t in (None,2,3,4,5,6)],
                         ['missing','reversed',a.DONE,a.DONE,'tie',a.ACTIVE])
        for answer in (a.ACTIVE,a.DONE,a.BOTH):
            for ref in ('missing','reversed','tie'):
                d = a.report(a.count(answer,ref))
                self.assertEqual(d['correct'],0)
                self.assertEqual(d['errors_min'],0)
                self.assertEqual(d['errors_max'],int(answer!=a.BOTH))
                self.assertFalse(d['passed'])
        self.assertIsNone(a.report(Counter())['passed'])

    def test_distinct_instances_and_ties(self):
        akey = ('user',1,'model','api','service')
        bkey = (*akey[:-1],'other')
        rows = [(0,akey),(1,akey),(2,bkey),(2,akey),(4,akey),(5,akey)]
        pairs,d = a.match(rows,False)
        self.assertEqual(pairs,[(0,1,1),(4,5,1)])
        self.assertEqual(d['simultaneous_rows'],2)
        self.assertEqual(d['blocked_after_group'],1)
        self.assertEqual(a.match(rows,True)[0],[(0,1,1),(1,3,1),(3,4,2),(4,5,1)])
        self.assertEqual(a.match([(0,akey),(1,('user',2,*akey[2:]))],False)[0],[])

    def test_small_strata_and_contradiction(self):
        self.assertEqual(a.calibrate({}),a.BOTH)
        self.assertEqual(a.calibrate({'active':19}),a.BOTH)
        self.assertEqual(a.calibrate({'active':20}),a.ACTIVE)
        self.assertEqual(a.calibrate({'active':39,'missing':1}),a.ACTIVE)
        self.assertEqual(a.calibrate({'done':38,'active':1}),a.BOTH)
        self.assertEqual(a.calibrate({'done':39,'active':1}),a.DONE)

    def test_hidden_terminal_metadata(self):
        rows = [(0,('x','y')),(2,('x','y'))]
        train = [(rows,[1,3])]*4
        x,y = [train+[(rows,[end,None])]*8 for end in (1,3)]
        self.assertEqual(a.score(x,False,freeze=True),a.score(y,False,freeze=True))
        self.assertEqual(a.score(x,False)['methods']['timeout']['stale'],8)
        self.assertEqual(a.score(y,False)['methods']['timeout']['stale'],0)

    def test_checked_page(self):
        doc = dict(partial=False,num_rows_total=a.TOTAL,rows=[
            dict(row_idx=i,truncated_cells=[],row=dict(invocation_id=i,user_id='u',
                rehash_round=1,chute_id='m',instance_id='s',function_name='api'))
            for i in range(100)])
        self.assertEqual(len(list(a.page(a.encode(doc),a.REV,0))),100)
        for version,offset in (('another',0),(a.REV,1)):
            with self.assertRaises(ValueError):
                list(a.page(a.encode(doc),version,offset))
        doc['rows'][80]['truncated_cells'] = ['function_name']
        with self.assertRaises(ValueError):
            list(a.page(a.encode(doc),a.REV,0))
