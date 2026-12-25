from collections import Counter
from contextlib import closing
import sqlite3
import unittest
from unittest.mock import patch

import timing141 as t


class LocalTiming(unittest.TestCase):
    def test_strict_boundaries(self):
        for control,ready,end in ((8,8,9),(10,8,8),(t.LIMIT+1,t.LIMIT,t.LIMIT+2)):
            stats = Counter()
            t.tally(stats,3,control,ready,end,8)
            self.assertEqual((stats['right'],stats['timely']),(1,0))

    def test_ambiguity_and_wrong_late(self):
        stats = Counter()
        for mask in (8,9,3,1):
            t.tally(stats,3,5,6 if mask==1 else 4,10,mask)
        self.assertEqual((stats['n'],stats['timely'],stats['ambiguous'],stats['excluded']),
                         (4,1,2,2))

    def test_sql_before_prediction_and_matching_key(self):
        q = t.Query('r','s',0,'GET')
        starts = []
        class Stub:
            def infer(self,tick,query):
                self.seen = len(starts)
                return 8
        predictor = Stub()
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
            db.execute('INSERT INTO t VALUES(0,0)')
            db.set_trace_callback(starts.append)
            with patch.object(t,'clock',side_effect=[100,110,130,200,215,240,300,314]):
                self.assertEqual(t.issue(db,1,1,q,t.Query(*q),predictor),(10,30,8))
                self.assertEqual(predictor.seen,1)
                other = q._replace(request='a')
                self.assertEqual(t.issue(db,1,1,q,other,predictor),(15,40,t.ALL))
                self.assertEqual(t.issue(db,1,1,q,q,None),14)
                self.assertEqual((predictor.seen,len(starts)),(2,3))
