from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
import unittest

import score119 as st


class TestReplay(unittest.TestCase):
    def test_decide_ignores_future(self):
        rows=[[1,2,4,6,950000,1000,1,4,950000],[1,2,6,6,570000,1200,1,4,570000]]
        self.assertEqual(st.decide(None,rows,1,'renew'),(1,4))
        rows.append([1,2,5,5,0,999500,1,5,999500])
        self.assertEqual(st.decide(None,rows,1,'renew'),(1,4))
        rows[1][3]=3
        self.assertEqual(st.decide(None,rows,1,'renew'),(1,6))
        rows[1][3]=4
        self.assertEqual(st.decide(None,rows,1,'renew'),(1,4))

    def test_integrity(self):
        rows=[[1,2,0,0,0,0,1,0,999999] for _ in range(477)]
        log,times,_=st.s.timed([r[:6] for r in rows])
        pins={}
        for name in st.m.RULES:
            pairs=[list(st.decide(log,rows,j,name)) for j in range(len(rows))]
            pins[name]=sha256(st.s.pack(pairs)).hexdigest()
        self.assertEqual(len(st.verify_calls(rows,pins)),7)
        with self.assertRaises(ValueError):
            st.verify_calls(rows,dict(pins,current='0'*64))

    def test_visible_endpoints(self):
        t=st.GRID[0]
        acc=defaultdict(Counter)
        values=st.grid(([0,t],[0,2]),[(t-1,t,2,0,2)],'p',acc)
        self.assertEqual(values[0],'correct')
        self.assertEqual(values[5],'absent')
        self.assertEqual(sum(sum(c.values()) for c in acc.values()),476)

    def test_alarms_and_minimum(self):
        record=dict(failed=[],grid=dict(total=dict(correct=90,wrong=1),passed=18))
        data={k:deepcopy(record) for k in st.m.RULES}
        data['renew']['grid']['total'].update(correct=91,wrong=0)
        alarms=defaultdict(set)
        self.assertTrue(st.compare(data,alarms)['passed'])
        alarms['renew'].add('task')
        self.assertFalse(st.compare(data,alarms)['passed'])
        alarms.clear()
        data['renew']['grid']['passed']=17
        self.assertFalse(st.compare(data,alarms)['passed'])

    def test_calibration_cut(self):
        bins=defaultdict(Counter)
        rows=[[1,2,6,6,0,0,1,1,700000]]
        calls={name:[(10,12,1,0,1)] for name in st.m.RULES}
        st.calibration(([0,10],[1,2]),rows,calls,bins)
        self.assertEqual(bins['all',7]['correct'],1)
        self.assertEqual(bins['all',7]['squared_error_sum'],90000000000)


if __name__=='__main__':
    unittest.main()
