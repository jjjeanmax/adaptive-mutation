"""Outcome, clock and position checks independent of the raw archive paths."""
from collections import Counter
import json
from pathlib import Path
import unittest

import policies180 as p
import score180 as q
from phase_request_local import execute
from test_capture180 import full


class Deliveries(unittest.TestCase):
    def measure(self, change=None):
        stamps = iter(range(100,3000,100))

        class Sender:
            valid = True

            def begin(self,tick,calls,*,complete):
                return ((1,2,63),)

            def finish(self,links):
                return change!='bad_close'

        class Reader:
            def read(self,mode,gen,first,n,opened,issued,payload):
                times = [next(stamps) for _ in range(10)]
                serial = first+int(change=='wrong_serial')
                mask = 1 | (2<<6) | (63<<12)
                return [[serial,*times,mask+int(change=='wrong_mask'),1]]

        class Writer:
            def commit(self,*args,**kwargs):
                return next(stamps)

        return execute(lambda:next(stamps),Reader(),Writer(),Sender(),7,22,256,
                       10,(full(),),())

    def test_exact_delivery(self):
        (meta,rows),started,payload = self.measure()
        self.assertEqual(payload,bytes((1,2,63)))
        q.local_meta(meta,started,rows)
        self.assertEqual(meta[3:5],[0,0])
        self.assertLess(meta[1],meta[0])
        self.assertLess(meta[2],rows[0][0])
        self.assertEqual(rows[0][1:3],[700,800])
        meta[3] = 100
        with self.assertRaises(ValueError):
            q.local_meta(meta,started,rows)

    def test_no_crosswired_estimates(self):
        for fault in ('bad_close','wrong_serial','wrong_mask'):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.measure(fault)

    def test_lost_before_deadline_is_not_a_local_receipt(self):
        (meta,rows),started,_ = self.measure()
        rows[0][11] = 0
        with self.assertRaises(ValueError):
            q.local_meta(meta,started,rows)

    def test_cannot_substitute_slower_deadline(self):
        data = q.c.read('score180')
        self.assertEqual(data['n'],219168)
        self.assertFalse(data['accepted'])
        for mode, counts in [('single',(2324,4891,56)),('bursts',(2267,4824,47))]:
            key = mode+'/256/last/'
            cells = [data['scores'][key+m+'/all'] for m in q.ROUTES]
            self.assertEqual(tuple(z['primary'] for z in cells),counts)
            self.assertEqual(cells[1]['live'],cells[2]['live'])
            self.assertLess(cells[0]['timely_exclusions'],cells[1]['timely_exclusions'])
            self.assertEqual(len({z['issue_right'] for z in cells}),1)
            for route,cell in zip(q.ROUTES,cells):
                self.assertEqual(cell['n'],6088)
                for parts in (('earlier','later_arm'),('first','later'),('visible','missing')):
                    sums = Counter()
                    for part in parts:
                        sums.update(data['scores'][key+route+'/'+part])
                    self.assertEqual(sums,Counter(cell))


class Policies(unittest.TestCase):
    def test_no_change_to_primary_endpoint(self):
        row = dict(A=dict(delivered=True,rejected=1,renewals=1),
                   B=dict(delivered=False,after_delivery=0),
                   joint=True,met=8,prefix='success',held=True)
        self.assertTrue(p.status(row)['joint'])
        self.assertFalse(p.status(row)['uninterrupted_joint'])
        row['A']['rejected'] = row['A']['renewals'] = 0
        self.assertTrue(p.status(row)['uninterrupted_joint'])
        row['met'] = 7
        with self.assertRaises(ValueError):
            p.status(row)

    def test_order_and_paired_counts(self):
        d = json.loads(Path(__file__).with_name('policies180.json').read_bytes())
        self.assertEqual(d['thresholds']['interval'],[39,56])
        for cell,table in d['cells'].items():
            self.assertEqual(sorted(table['order'].values()),[2]*6)
            for fields in table['pairs'].values():
                for pairs in fields.values():
                    self.assertEqual(sum(pairs.values()),12)
            if cell=='c2':
                pd = table['pairs']['PD']
                self.assertEqual(pd['joint'],{'11':12})
                self.assertEqual(pd['uninterrupted_joint'],{'01':12})
            self.assertIsNone(d['computed_phase'])


if __name__ == '__main__':
    unittest.main()
