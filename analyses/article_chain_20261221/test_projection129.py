"""Synthetic edge cases plus consistency of aggregate results. No private inputs."""
from itertools import product
from pathlib import Path
import json
import unittest

import prepare129 as p
import score129 as s
from check129 import Event as Other, permit_choices
from datetime import datetime, timezone


def submit(t):
    return p.Event(t,'s'+str(t),'Declaration SUBMITTED by EMPLOYEE','STAFF MEMBER','EMPLOYEE')


def grant(t):
    return p.Event(t,'g'+str(t),'Declaration FINAL_APPROVED by SUPERVISOR','STAFF MEMBER','SUPERVISOR')


def use(t):
    return p.Event(t,'u'+str(t),p.USE,'SYSTEM','UNDEFINED')


class Cases(unittest.TestCase):
    def test_strict_order(self):
        for a,b in product(range(4),repeat=2):
            rows=[submit(a),grant(b),use(3)]
            self.assertEqual(s.basis(rows,'Declaration',3)[0],'g'+str(b) if a<b<3 else None)
        rows=[submit(1),grant(2),submit(3),use(5)]
        self.assertIsNone(s.basis(rows,'Declaration',5)[0])
        self.assertEqual(s.basis(rows+[grant(4)],'Declaration',5)[0],'g4')
        rejection=grant(4)._replace(activity='Declaration REJECTED by SUPERVISOR')
        self.assertIsNone(s.basis(rows+[rejection,grant(4)],'Declaration',5)[0])

    def test_latest_other_document_and_loss(self):
        rows=[grant(1),grant(2),use(3),use(4),grant(5),use(6)]
        a,b,c=list(p.predict('case',rows))
        self.assertEqual(a[1],('g2',None,None,'g2',None))
        self.assertEqual(b[1],('g2',None,None,None,None))
        self.assertEqual(c[1],('g5','g5','g5',None,None))
        self.assertEqual(list(p.predict('case',rows[:3]))[0],a)

    def test_two_implementations(self):
        for seq in product(range(4),repeat=5):
            events=[]
            for t,code in enumerate(seq):
                if code&1:
                    events.append(grant(t))
                if code&2:
                    events.append(use(t))
            control=[Other(e.ref,datetime.fromtimestamp(e.at,timezone.utc),e.activity,e.source,e.role)
                     for e in events]
            self.assertEqual(dict(permit_choices(control)),{e.ref:(v[0],v[2])
                             for e,v,*_ in p.predict('case',events)})

    def test_stored(self):
        data=json.loads((p.HERE/'result129.json').read_bytes())
        audit=json.loads((p.HERE/'diagnosis129.json').read_bytes())
        self.assertEqual(data['input'],json.loads((p.HERE/'frozen129.json').read_bytes()))
        for group,methods in data['groups'].items():
            for m,row in methods.items():
                self.assertEqual(sum(row.get(k,0) for k in ('matched','wrong','unresolved','unknown')),row['total'])
                self.assertEqual(row.get('matched',0),row.get('gain',0)+row.get('retained',0))
        for m in p.METHODS:
            for a,b in [('advance','claim'),('multi','single')]:
                for k,v in data['counts'][m].items():
                    self.assertEqual(data['groups'][a][m].get(k,0)+data['groups'][b][m].get(k,0),v)
        self.assertEqual(data['keep'],{'all':True,'multi':False})
        for m,c in audit['other']['counts']['all'].items():
            for k,n in c.items():
                self.assertEqual(data['counts'][m].get(k,0),n)
