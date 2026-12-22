"""Paired observed changes. Conditions and labels cannot enter the online features."""
from copy import deepcopy
from itertools import permutations
import unittest
from uuid import uuid4

from . import task_revision as m


def key():
    return dict(session=uuid4().hex, task=uuid4().hex, version=1, operation=uuid4().hex)


def packets(coord,i,grant,a,b):
    facts = dict(key=11+a,value=21+b,hit=7*(11+a),stored=21+b)
    inputs = dict(grant=grant,rows=deepcopy(m.ROWS))
    result = []
    for j,name in enumerate(('source','worker','audit')):
        req = dict(coord,part=i,nonce=uuid4().hex)
        if j==1:
            req.update(inputs)
        reply = dict(req,**(inputs if j==0 else facts))
        t = i*10+2*j
        result.append(dict(peer=name,request=req,reply=reply,sent_ns=t,arrived_ns=t+1))
    return result


class RevisionTests(unittest.TestCase):
    def test_all_orders_and_lag(self):
        for a,b,c in permutations(range(3)):
            for idx,phase in ((1,'q3'),(2,'q5')):
                for lag in (False,True):
                    coord = key()
                    ob = m.Observer(coord)
                    first = ob.observe(1,*packets(coord,1,a,a,a),16)
                    self.assertEqual(first['phases']['cautious'],list(m.PHASES))
                    self.assertEqual(first['phases']['history'],['q0'])
                    second = [b,b,b]
                    second[idx] = a
                    middle = ob.observe(2,*packets(coord,2,*second),26)
                    self.assertEqual(middle['phases']['history'],['q0',phase])
                    third = [c,c,c]
                    third[idx] = b if lag else a
                    last = ob.observe(3,*packets(coord,3,*third),36)
                    self.assertEqual(last['phases']['current'],[phase])
                    self.assertEqual(last['phases']['history'],['q0' if lag else phase])
                    self.assertEqual(last['phases']['cautious'],['q0'] if lag else ['q0',phase])
                    self.assertEqual(last['allow'],dict(open=True,current=False,history=lag,cautious=False))

    def test_equal_observations(self):
        for a in range(3):
            coord = key()
            ob = m.Observer(coord)
            for i in (1,2,3):
                answer = ob.observe(i,*packets(coord,i,a,a,a),10*i+6)
                self.assertEqual(answer['phases']['cautious'],list(m.PHASES))
                self.assertFalse(answer['allow']['cautious'])
                self.assertTrue(answer['allow']['history'])

    def test_incomplete_or_foreign_observation_cannot_restore_history(self):
        for kind in ('gap','other','change','duplicate','future','expiry','no_source','late'):
            coord = key()
            ob = m.Observer(coord)
            start = packets(coord,1,1,1,1)
            ob.observe(1,*start,16)
            data = packets(coord,2,0,1,0)
            tick = 26
            if kind=='gap':
                data[-1] = None
            if kind=='other':
                data[-1] = packets(key(),2,0,1,0)[-1]
            if kind=='change':
                data[-1]['reply']['value'] = 22
            if kind=='duplicate':
                for f in ('request','reply'):
                    data[2][f]['nonce'] = start[0]['request']['nonce']
            if kind=='future':
                data[-1]['arrived_ns'] = tick
            if kind=='expiry':
                tick = 11+m.TTL
            if kind=='no_source':
                del data[0]['reply']['grant']
            if kind=='late':
                data[1]['sent_ns'] = 19
            self.assertEqual(ob.observe(2,*data,tick),m.uncertain(),kind)
            self.assertEqual(ob.observe(3,*packets(coord,3,2,1,2),36),m.uncertain(),kind)

    def test_numbers_are_not_features(self):
        coord = key()
        x,y = m.Observer(coord),m.Observer(coord)
        for i in (1,2,3):
            batch = packets(coord,i,i-1,0,i-1)
            changed = deepcopy(batch)
            for pkt in changed:
                for side in ('request','reply'):
                    pkt[side].update(index=299,slot=1)
            self.assertEqual(x.observe(i,*batch,i*10+6),y.observe(i,*changed,i*10+7))

    def test_schema_boundaries(self):
        for role in range(3):
            for field in ('version','part','nonce'):
                coord = key()
                batch = packets(coord,1,0,0,0)
                for side in ('request','reply'):
                    batch[role][side][field] = True
                self.assertEqual(m.Observer(coord).observe(1,*batch,16),m.uncertain())
        self.assertEqual(m.interpret([(0,0,0),(1,1,1),(0,0,0)]),m.uncertain())
