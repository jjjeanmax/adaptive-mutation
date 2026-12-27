import json
from pathlib import Path
import unittest

from phase_request_conditional_access import ConditionalAccess, AtUse, Branches, ALL
from phase_task_completion import Task

ROOT = Path(__file__).resolve().parents[3]/'analyses/article_chain_20261221'
ONE = Task('numeric','session','1','A','mono','sum')
TWO = ONE._replace(version='2')


def estimator():
    def get(file):
        return json.loads((ROOT/file).read_bytes())
    return ConditionalAccess(get('model222.json'),get('model224.json'),
                             get('sealed224d.json')['allowed'],get('continuations231.json')['rows'])


class Conditional(unittest.TestCase):
    def test_return_branch_and_disagreement(self):
        self.assertEqual(Branches(1,1,16).choose(),17)
        self.assertEqual(Branches(1,0,16).choose(),16)
        self.assertEqual(Branches(1,0,16).choose(0),ALL)
        self.assertEqual(Branches(1,True,16).choose(1),ALL)
        self.assertEqual(Branches(1,1,16).choose(False),ALL)
        self.assertEqual(Branches(1,1,16).choose(5),ALL)

    def test_symmetry_ties_and_no_rewriting(self):
        a,b = estimator(),estimator()
        for i,k in enumerate([3,5,4,0,4,5,1,2,6,0,3,4,4,0,0,0,1]):
            t = i*10+1
            args = t, ('GET' if k not in (3,4) else 'POST'), i%3, k
            x,y = a.prepare(*args),b.prepare(*args)
            self.assertEqual(x,Branches(y.ordinary,y.right,y.left))
            x.choose(0)
            for tracker,slot in ((a,i%2),(b,1-i%2)):
                tracker.closed(200 if k else None)
                self.assertTrue(tracker.returned(t+1,slot,200))
        self.assertEqual(a.prepare(t+1,'GET',1,1),Branches(ALL,0,0))

    def test_confirmed_at_write_and_reused_ticket(self):
        c = AtUse((ONE,TWO))
        x,y = object(),object()
        c.enter(x,ONE)
        c.enter(y,TWO)
        for task,handle,other,expected in [(ONE,x,y,1),(TWO,y,x,16)]:
            v = Branches(63,1,16)
            t = c.issue(v)
            self.assertEqual(c.consume(t,t,task,handle)[2:],(expected,'occupied'))
            self.assertEqual(c.consume(t,t,task,handle)[2],ALL)
            t = c.issue(v)
            self.assertEqual(c.consume(t,t,task,other)[2],ALL)
            t = c.issue(v)
            self.assertEqual(c.consume(t,object(),task,handle)[2],ALL)
        t = c.issue(v)
        c.leave(y)
        self.assertEqual(c.consume(t,t,TWO,y)[2:],(ALL,'unconfirmed'))

    def test_real_model_with_active_and_retired_tasks(self):
        model = estimator()
        counter = AtUse((ONE,TWO))
        keys = object(),object()
        for key,task in zip(keys,(ONE,TWO)):
            counter.enter(key,task)
        for j,k in enumerate([3,1,2,3,2,3,4,2,4,1,4,2]):
            t = j*4+1
            pred = model.prepare(t,'POST' if k in (3,4) else 'GET',1,k)
            slot = j%2
            ticket = counter.issue(pred)
            if j==11:
                counter.leave(keys[slot])
            _,_,out,_ = counter.consume(ticket,ticket,(ONE,TWO)[slot],keys[slot])
            self.assertEqual(out,pred.choose(slot) if j<11 else ALL)
            model.closed(200)
            model.returned(t+1,slot,200)

    def test_explicit_bounds(self):
        with self.assertRaises(ValueError):
            AtUse((ONE,ONE))
        with self.assertRaises(ValueError):
            AtUse((ONE,TWO._replace(clock='unknown')))
        consumer = AtUse((ONE,TWO))
        for _ in range(256):
            consumer.issue(Branches(1,1,16))
        with self.assertRaises(ValueError):
            consumer.issue(Branches(1,1,16))
