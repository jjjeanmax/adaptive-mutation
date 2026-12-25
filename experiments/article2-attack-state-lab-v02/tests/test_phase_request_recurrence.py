"""Passive request recurrence, tied histories and speculative continuations."""
from itertools import product
from random import Random
import unittest

from phase_request_series import Query, Intake, Link, Model as Base
from phase_request_history import ALL
from phase_request_series_boundary import History, Model as Parent
from phase_request_recurrence import Model, Receiver, prepare, lookup


def item(i,svc=1,obj=0,method='GET',key='a'):
    return Intake(Query(str(i),key,obj,method),svc)


def freq(a,b):
    return a,b,0,0,0,0


def example():
    return History().append(item(0)).append(item(1,2)).inputs()[0][0]


def fitted():
    h = History().append(item(0)).append(item(1,2))
    keys = [example(),h.append(item(2,2)).inputs()[0][0],
            h.append(item(2,2)).append(item(3,2)).inputs()[0][0]]
    base = Parent([{k:freq(15,10) for k in keys},{},{}],[500000]*3)
    split = {(k,r):(freq(15,0) if r else freq(0,10)) for k in keys for r in (False,True)}
    return Base([{}]*3,[500000]*3),Model(base,split,500000)


def put(obs,t,*calls,after=None):
    out = obs.begin(t,calls,complete=True)
    links = tuple(Link(x.query.request,after or x.query.before) for x in calls)
    if not obs.finish(links):
        raise AssertionError('unexpected rejection')
    return out


class TestRepeat(unittest.TestCase):
    def test_exact_service_object_and_past_only(self):
        for fast in (True,False):
            obs = Receiver(*fitted(),prepared=fast)
            put(obs,0,item(0))
            self.assertEqual(put(obs,1,item(1,2),item(2,2)),(2,2))
            self.assertEqual(put(obs,2,item(3,2)),(1,))

    def test_carry_across_authoritative_changes_only(self):
        for fast in (True,False):
            obs = Receiver(*fitted(),prepared=fast)
            put(obs,0,item(0),after='b')
            self.assertEqual(put(obs,1,item(1,2,key='b'),after='c'),(2,))
            self.assertEqual(put(obs,2,item(2,1,key='c')),(1,))
            self.assertEqual(put(obs,3,item(3,1,key='separate')),(ALL,))
            self.assertEqual(obs.begin(4,(item(4,key='b'),),complete=True),(ALL,))
            self.assertFalse(obs.valid)
            self.assertFalse(obs.objects or obs.paths or obs.ready)

    def test_two_changes_in_one_group(self):
        obs = Receiver(*fitted(),prepared=True)
        a,b = item(0),item(1,2,key='b')
        self.assertEqual(obs.begin(0,(b,a),complete=True),(ALL,ALL))
        self.assertTrue(obs.finish((Link('0','b'),Link('1','c'))))
        self.assertEqual(put(obs,1,item(2,2,key='c')),(1,))
        self.assertEqual(obs.objects,{'c':{(1,0),(2,0)}})

    def test_gap_duplicate_reversed_clock_and_invalid_service(self):
        for t,ok,calls in ((1,False,(item(1,2),)),(1,True,(item(0,2),)),
                           (0,True,(item(1,2),)),(1,True,(item(1,True),))):
            obs = Receiver(*fitted(),prepared=True)
            put(obs,0,item(0))
            self.assertEqual(obs.begin(t,calls,complete=ok),(ALL,))
            self.assertFalse(obs.valid)
            self.assertFalse(obs.objects or obs.ready or obs.paths)
            self.assertEqual(obs.begin(5,(item(5,2),),complete=True),(ALL,))

    def test_incomplete_finish_and_cycle(self):
        for links in ((),(Link('0','b'),Link('1','a'))):
            obs = Receiver(*fitted())
            obs.begin(0,(item(0),item(1,2,key='b')),complete=True)
            self.assertFalse(obs.finish(links))
            self.assertFalse(obs.valid or obs.objects)

    def test_unseen_split_falls_back_to_same_depth(self):
        h = History().append(item(0)).append(item(1,2)).append(item(2,1,1,'POST'))
        h = h.append(item(3,2,2,'GET'))
        high,low = h.inputs()[0][:2]
        self.assertEqual(lookup({high:freq(3,9),low:freq(11,10)},
                                {(low,True):freq(10,0)},h,True),freq(3,9))

    def test_corrupt_split_is_rejected(self):
        key = example()
        parent = Parent([{key:freq(15,10)},{},{}],[500000]*3)
        for split in ({(key,True):freq(20,0)}, {(key,True):freq(5,0)},
                      {(key,False):freq(3,7),(key,True):freq(11,1)},
                      {(key,1):freq(10,1)}):
            with self.assertRaises(ValueError):
                Model(parent,split,500000)

    def test_unseen_uses_one_predicate_per_possible_continuation(self):
        # Expose every key, even those absent from the sample training table.
        class EveryInput:
            def infer(self,state,repeat):
                return state.inputs()[0],state.state.diverse,repeat
        rng = Random(161)
        model = EveryInput()
        for trial in range(120):
            state = History()
            for i in range(trial%15):
                state = state.append(item(i,rng.randrange(5),rng.randrange(6),
                                          rng.choice(('GET','GET','GET','POST'))))
            ready = prepare(model,state)
            for s,o,v in product(range(7),range(8),('GET','POST')):
                call = item(100,s,o,v)
                for flag in (True,False):
                    self.assertEqual(ready.get(call,flag),model.infer(state.append(call),flag))

    def test_ambiguity_falls_back_to_exact_union(self):
        for fast in (True,False):
            obs = Receiver(*fitted(),prepared=fast)
            put(obs,0,item(0),item(1,2))
            self.assertEqual(len(obs.paths['a']),2)
            if fast:
                self.assertIsNone(obs.ready['a'])
            self.assertEqual(put(obs,1,item(2,2)),(1,))
