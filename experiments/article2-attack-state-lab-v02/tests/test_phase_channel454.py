from dataclasses import replace
from itertools import product
from unittest import TestCase

from phase_channel454 import Origin, Watcher, ALL


class Model:
    def __init__(self):
        self.seen = []

    def issue(self, short, visible, op):
        assert short == visible
        self.seen.append((visible,op))
        return (2,)*6


class EarlyDelivery(TestCase):
    def setUp(self):
        self.origin = Origin()
        self.model = Model()
        self.watch = Watcher(self.origin.channel,self.model)

    def test_return_cannot_precede_request(self):
        with self.assertRaises(ValueError):
            self.origin.complete(None,200)
        x = self.origin.begin('O')
        self.assertEqual(self.watch.issue(x),2)
        self.assertEqual(self.model.seen,[((),'O')])
        with self.assertRaises(RuntimeError):
            self.origin.begin('C')
        with self.assertRaises(ValueError):
            self.origin.complete(replace(x),200)
        for bad in [True,3000,0.0]:
            with self.assertRaises(ValueError):
                self.origin.complete(x,bad)
        self.origin.complete(x,200)
        with self.assertRaises(ValueError):
            self.origin.complete(x,200)

    def test_loss_matrix(self):
        for state in product(range(4),repeat=5):
            src = Origin()
            m = Model()
            w = Watcher(src.channel,m)
            past = ()
            for j,s in enumerate(state):
                op = 'GOCXH'[j]
                x = src.begin(op)
                old = len(m.seen)
                v = w.issue(None if s==0 else x)
                if s and None not in past:
                    self.assertEqual((v,m.seen[old:]),(2,[(past,op)]))
                else:
                    self.assertEqual((v,m.seen[old:]),(ALL,[]))
                code = 200 if s!=3 else None
                src.complete(x,code)
                w.observe(None if s==0 else x,code if s==2 else None)
                past = past[-2:]+((op,200) if code else None,)

    def test_rotation_and_replay(self):
        x = self.origin.begin('O')
        self.assertEqual(self.watch.issue(x),2)
        self.assertEqual(self.watch.issue(x),ALL)
        fresh = Origin()
        new = Watcher(fresh.channel,self.model)
        self.assertEqual(new.issue(x),ALL)
        self.assertEqual(new.issue(fresh.begin('G')),ALL)

    def test_overlap_conflict(self):
        x = self.origin.begin('G')
        self.watch.issue(x)
        self.watch.observe(x,401)
        self.origin.complete(x,200)
        self.assertEqual(self.watch.issue(self.origin.begin('C')),ALL)
        self.assertTrue(self.watch.failed)

    def test_invalid_tail_and_stale_return(self):
        x = self.origin.begin('D')
        for bad in [replace(x,index=True),replace(x,index=-1),replace(x,index=1),
                    replace(x,index=1,tail=(('G',None),)),replace(x,operation='BAD')]:
            w = Watcher(self.origin.channel,self.model)
            self.assertEqual(w.issue(bad),ALL)
            self.assertTrue(w.failed)
        self.watch.issue(x)
        self.watch.observe(replace(x,operation='C'),200)
        self.assertTrue(self.watch.failed)

    def test_no_recovery_control(self):
        w = Watcher(self.origin.channel,self.model,recover=False)
        for j in range(5):
            x = self.origin.begin('D')
            self.assertEqual(w.issue(x),2 if j in (0,4) else ALL)
            self.origin.complete(x,200)
            if j:
                w.observe(x,200)
