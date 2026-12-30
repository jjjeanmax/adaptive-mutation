from dataclasses import replace
from itertools import product
import unittest

from . import task_read_from as s
from .task_shared_assignment import Book, Job, Use


class ReadFrom(unittest.TestCase):
    def setUp(self):
        self.log = ((1,'a'),(3,'b'),(5,'c'))
        self.job = Job(('h','i','b','r','s','t'), 'op', 1, 'slot')
        use = Use(self.job,'batch','r','rev',15,16)
        self.book = Book('batch','r','rev',8,(),(self.job,),True)
        self.ledger = s.Ledger('batch','r','rev',self.log,7,23,True)
        self.c = s.Commit(use,'attempt','message',6,20,21)
        self.a = s.Audit(self.c,((1,2),(4,5)),0,22,True)

    def test_exact_oracle(self):
        spans = [(x,y) for x in range(1,5) for y in range(x,5)]
        for windows in product(spans,repeat=3):
            outcomes = set()
            for history in product(*(range(x,y+1) for x,y in windows)):
                if history==tuple(sorted(history)):
                    outcomes.add(tuple(max(v for t,v in self.log if t<=n) for n in history))
            if not outcomes:
                with self.assertRaises(ValueError):
                    s.project(self.log,windows,None,6)
                continue
            all_read = set().union(*outcomes)
            for i in (0,1,2,None):
                view = s.project(self.log,windows,i,6)
                self.assertEqual(set(view.read_candidates),all_read)
                self.assertEqual(set(view.output_candidates),
                                 all_read if i is None else {a[i] for a in outcomes})

    def test_interval_and_head(self):
        self.assertEqual(s.project(self.log, ((1,3),(1,2)),0,4),
                         s.Projection('b','c',('a',),('a',)))
        self.assertEqual(s.project(self.log, ((2,5),),0,6).output_candidates,('a','b','c'))

    def test_malformed(self):
        for log in ((), ((1,'a'),(2,'a')), ((1,'a'),(1,'b')), ((True,'c'),)):
            with self.assertRaises(ValueError):
                s.project(log,((1,2),),0,3)
        for spans,i in [((),None),(((0,2),),0),(((1,6),),None),(((1,2),),False),
                        (((1,2),),1),(((2,1),),0),(((2,3),(1,1)),None)]:
            with self.assertRaises(ValueError):
                s.project(self.log,spans,i,6)

    def check(self, views, commits=None, ledger=None):
        return s._verify(self.book,{self.job.key:self.c.use},ledger or self.ledger,
                         (self.c,) if commits is None else commits,views,24)

    def test_snapshot(self):
        self.assertEqual(self.check(()),{})
        self.assertEqual(self.check((self.a,))[self.job.key].output_candidates,('a',))
        no = replace(self.a,selected=None)
        self.assertEqual(self.check((no,))[self.job.key].output_candidates,('a','b','c'))

    def test_stale(self):
        for change in (dict(attempt='aborted'),dict(message='other'),dict(sequence=5),
                       dict(received=24),dict(committed=14),dict(sequence=8),
                       dict(use=replace(self.c.use,job=replace(self.job,receiver='other')))):
            with self.assertRaises(ValueError):
                self.check((replace(self.a,commit=replace(self.c,**change)),))
        for change in (dict(complete=False),dict(received=24),dict(received=19)):
            with self.assertRaises(ValueError):
                self.check((replace(self.a,**change),))
        with self.assertRaises(ValueError):
            self.check((self.a,self.a))
        with self.assertRaises(ValueError):
            self.check((self.a,),())
        with self.assertRaises(ValueError):
            self.check((self.a,),(self.c,self.c))

    def test_local_names(self):
        other = replace(self.job,key=(*self.job.key[:-1],'u'),token='op2',receiver='slot2')
        use = replace(self.c.use,job=other)
        c = replace(self.c,use=use,sequence=7)
        heads = s._verify(replace(self.book,jobs=(self.job,other)),
                          {other.key:use,self.job.key:self.c.use},self.ledger,(self.c,c),
                          (self.a,replace(self.a,commit=c)),24)
        self.assertEqual(len(heads),2)

    def test_closed_prefix(self):
        for change in (dict(batch='other'),dict(revision='other'),dict(resource='other'),
                       dict(through=4),dict(through=5),dict(complete=False),
                       dict(received=19),dict(received=24)):
            with self.assertRaises(ValueError):
                self.check((self.a,),ledger=replace(self.ledger,**change))
