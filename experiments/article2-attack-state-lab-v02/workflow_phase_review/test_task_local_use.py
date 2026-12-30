"""Software-only checks, not a phase accuracy experiment."""
from itertools import product
from dataclasses import replace
from queue import Queue
from threading import Thread, Event
from time import perf_counter_ns as now
import unittest

from .task_local_use import (PHASES, TaskMap, Claim, current_invocation,
                             feasible, interpret_use, predict)


class LocalTests(unittest.TestCase):
    def test_sets(self):
        for size in (2,3,4):
            roots=tuple(str(i) for i in range(size))
            for a,b,c in product((*roots,None),repeat=3):
                local,both,one=feasible(roots,a,b,c)
                expected=[]
                for root in roots:
                    local_bad=a is not None and a!=root
                    pair_bad=(b is not None and b!=root) or (c is not None and c!=root)
                    if int(local_bad)+int(pair_bad)<=1:
                        expected.append(root)
                self.assertEqual(list(one),expected)
                self.assertEqual(local,roots if a is None else (a,))
                self.assertEqual(both,(a,) if a is not None and a in (b,c) else roots)
        self.assertEqual(feasible(roots,'x','1','1'),(roots,)*3)

    def test_content(self):
        f=lambda val:interpret_use('inside','content',('alpha','beta'),val)
        self.assertEqual(f(('alpha','x',None,'x')),'q3')
        self.assertEqual(f(('beta',None,'x','x')),'q5')
        for v in (None,(),('alpha','x',None,'y'),('alpha','x','x','x'),
                  ('alpha',None,'x','x'),('beta','x',None,'x')):
            self.assertIsNone(f(v))
        self.assertIsNone(interpret_use('inside','access',1,None))
        self.assertIsNone(interpret_use('edge','items',(),None))
        self.assertEqual(interpret_use('inside','access',False,None),'q2')
        self.assertEqual(interpret_use('edge','items',('k',),None),'q1')
        self.assertEqual(interpret_use('other','channel','k',None),'q4')

    def test_binding(self):
        stop,thread = Event(),Queue()
        def second():
            thread.put(current_invocation())
            stop.wait(10)
        t = Thread(target=second)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(stop.set)
        me = Claim(current_invocation(),'a','order',None)
        other = Claim(thread.get(timeout=5),'b',None,'case')
        reg = TaskMap('token',now(),now()+1_000_000_000,(me,other))
        start=now()
        use=('inside','access',True,None)
        f=lambda r,a,b:predict(r,'token',start,a,b,True,use)
        self.assertEqual(f(reg,'a','a'),(('q0',),)*3)
        self.assertEqual(f(reg,'b','b'),(('q0',),('q0','q2'),('q0','q2')))
        self.assertEqual(f(reg,None,None),f(reg,'b','b'))
        self.assertEqual(f(reg,'b','a'),(('q0',),)*3)
        self.assertEqual(predict(reg,'token',start,'a','a',True,None),(('q0',),)*3)
        self.assertEqual(predict(reg,'token',start,'a','a',False,use),(('q0','q2'),)*3)
        unknown=replace(reg,jobs=(replace(me,ticket=None),other))
        self.assertEqual(f(unknown,'a','a'),(PHASES,)*3)
        self.assertEqual(f(replace(reg,token='old'),'a','a'),(PHASES,)*3)
        self.assertEqual(predict(reg,'token',reg.ready,'a','a',True,use),(PHASES,)*3)
        self.assertEqual(f(replace(reg,expires=start),'a','a'),(PHASES,)*3)
        for jobs in [(me,me),(me,replace(other,invocation=me.invocation)),
                     (me,replace(other,ticket='x'))]:
            with self.assertRaises(ValueError):
                replace(reg,jobs=jobs)
        stop.set()
        t.join()
        with self.assertRaises(ValueError):
            replace(reg)
