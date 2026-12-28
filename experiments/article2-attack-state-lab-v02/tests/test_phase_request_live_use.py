from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import perf_counter_ns as now
import sys
import unittest

from phase_request_live_use import (LIMIT, Edge, Invocation, Request, Scope,
                                    estimate, compile_map, monitor, observe)


def choose(prefix, target, full, read):
    if (prefix < target) | full:
        weight = 7
    else:
        weight = 6
    value = read()
    return prefix + value*weight - 6*value


def late(prefix, target, full, read):
    value = read()
    if prefix < target:
        return prefix + value
    return prefix


def curve(prefix, target, full, read):
    if full:
        w = 0
    else:
        w = 1
    value = read()
    return prefix + w*value*value


def twice(prefix, target, full, read):
    if full:
        w = 0
    else:
        w = 1
    return prefix + w*read() + read()


S = Scope('s','task','run','part','v','sink')
R = Request(S,2,'a','b',0,1)
CODE = choose.__code__


@unittest.skipUnless(sys.implementation.name == 'cpython' and sys.version_info[:2] == (3,12),
                     'receiver interpreter contract')
class LiveUse(unittest.TestCase):
    def setUp(self):
        self.map = compile_map(CODE)
        self.job = Invocation(R,CODE,2)
        self.edge = Edge(self.job,CODE,self.map.source,self.map.paths[0][0],3)

    def test_map(self):
        self.assertEqual([x[1] for x in self.map.paths],[1,0])
        for fn in (late,curve,twice):
            self.assertIsNone(compile_map(fn.__code__))
        self.assertIsNone(compile_map(choose))

    def test_mask(self):
        for mask in range(1,64):
            e = self.edge
            other = e._replace(destination=self.map.paths[1][0])
            self.assertEqual(estimate(mask,1,self.job,self.map,(e,),4),(1,False,mask|1))
            self.assertEqual(estimate(mask,2,self.job,self.map,(e,),4),(1,True,mask))
            self.assertEqual(estimate(mask,1,self.job,self.map,(other,),4),(2,True,mask))
            self.assertEqual(estimate(mask,2,self.job,self.map,(other,),4),(2,False,mask))
            for expected in [None,True,0,3]:
                self.assertEqual(estimate(mask,expected,self.job,self.map,(e,),4),
                                 (1,False,mask))
        for mask in [None,0,True,64]:
            self.assertEqual(estimate(mask,1,self.job,self.map,(self.edge,),4),(0,False,63))

    def test_invocation_identity_and_gaps(self):
        e = self.edge
        self.assertEqual(estimate(8,1,self.job,self.map,(e,),1+LIMIT),(1,False,9))
        for at in (0,1,2,3,2+LIMIT,True,None):
            self.assertEqual(estimate(8,1,self.job,self.map,(e,),at),(0,False,8))
        for events in [(),(e,e),(None,),None,[e]]:
            self.assertEqual(estimate(8,1,self.job,self.map,events,4),(0,False,8))
        clone = CODE.replace()
        self.assertEqual(clone,CODE)
        for kw in [dict(owner=Invocation(R,CODE,2)),dict(source=0),dict(destination=0),
                   dict(seen=1),dict(seen=4),dict(code=clone),dict(seen=True)]:
            self.assertEqual(estimate(8,1,self.job,self.map,(e._replace(**kw),),4),
                             (0,False,8))
        self.assertEqual(estimate(8,1,self.job,compile_map(clone),(e,),4),(0,False,8))

    def test_real_branches_bound_to_two_callers(self):
        gate = Barrier(2,timeout=10)
        def run(full):
            t = now()
            job = Invocation(R._replace(at=t),CODE,t)
            calls = []
            def read():
                gate.wait()
                calls.append(estimate(8,2,job,self.map,tuple(events),now()))
                return 11
            with observe(job) as events:
                answer = choose(18,18,full,read)
            return answer,calls
        with monitor(CODE), ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(run,[False,True])),
                             [(18,[(2,False,8)]),(29,[(1,True,8)])])

    def test_nested_and_cleanup(self):
        tool = 4
        with self.assertRaisesRegex(RuntimeError,'intentional'):
            with monitor(CODE,tool), observe(self.job) as events:
                with observe(self.job) as inner:
                    choose(2,1,True,lambda:3)
                for _ in range(5):
                    choose(2,1,False,lambda:3)
                self.assertEqual(len(inner),1)
                self.assertEqual(len(events),2)
                raise RuntimeError('intentional')
        self.assertIsNone(sys.monitoring.get_tool(tool))
