"""Checks for task and clock provenance, prefix isolation and boundary attribution."""
from array import array
import unittest

import predict270a as launch
import score270a as pairs
import score270d as timing
from phase_order_scope import Evidence, Relation
from phase_order_response_context import PriorText, terms


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.task = launch.Task('a','b','c','d','e','f')
        self.areas = frozenset({'one'})
        self.order = launch.Allocation(self.task,self.areas,2)
        self.job = launch.Launch(self.task,self.areas,3,4)

    def test_deadline(self):
        def joint(at):
            return launch.reconcile(self.task,self.order,self.order,self.job,at=at,margin=1)[2]
        self.assertEqual(joint(7).available,self.areas)
        self.assertFalse(joint(6).conditional)

    def test_binding_and_clocks(self):
        for changed in (self.job._replace(task=launch.Task('a','b','c','d','e','g')),
                        self.job._replace(received=2),self.job._replace(recorded=True),
                        self.job._replace(areas=frozenset({'other'}))):
            joint = launch.reconcile(self.task,self.order,self.order,changed,at=5)[2]
            self.assertFalse(joint.conditional)
        conditional = launch.reconcile(self.task,self.order,self.order,
                                       self.job._replace(received=None),at=5)[2]
        self.assertEqual(conditional.conditional,self.areas)
        self.assertFalse(conditional.available)

    def test_parse_literal(self):
        valid = "Calling ['/path/runtests.py', '--test-type', '/example'] with output_timeout 90"
        self.assertEqual(launch.c.scope(valid),[launch.digest(b'/example')])
        for item in ("['/example']",r"'/ex\ample'","'/builds/local'"):
            self.assertEqual(launch.c.scope(valid.replace("'/example'",item)),[])
        self.assertIsNone(launch.c.scope('unrelated'))

    def test_maximum_matching(self):
        self.assertEqual(pairs.match([(0,1,1),(1,2,1),(2,3,0)]),(2,1,1))
        self.assertEqual(pairs.match([(0,1,1),(1,2,0),(2,3,1),(3,0,0)]),(2,0,2))

    def test_both_or_overlap(self):
        one,two = {'a'},{'b'}
        self.assertEqual(pairs.compare([one],[two],one,two),'both')
        self.assertEqual(pairs.compare([one],[two],one|two,two),'overlap')
        self.assertEqual(pairs.compare([one],[two],two,one),'wrong')
        self.assertEqual(pairs.compare([one],[two],one,set()),'unknown')


class PrefixTests(unittest.TestCase):
    def setUp(self):
        blank = Relation(None,None,None)
        self.args = ('list',{},Evidence((),(),False,False,False,False,blank,blank,()))
        self.reader = PriorText('routine task')

    def test_reply_only_after_close(self):
        other = PriorText('routine task')
        self.assertEqual(other.start(1,*self.args),self.reader.start(1,*self.args))
        self.reader.close(1,'first instruction')
        other.close(1,'different text')
        one,a = self.reader.start(2,*self.args)
        two,b = other.start(2,*self.args)
        self.assertEqual(one,two)
        self.assertNotEqual(a,b)
        self.assertIn('reply:first instruction',a)

    def test_gap_persists(self):
        self.reader.start(1,*self.args)
        self.reader.close(1,None)
        self.assertIsNone(self.reader.start(2,*self.args)[1])
        self.reader.close(2,'normal')
        self.assertIsNone(self.reader.start(3,*self.args)[1])

    def test_invalid_operation(self):
        with self.assertRaises(ValueError):
            self.reader.close(1,'premature')
        self.reader.start(1,*self.args)
        with self.assertRaises(ValueError):
            self.reader.start(2,*self.args)
        with self.assertRaises(ValueError):
            self.reader.close(2,'other')
        self.assertEqual(terms({'hidden':'hello','number':99}),('hello',))


class ClockTests(unittest.TestCase):
    def test_offsets(self):
        for size in (4096,65536):
            data = array('I',range(size//4))
            blocks = timing.trial.parts(data)
            self.assertEqual(len(blocks),size//512+1)
            offset = 0
            for i,block in enumerate(blocks,1):
                self.assertEqual(timing.boundary(i,True),offset)
                offset += len(block)*4
            self.assertEqual(data.tolist(),[v for block in blocks for v in block])

    def test_truncated_work(self):
        with self.assertRaises(ValueError):
            timing.trial.parts(array('I',range(1025)))
