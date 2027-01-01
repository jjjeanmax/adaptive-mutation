import unittest

from phase_completion_context445 import Context, Stream, RULES, top
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


def history(ops, flag=False):
    return tuple(((op,flag),None) for op in ops)


class ContextTest(unittest.TestCase):
    def setUp(self):
        self.ref = ConsistentRetirement(ShortMemory(3, {
            ((('C',None),('C',None),('G',None)),'O'):1,
            ((('X',None),),'O'):4,
            }), [[('D',200,3)]*3])
        self.learner = Context()
        self.learner.add(('C',None,'G'),'D',2)
        self.learner.add(('X',),'O',1)
        self.learner.add(('D',),'C',4)

    def test_no_invented_start_or_false_adjacency(self):
        counts = self.learner.counts
        self.assertNotIn(((),None),counts)
        self.assertNotIn((('C','G'),'D'),counts)
        self.assertNotIn((('C',None,'G'),'D'),counts)
        self.assertEqual(counts[(('G',),None)][2],1)
        self.learner.add((None,),'D',1)
        self.assertNotIn(((),None),counts)
        self.learner.add((),'G',0)
        self.assertEqual(counts[((),None)],{0:1})

    def test_forecast_does_not_read_current_kind(self):
        f = self.learner.freeze(self.ref)
        self.assertEqual({f(history('CCG'),op)[1] for op in 'GDCRXOHJ'},{4})
        self.assertEqual(f(history('CCG'),'O'),(1,4,63,4,5,5))
        self.assertEqual(f(history('X'),'O'),(4,2,2,4,4,6))

    def test_unsupported_and_tied_context(self):
        f = self.learner.freeze(self.ref)
        self.assertEqual(f(history('HH'),'O'),(63,)*len(RULES))
        self.assertEqual(top({1:2,2:2,3:1}),6)
        self.assertEqual(top({}),63)
        self.learner.add(('G',),'D',0)
        self.assertEqual(self.learner.freeze(self.ref)(history('G'),'C')[1],5)
        self.assertEqual(f(history('G'),'C')[1],4)

    def test_earlier_retirement(self):
        f = self.learner.freeze(self.ref)
        self.assertEqual(f(history('DDD',True),'G')[3],2)
        self.assertEqual(f(history('DDD'),'G')[3],16)

    def test_joint_states_and_label_symmetry(self):
        for lane in (0,1):
            s = Stream(self.ref,self.learner.freeze(self.ref))
            for op in 'XD':
                s.issue(op)
                s.observe(False)
            s.returned(lane)
            pair = s.issue('O')[1]
            self.assertEqual(pair[lane],2|16)
            self.assertEqual(pair[1-lane],0)
            s.observe(False)
            s.returned(1-lane)
            s.returned(lane)
            s.check_end()

    def test_stream_errors(self):
        for args in [((None,'bad'), 'G',1), ((),None,1), ((), 'G',True),
                     (('G',)*4,'X',2), (['X'],'C',0)]:
            with self.assertRaises(ValueError):
                self.learner.add(*args)
        s = Stream(self.ref,self.learner.freeze(self.ref))
        s.issue('D')
        with self.assertRaises(ValueError):
            s.issue('C')
        with self.assertRaises(ValueError):
            s.check_end()
