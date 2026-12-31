import unittest
from phase_compatible_completion426 import Compatible, ShortMemory


class CompletionTests(unittest.TestCase):
    def setUp(self):
        table = {
            ((),'D'):1, ((('G',200),),'D'):1, ((('G',404),),'D'):2,
            ((('H',200),),'D'):4, ((('G',None),),'D'):1,
            ((('G',200),('D',200)),'D'):1,
            ((('G',404),('D',200)),'D'):2,
        }
        point = ShortMemory(2,table)
        table[((('G',200),),'D')] = 9
        self.model=Compatible(point,ShortMemory(2,table))
        self.c=self.model.cursor()

    def test_partial_completion(self):
        self.assertEqual(self.c.issue(1,'D',prior='G'),11)
        self.c.finish(200)
        self.assertEqual(self.c.issue(2,'D'),3)
        self.c.finish(200)
        self.assertEqual(self.c.issue(3,'D'),63)

    def test_no_type(self):
        self.assertEqual(self.c.issue(1,'D'),15)

    def test_missing_status(self):
        self.c.issue(0,'G')
        self.c.finish(None)
        self.assertEqual(self.c.issue(1,'D'),11)

    def test_no_training_support(self):
        self.assertEqual(self.c.issue(1,'D',prior='J'),63)

    def test_known_completions_keep_point(self):
        self.c.issue(0,'G')
        self.c.finish(200)
        self.assertEqual(self.c.issue(1,'D'),1)

    def test_long_gap(self):
        self.assertEqual(self.c.issue(10**12,'D',prior='D'),3)
        self.assertEqual(self.c.history,(None,('D',None)))

    def test_reject_invalid(self):
        for rank,op,prior in [(0,'D','G'),(1,'D','?'),(-1,'D',None),(True,'G',None),(0,1,None)]:
            with self.assertRaises(ValueError):
                self.c.issue(rank,op,prior=prior)
        with self.assertRaises(ValueError):
            self.c.finish(200)
        self.assertEqual(self.c.issue(0,'D'),1)
        with self.assertRaises(ValueError):
            self.c.issue(1,'D')
        with self.assertRaises(ValueError):
            self.c.finish(999)
        self.c.finish(200)
        with self.assertRaises(ValueError):
            self.c.issue(0,'G')
        with self.assertRaises(ValueError):
            Compatible(self.model.point,ShortMemory(0,{}))

    def test_zero_memory(self):
        model=ShortMemory(0,{((),'D'):16})
        c=Compatible(model,model).cursor()
        for rank in [1,3]:
            self.assertEqual(c.issue(rank,'D',prior='G'),16)
            c.finish(None)
            self.assertFalse(c.history)

    def test_allowed_transitions(self):
        from phase_request_calibrated import Filter
        from phase_compatible_completion426 import Guarded
        rules=Filter(frozenset({(15,4,'D')}))
        observer=Guarded(self.model,rules)
        with self.assertRaises(ValueError):
            observer.issue(0,'G',prior='H')
        self.assertEqual(observer.issue(1,'D',prior='H'),4)
        self.assertEqual(Guarded(self.model,rules).issue(1,'D'),15)
        self.assertEqual(Guarded(self.model,rules).issue(1,'D',prior='G'),15)
        self.assertEqual(Guarded(self.model,Filter(frozenset())).issue(1,'D',prior='H'),15)
        with self.assertRaises(ValueError):
            observer.finish(-1)
        observer.finish(200)
        self.assertEqual(observer.issue(2,'D'),3)
        with self.assertRaises(TypeError):
            Guarded(self.model,None)
