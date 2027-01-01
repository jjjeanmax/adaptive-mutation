import unittest

from phase_dispatch_context445 import Dispatch, features, RULES, Stream
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


class DispatchTest(unittest.TestCase):
    def setUp(self):
        self.ref = ConsistentRetirement(ShortMemory(3,{}),())
        self.model = Dispatch()
        for op,phase in (('C',0),('G',1),('G',1),('O',2),('H',4)):
            self.model.add(('C',),op,phase)
        self.answer = self.model.freeze(self.ref)
        self.h = ((('C',False),None),)

    def test_feature_coarsening(self):
        self.assertEqual(features(('G',),'G'),('GET','GD',True))
        self.assertEqual(features(('G',),'C'),('GET','CX',False))
        self.assertEqual(features(('G',),'J'),('POST','HJ',False))
        with self.assertRaises(ValueError):
            features((),'z')

    def test_method_collapses_but_class_separates(self):
        a,b = (self.answer(self.h,k) for k in ('O','H'))
        self.assertEqual((a[3],b[3]),(20,20))
        self.assertEqual((a[4],b[4]),(4,16))
        self.assertEqual(a[1],b[1])

    def test_repeat_and_method_independent(self):
        a,b = (self.answer(self.h,k) for k in ('C','G'))
        self.assertEqual(a[3],b[3])
        self.assertEqual((a[5],b[5]),(1,2))
        self.assertEqual(self.answer(self.h,'R')[4],a[1])

    def test_missing_and_new_history(self):
        self.assertEqual(self.answer((),'C'),(63,)*len(RULES))
        r = Stream(self.ref,self.answer,rules=RULES)
        r.issue('C')
        r.observe(False)
        r.returned(0)
        self.assertEqual(r.issue('H')[4],(16,63))
        r.observe(False)
        r.returned(0)
        r.check_end()
