import unittest

from phase_early_assignment437 import Binding, Pending, Index, validate, valid
from phase_short_memory424 import ShortMemory


class Transfer(unittest.TestCase):
    def setUp(self):
        self.model = ShortMemory(3,{((), 'D'):1, ((('C',None),),'D'):8})
        self.entries = ((7,3,111,()),(9,1,123,(('C',None),)))
        validate(self.entries)
        self.index = Index(self.model)
        self.a = Binding(22,1,7,3,111,11,'D')
        self.b = Binding(22,2,9,1,123,12,'D')

    def make(self,start=None):
        return Pending(self.index.histories(self.entries),start or self.a)

    def test_change_and_session_independence(self):
        self.assertEqual(self.make().consume(self.b),8)
        self.assertEqual(self.make().consume(self.b._replace(session=11)),8)
        self.assertEqual(self.make().consume(self.a._replace(generation=2,session=12)),1)

    def test_return(self):
        newer = self.a._replace(generation=3)
        self.assertEqual(self.make().receive(newer),(newer,1))
        self.assertEqual(self.make().receive(self.b),(self.b,8))
        self.assertEqual(self.make().consume(self.a._replace(generation=3)),1)
        self.assertIsNone(self.make(self.b).consume(self.a))
        self.assertIsNone(self.make().consume(self.b._replace(generation=1)))

    def test_current_only_once(self):
        p = self.make()
        self.assertEqual(p.consume(self.a),1)
        self.assertIsNone(p.consume(self.a))
        self.assertIsNone(p.consume(self.b))

    def test_cancel(self):
        p = self.make()
        self.assertIsNone(p.consume(None))
        self.assertIsNone(p.consume(self.a))

    def test_reject_other_binding(self):
        for k,v in (('step',7),('owner',111),('operation','C'),('revision',3),
                    ('command',100),('generation',0),('session',False)):
            p = self.make()
            self.assertIsNone(p.consume(self.b._replace(**{k:v})))
            self.assertIsNone(p.consume(self.a))

    def test_bad_coordinates(self):
        for b in (self.a._replace(command=22.),self.a._replace(generation=True),
                  self.a._replace(operation=[]),tuple(self.a),self.a._replace(revision=-1)):
            self.assertFalse(valid(b))
            self.assertRaises(ValueError,self.make,b)
            self.assertIsNone(self.make().consume(b))

    def test_missing_history(self):
        self.assertRaises(ValueError,self.make,self.a._replace(step=99))
        b = self.a._replace(operation='G')
        self.assertEqual(self.make(b).consume(b),63)

    def test_reject_history_mismatch(self):
        for entries in ((),self.entries*2,((7,3,111,(('D',90),)),),
                        ((7,3,111,(('D',200),)*4),),((1,1,1,()),(2,1,1,()))):
            self.assertRaises(ValueError,validate,entries)

    def test_immutable_training(self):
        row = self.index.histories(self.entries)
        p = Pending(row,self.a)
        self.assertRaises(TypeError,self.mutate,row[7,3,111])
        row.clear()
        self.assertEqual(p.consume(self.b),8)

    @staticmethod
    def mutate(row):
        row['D'] = 32
