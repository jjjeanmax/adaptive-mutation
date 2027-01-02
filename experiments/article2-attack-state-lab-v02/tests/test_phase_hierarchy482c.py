import unittest

from phase_bit482 import OneBit,History
from phase_hierarchy482c import TwoLevel,combine


class HierarchyTests(unittest.TestCase):
    def test_tie(self):
        self.assertEqual(combine({0:4,1:2,2:2},(.6,.1,.3,0,0,0),1),(7,5))

    def test_plurality_is_not_majority(self):
        self.assertEqual(combine({0:5,3:4,5:4},(.4,0,0,.2,0,.4),33),(40,32))

    def test_routine_and_zero_projection(self):
        self.assertEqual(combine({0:3,2:2},(0,0,1,0,0,0),4),(1,1))
        self.assertEqual(combine({0:1,2:2},(1,0,0,0,0,0),1),(4,4))

    def test_direct_and_gate_have_same_sample(self):
        jump={200:0,401:0,409:0,None:0}
        lines=[[('O',200,0),('G',200,0)]]*5+[
               [('O',401,1),('G',200,1)], [('O',409,2),('G',200,2)]]
        model=OneBit(lines,[{op:(1,jump) for op in 'GO'}])
        m=TwoLevel(model,lines)
        h=model.append(History(),'O')
        for k,r,p in [(None,None,6/9),(401,True,1/3),(409,False,6/8)]:
            masks,prob=m.predict(h,'G',k,r)
            self.assertEqual(masks[1],model.predict(h,'G','direct',k,r))
            self.assertAlmostEqual(prob,p)
        with self.assertRaises(ValueError):
            m.predict(History(),'G',200,True)


if __name__=='__main__':
    unittest.main()
