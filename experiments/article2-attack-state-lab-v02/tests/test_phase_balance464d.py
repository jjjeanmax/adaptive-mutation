import unittest

from phase_balance464d import Segment,build
from phase_forward464c import Forward

H=('H',200,4)
J=('J',200,4)
R=('R',200,5)
G=('G',200,0)


class Adjust(unittest.TestCase):
    def test_one_vote_per_edge(self):
        rows=[[H,J]*7+[R]]
        direct,raw,control,model=build(rows)
        state=(4,J[:2])
        for obj,key in [(model,state),(control,J[:2])]:
            self.assertAlmostEqual(obj.advance(key,R[:2])[0][2],.98/2+.02/15)
        self.assertAlmostEqual(raw.advance(state,R[:2])[0][2],.98/7+.02/15)

    def test_exit_and_restart(self):
        line=[H,J,H,J,R,G,H,J,R]
        m=Segment([line])
        self.assertAlmostEqual(m.advance((4,J[:2]),R[:2])[0][2],.98*2/3+.02*2/9)
        self.assertAlmostEqual(m.advance((0,G[:2]),H[:2])[0][2],.98+.02*3/9)
        with self.assertRaises(ValueError):
            Segment([[('G',None,0)]])

    def test_no_training_leak_at_inference(self):
        for transitions in build([[G,H,J,R]]):
            f=Forward(transitions)
            f.feed(None,'R',200)
            result=f.feed(0,None,200)
            self.assertEqual(result[:2],(32,32))
            f.finish()
        with self.assertRaises(ValueError):
            Segment([])


if __name__=='__main__':
    unittest.main()
