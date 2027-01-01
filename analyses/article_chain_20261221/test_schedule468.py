import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture468 import timely, shadow, tasks, LIMIT, WIDTH, KINDS


class Check(unittest.TestCase):
    def test_paired(self):
        own = (20,21,23,24,None,24)
        ctrl = (20,22,22,24,25,26)
        self.assertTrue(timely(own,[(ctrl,10)]*2,10,19,9))
        # Equal delivery time on just one control fails, as does a tie in age.
        for b,p,e in [(20,24,26),(21,25,26),(20,25,LIMIT+9)]:
            self.assertFalse(timely(own,[(ctrl,10),((b,b,b,b,p,e),10)],10,19,9))
        self.assertFalse(timely(own,[(ctrl,10),((*ctrl,11),10)],10,19,9))

    def test_replay_preserves_only_actual_prior_traffic(self):
        x = {0:(32,True),1:(1,False),2:(32,True),WIDTH:(32,True),
             WIDTH+1:(1,False),2*WIDTH:(32,True)}
        self.assertEqual(shadow(x,1),(1,WIDTH,WIDTH+1))
        self.assertEqual(shadow(x,2),(1,WIDTH+1,2*WIDTH))
        self.assertEqual(shadow({0:(1,False)},1),())

    def test_same_opportunities_for_both_roles(self):
        for key,jobs,truth,offers,due,_ in tasks(True):
            self.assertIn(key[1],KINDS)
            self.assertTrue(all(b>a for a,b in zip(due,due[1:])))
            for t in range(3):
                self.assertEqual(sorted(offers[t*WIDTH:(t+1)*WIDTH]),list(range(WIDTH)))
            for i in range(0,WIDTH,2):
                self.assertEqual({truth[i][-1],truth[i+1][-1]},{0,5})
                self.assertEqual(jobs[i][0]==jobs[i+1][0],truth[i][1]=='twin')


if __name__ == '__main__':
    unittest.main()
