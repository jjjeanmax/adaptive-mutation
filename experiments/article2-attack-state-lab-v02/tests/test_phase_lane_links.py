from unittest import TestCase

from phase_lane_links import Lanes, link, feats, MS, STEP


class TestLinks(TestCase):
    def test_isolated_edge(self):
        h = [[0,200,0,9],[1,401,1,1]]
        self.assertEqual(link(h,[[[5*MS,200]],[]]),{(0,0):[0,9]})
        self.assertEqual(link(h,[[[5*MS+1,200]],[]]),{})
        self.assertEqual(link(h,[[[0,401]],[]]),{})

    def test_one_response_two_recipients(self):
        self.assertFalse(link([[0,200,0,5]],[[[5,200]],[[6,200]]]))

    def test_competing_candidates(self):
        h = [[0,200,0,9],[1,200,0,1]]
        self.assertFalse(link(h,[[[0,200]],[[2,200]]]))

    def test_empty_and_expired(self):
        self.assertEqual(Lanes().update(4*STEP,[],[[],[]]),[None,None])
        self.assertIsNone(feats(0,[(0,200)],{},250*MS))

    def test_slots_and_renaming(self):
        h = [[1,200,1,4],[12*MS,200,0,4]]
        a = [[7,200],[14*MS,200]]
        x = Lanes().update(4*STEP,h,[a,[]])
        y = Lanes().update(4*STEP,[r[:3]+[167] for r in h],[[],a])
        self.assertEqual(x,y[::-1])
        z = Lanes().update(4*STEP,[],[a,[]])
        self.assertEqual(x[0][0],z[0][0])
        self.assertNotEqual(x[0][1],z[0][1])

    def test_lag_and_invalid_stream(self):
        obs = Lanes()
        self.assertRaises(ValueError, obs.update,4*STEP,[],[[[190*MS,200]],[]])
        self.assertRaises(ValueError, obs.update,4*STEP,[],[[],[]])
        obs = Lanes()
        obs.update(4*STEP,[],[[],[]])
        self.assertIsNotNone(obs.update(5*STEP,[],[[[190*MS,200]],[]])[0])

    def test_bad_rows(self):
        for bad in ([2,200,1,-1],[4*STEP,200,0,1],[0,True,0,1],[0,99,0,2],[0,203,3,7]):
            self.assertRaises(ValueError,Lanes().update,4*STEP,[bad],[[],[]])
        obs = Lanes()
        self.assertRaises(ValueError,obs.update,5*STEP,[],[[],[]])

    def test_missing_source_erases_history(self):
        a = Lanes()
        a.update(4*STEP,[],[[[150*MS,200]],[]])
        self.assertEqual(a.update(5*STEP,[],[[],[]],False),[None,None])
        self.assertEqual(a.update(6*STEP,[],[[],[]]),[None,None])
