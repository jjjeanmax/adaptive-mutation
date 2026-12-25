import unittest

from phase_episode_age import Episode, Pattern, resolve, MISSING, signature, Lane, MS


def packet(tick,events,reverse=False):
    parts=[dict(count=len(events),tail=events[-4:]),None]
    return dict(until=(tick*50-10)*MS,parts=list(reversed(parts)) if reverse else parts)


def event(t):
    return [dict(source='flow',occurred_s=t,received_s=t)]


class Fake:
    def __init__(self):
        self.probabilities=(0.,0.,1.,0.,0.,0.)

    def score(self,row,status):
        return self


class EpisodeTests(unittest.TestCase):
    def test_permutation_and_missing(self):
        a,b=Pattern(),Pattern()
        for tick in range(4,17):
            items=[[i*50*MS,200] for i in range(1,tick)]
            left=a.step(tick,event((tick-1)/20),packet(tick,items))
            self.assertEqual(left,b.step(tick,event((tick-1)/20),packet(tick,items,True)))
            self.assertEqual(len(left),142)
        self.assertIsNone(a.step(17,event(.80),dict(until=840*MS,parts=[None,None])))
        self.assertTrue(a.valid)

    def test_boundary_and_irreversible_corruption(self):
        for frame in [packet(4,[[190*MS,200]]),packet(4,[[180*MS,False]]),
                      dict(until=191*MS,parts=[None,None])]:
            test=Episode(Fake())
            self.assertEqual(test.step(4,event(.1),frame,2),(6,6,6))
            self.assertEqual(test.step(5,event(.21),packet(5,[[220*MS,200]]),2),(6,6,6))
        r=Pattern()
        self.assertIsNone(r.step(4,event(.2),packet(4,[[100*MS,200]])))
        self.assertFalse(r.valid)

    def test_tampering_with_previous_response(self):
        r=Pattern()
        self.assertIsNotNone(r.step(4,event(.1),packet(4,[[120*MS,200]])))
        self.assertIsNone(r.step(5,event(.2),packet(5,[[120*MS,201]])))
        self.assertFalse(r.valid)

    def test_no_self_renewal(self):
        r=Episode(Fake())
        for tick in range(4,11):
            msg=packet(tick,[[((tick-1)*50)*MS,200]]) if tick==4 else packet(tick,[[150*MS,200]])
            if tick>=5:
                msg=packet(tick,[[k*50*MS,200] for k in range(3,tick)])
            q=r.step(tick,event((tick-1)/20),msg,2 if tick==4 else 6)
            self.assertEqual(q[2],2 if tick<10 else 6)

    def test_thresholds(self):
        self.assertEqual(resolve(1,[1],(.2,.8,0,0,0,0)),(1,1,1))
        self.assertEqual(resolve(4,[4],(.201,0,0,0,.799,0)),(6,4,6))
        self.assertEqual(resolve(6,[3],(.015,0,0,.985,0,0)),(6,3,3))
        self.assertEqual(resolve(6,[3,2],(0,0,0,1,0,0)),(6,6,6))
        self.assertEqual(resolve(2,[1],(0,1,0,0,0,0)),(2,2,2))
        with self.assertRaises(ValueError):
            resolve(4,[0]*6,())

    def test_no_claim_from_a_gap(self):
        lane=Lane()
        lane.advance(dict(count=2,tail=[[50*MS,200],[60*MS,200]]),100*MS)
        self.assertEqual(signature(lane,120*MS,False),MISSING)
        self.assertEqual(signature(lane,311*MS,True),MISSING)
        lane.advance(dict(count=7,tail=[[v*MS,200] for v in (120,130,165,170)]),180*MS)
        self.assertEqual(len(lane.groups),2)
        self.assertEqual(signature(lane,180*MS,True)[8],1)
        self.assertEqual(signature(lane,195*MS,True)[8],2)
