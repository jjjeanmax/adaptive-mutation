import unittest

from phase_gaps import ALL, GapModel
from phase_transition import (TransitionStream, movement, predict,
                              snapshot)
from phase_replay.transition_fit import SOURCES, split, left_label


def fake(width=374, offset=0):
    return GapModel(dict(columns=width,temperature=1.,threshold=.60,base=[0.]*6,
                         trees=[[[-1,0.,0,0,float(j==offset)*3.]] for j in range(480)]))


def event(t, **extra):
    return dict(occurred_s=t,received_s=t,source='auth',success=True,**extra)


class TestTransition(unittest.TestCase):
    def setUp(self):
        self.base = dict(control=fake(offset=1),robust=fake(offset=2))
        self.state = TransitionStream([], self.base)
        self.key = ('s','a')

    def test_strict_left_limit(self):
        self.assertEqual(left_label([0.,.2],[1,2],.2),1)
        self.assertEqual(left_label([0.,.2],[1,2],.201),2)
        with self.assertRaises(ValueError):
            left_label([.2],[0],.2)

    def test_split_rejects_reuse(self):
        rows = [dict(split='validation',family=str(i//6)+'-'+str(i%3).zfill(3)) for i in range(36)]
        a,b = split(rows)
        self.assertEqual((len(a),len(b)),(24,12))
        with self.assertRaises(ValueError):
            split(rows+[dict(split='train',family=a[0]['family'])])

    def test_base_preserved_and_calibration_not_used_as_input(self):
        prior,x,z = self.state.cut(self.key,.2,[event(.1)],SOURCES)
        self.assertEqual(prior.possible,(2,))
        self.assertEqual((len(x),len(z)),(391,578))
        self.assertEqual(prior,self.base['robust'].score(x[17:],'observed'))
        self.base['robust'].temp=10.
        self.base['control'].threshold=.99
        other,y,w = self.state.cut(('s','b'),.2,[event(.1,mandate='other',state=4)],SOURCES)
        self.assertEqual(x,y)
        self.assertEqual(z,w)
        self.assertEqual(other.possible,ALL)

    def test_support_ends_and_recovers_without_prior_label(self):
        heads = dict(snapshot=fake(391,3),transition=fake(578,4))
        r = predict(self.state,heads,self.key,.2,[event(.02)],SOURCES)
        self.assertEqual([x.possible for x in r],[(2,),(3,),(4,)])
        for k,t,status in [(5,.25,SOURCES),(6,.3,dict(SOURCES,flow=False)),(7,.35,SOURCES)]:
            v = predict(self.state,heads,self.key,k*.05,[],status)
            self.assertTrue(all(x.possible==ALL and not x.probabilities for x in v))
            self.assertNotIn(self.key,self.state.history)

    def test_memory_bound_and_reset(self):
        for i in range(4,51):
            t=i*.05
            self.state.cut(self.key,t,[event(t-.005)],SOURCES)
        self.assertEqual(len(self.state.history[self.key]),40)
        self.state.close(self.key)
        self.assertFalse(self.state.history)
        self.assertFalse(self.state.stream.rows)

    def test_no_future_or_foreign_support(self):
        with self.assertRaises(ValueError):
            self.state.cut(self.key,.2,[event(.2)],SOURCES)
        self.state.cut(self.key,.2,[event(.1)],SOURCES)
        self.assertIsNone(self.state.cut(('s','b'),.2,[],SOURCES)[1])

    def test_movement_uses_past_only(self):
        a,b=snapshot([2,0,0,0,0,0]),snapshot([0,2,0,0,0,0])
        self.assertEqual(movement([], (a,b))[0],0)
        self.assertEqual(movement([(a,b)],(b,a))[7],0)
        self.assertEqual(movement([(a,b)],(a,b))[7],1)


if __name__=='__main__':
    unittest.main()
