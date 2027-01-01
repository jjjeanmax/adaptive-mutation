import unittest

from phase_case_peers435 import PeerObjects, PeerFit
from phase_case_profile import Alert, LABELS

X = frozenset({(1,11)})
Y = frozenset({(2,11)})
A = Alert('c','d',(('k','r'),))


class PeerTests(unittest.TestCase):
    def test_simultaneous_and_missing(self):
        h = PeerObjects()
        self.assertEqual(h.before(1,((1,X),(2,X),(None,X),(3,frozenset()))),
                         ((1,0,0,0,0,0),(1,0,0,0,0,0),None,None))
        self.assertEqual(h.before(2,((2,X),(4,X),(1,Y))),
                         ((1,1,2,1,1,1),(1,1,2,0,1,2),(1,0,0,0,0,0)))
        self.assertEqual(h.before(3,((1,X|Y),))[0],(2,2,5,2,1,2))
        with self.assertRaises(ValueError):
            h.before(3,((1,X),))

    def test_delayed_and_lost(self):
        for model,n in ((PeerObjects(lag=1),2),(PeerObjects(omit_period=5),1)):
            self.assertEqual(model.before(1,((1,X),))[0][1],0)
            self.assertEqual(model.before(2,((1,X),))[0][1],0)
            self.assertEqual(model.before(4,((1,X),))[0],(1,1,n,n,0,0))

    def test_bad_event_does_not_change_prefix(self):
        for row in ((True,X),(1,{(1,2)}),(1,frozenset({(1,True)}))):
            h = PeerObjects()
            with self.assertRaises(ValueError):
                h.before(1,(row,))
            self.assertEqual(h.before(1,((1,X),))[0][1],0)

    def test_no_ids_and_no_future(self):
        def replay(a,b):
            h = PeerObjects()
            return [h.before(t,rows) for t,rows in
                    enumerate([((a,X),),((a,X),(b,X)),((a,X),(b,Y))])]
        self.assertEqual(replay(10,11),replay(1,0))

    def test_volume_and_fallback(self):
        fit = PeerFit()
        c = (20,2,3,1)
        for i,k in enumerate(LABELS):
            fit.add([(A,c,(1,1,4,0,1,i+1))],k)
        model = fit.freeze()
        raw = model.predict(A,c,None)
        self.assertEqual(len(set(raw[1:])),1)
        first = model.predict(A,c,(1,1,4,0,1,1))
        second = model.predict(A,c,(1,1,4,0,1,2))
        self.assertEqual(first[:-1],second[:-1])
        self.assertGreater(first[-1][0],second[-1][0])
        for p in first+second:
            self.assertAlmostEqual(sum(p),1)
