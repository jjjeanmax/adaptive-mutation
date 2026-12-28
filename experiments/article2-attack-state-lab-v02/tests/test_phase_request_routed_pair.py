import unittest

import phase_request_routed_pair as rp


def leaf(index,d):
    return [-1,*[int(j==index)*rp.SCALE for j in range(d)]]


def path(v,kind=1,history=False):
    x = [0]*rp.WIDTH
    x[0] = v
    x[rp.WIDTH-5*rp.COUNT+kind] = 1
    if history:
        x[rp.WIDTH-4*rp.COUNT+1]=1
    return tuple(x)


class TestRoutedPair(unittest.TestCase):
    def setUp(self):
        phase = [[0,1,1,2],leaf(0,6),leaf(5,6)]
        route = [[0,1,1,2],leaf(1,2),leaf(0,2)]
        self.model = rp.RoutedPair([phase]*rp.TREES,[route]*rp.TREES)

    def test_flip(self):
        a,b = path(0),path(1)
        x,d = self.model.predict([(a,b)],1)
        y,e = self.model.predict([(b,a)],1)
        self.assertEqual(x,(1,32,1,1,63))
        self.assertEqual(y,(32,1,1,1,63))
        self.assertEqual(d,e)
        self.assertEqual([rp.choose(x,i) for i in (0,1,None)],[1,32,1])

    def test_unknown(self):
        a,b = path(0,0),path(1,0,True)
        x,d = self.model.predict([(a,b)],0)
        self.assertEqual(x,(63,32,63,63,63))
        self.assertIsNone(d)

    def test_unavailable(self):
        x,d = self.model.predict([(None,path(1))],1)
        self.assertEqual(x,(0,32,32,32,32))
        self.assertEqual(rp.choose(x,0),32)
        self.assertEqual(d[0],d[2])

    def test_missing(self):
        self.assertEqual(self.model.predict([],0),((0,0,63,63,63),None))

    def test_balanced(self):
        a = path(1)
        self.assertEqual(self.model.weight(a,a),500000)
        self.assertEqual(self.model.predict([(a,a)],1)[0],(32,)*5)

    def test_multiple(self):
        a,b = path(0),path(1)
        x,d = self.model.predict([(a,b),(b,a)],1)
        self.assertEqual(x,(33,33,1,1,63))
        self.assertIsNone(d)

    def test_rounded_complement(self):
        for j in range(49):
            s = (500000,150000,100000,100000,100000,50000)
            self.assertEqual(rp.combine(s,s[::-1],j),rp.combine(s[::-1],s,10**6-j))
            self.assertEqual(sum(rp.combine(s,s[::-1],j)),10**6)

    def test_invalid(self):
        for bad in ([(None,None)],[(path(1),)],[(path(1,2),path(1))],[((1,),None)]):
            with self.assertRaises(ValueError):
                self.model.predict(bad,1)
        for key in (-1,2,True,0.0):
            with self.assertRaises(ValueError):
                rp.choose((1,1,1,1,1),key)
        with self.assertRaises(ValueError):
            rp.choose((1,0,0,1,1),1)
        with self.assertRaises(ValueError):
            self.model.predict([],True)
        with self.assertRaises(ValueError):
            rp.RoutedPair([],[])
