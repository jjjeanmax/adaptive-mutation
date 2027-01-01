import unittest

from phase_coissue446 import Pair, candidates

X = ("C", ("node", "GET", "page"))
Y = ("C", ("node", "GET", "next"))
Z = ("G", ("registry", "GET", "lookup"))
A = ((1, 1, 1), (32, 4, 4))
B = ((1, 1, 1), (8, 4, 4))
ZERO = (0, 0, 0)


class Tests(unittest.TestCase):
    def setUp(self):
        self.x, self.y = object(), object()

    def pair(self, mode, other=Y):
        handles = self.x, None if mode == "missing" else self.y
        return Pair(mode, (X, other), handles, (A, B if other == Z else A))

    def test_equal_routes(self):
        for mode in ("kind","route"):
            self.assertEqual(self.pair(mode,X).accept(0,self.y,X), A)

    def test_route_more_precise(self):
        self.assertEqual(self.pair("kind").accept(1,self.x,X), A)
        self.assertEqual(self.pair("route").accept(1,self.x,X),(A[0],ZERO))

    def test_lookup_independent_of_worker_order(self):
        p = self.pair("handle",X)
        self.assertEqual(p.accept(0,self.y,X),(ZERO,A[1]))
        self.assertEqual(p.accept(1,self.x,X),(A[0],ZERO))

    def test_kind_is_distinct(self):
        self.assertEqual(self.pair("kind",Z).accept(0,self.y,Z),(ZERO,B[1]))

    def test_lost_never_eliminates_other_lane(self):
        p = self.pair("missing",Z)
        self.assertEqual(p.accept(0,self.x,X),(A[0],ZERO))
        self.assertEqual(p.accept(1,self.y,Z),B)

    def test_handle_cannot_cross_assignment(self):
        self.assertIsNone(self.pair("handle").accept(0,self.y,X))
        self.assertIsNone(self.pair("handle").accept(1,object(),Y))

    def test_repeat(self):
        for slot in (0,1):
            p = self.pair("handle")
            p.accept(0,self.x,X)
            with self.assertRaises(ValueError):
                p.accept(slot,self.x,X)

    def test_invalid(self):
        for keys in ((self.x,self.x),(None,None),(self.x,0)):
            with self.assertRaises(ValueError):
                Pair("handle",(X,Y),keys,(A,A))
        with self.assertRaises(ValueError):
            Pair("route",(X,Y),(self.x,self.y),(A,B))

    def test_admission(self):
        def answer(h,op):
            return 0, h, 0, h if h == 1 or op == "C" else 32
        states = [(1,4,None,None)]
        self.assertEqual(candidates(answer,states,"G"), ((1,1,1),(32,4,32)))
        self.assertEqual(candidates(answer,states,"G","C"),((1,1,1),(32,4,4)))
        states.append((8,2,"O",None))
        self.assertEqual(candidates(answer,states,"G","C"),((1,1,1),(32,6,6)))

    def test_no_free_lane(self):
        with self.assertRaises(ValueError):
            candidates(None, [(1,2,"O","G")], "C")
