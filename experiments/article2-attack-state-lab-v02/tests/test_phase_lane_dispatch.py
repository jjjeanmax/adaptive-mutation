from unittest import TestCase
from phase_lane_dispatch import Dispatch, MS


class TestDispatch(TestCase):
    def test_no_history(self):
        for method in (0, 1, None):
            self.assertIsNone(Dispatch().vector(123, method))

    def test_expire_without_deciding_routine(self):
        d = Dispatch()
        d.observe(0,0,1,-1)
        self.assertIsNotNone(d.vector(2000*MS))
        self.assertIsNone(d.vector(2000*MS+1))

    def test_callback_after_opening_and_return_only(self):
        a,b = Dispatch(),Dispatch()
        a.observe(2,2,1,-1)
        self.assertIsNone(b.vector(3))
        self.assertIsNotNone(a.vector(3))
        for d in (a,b):
            d.observe(5,2,1,201)
        self.assertEqual(a.vector(7),b.vector(7))

    def test_no_key(self):
        for value in (None,1,False):
            d = Dispatch()
            self.assertEqual(d.decide(0,None,1,bound=value),(6,0))
            with self.assertRaises(ValueError):
                d.vector(1)

    def test_entry_only_adds_method(self):
        d = Dispatch()
        d.observe(0,0,0,-1)
        self.assertEqual(d.vector(MS,1),d.vector(MS)+[1])
        self.assertEqual(d.vector(MS,0),d.vector(MS)+[0])
        self.assertEqual(d.vector(MS)[4],1)

    def test_missing_result_does_not_inherit_success(self):
        d = Dispatch()
        d.observe(0,0,0,-1)
        d.observe(MS,MS,0,-1)
        d.observe(2*MS,MS,0,200)
        self.assertEqual(d.vector(3*MS)[8:10],[1,1])

    def test_lane_clock_translation(self):
        def sample(t0):
            d=Dispatch()
            for a in range(0,500,40):
                d.observe(t0+a*MS,t0+a*MS,0,-1)
            return d.vector(t0+550*MS,0)
        self.assertEqual(sample(0),sample(12345678))

    def test_duplicate_and_changed_method(self):
        for m,status in ((1,200),(0,-1)):
            d=Dispatch()
            d.observe(1,1,0,-1)
            with self.assertRaises(ValueError):
                d.observe(1,1,m,status)
            self.assertFalse(d.valid)

    def test_stale(self):
        d=Dispatch()
        d.observe(MS,MS,0,-1)
        with self.assertRaises(ValueError):
            d.vector(0)
        with self.assertRaises(ValueError):
            d.vector(2*MS)

    def test_invalid_input(self):
        for args in ((1,2,0,200),(1,0,0,-1),(False,0,1,0),(0,0,0,600),
                     (1,1,False,200),(0,0,0,True),(0,0,2,404)):
            with self.assertRaises(ValueError):
                Dispatch().observe(*args)

    def test_long_outstanding(self):
        d=Dispatch()
        d.observe(0,0,1,-1)
        d.observe(3000*MS,0,1,200)
        self.assertIsNone(d.vector(3000*MS))

    def test_nonserialized(self):
        d=Dispatch()
        d.observe(0,0,1,-1)
        d.observe(1,1,1,-1)
        with self.assertRaises(ValueError):
            d.observe(2,0,1,200)
