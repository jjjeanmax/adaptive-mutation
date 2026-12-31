import unittest
from phase_login_origins import Origins, ROUTINE, ACCESS, BOTH, HOUR


class TestOrigins(unittest.TestCase):
    def setUp(self):
        self.a, self.b = object(), object()

    def test_repeated_alternate_and_resume(self):
        s = Origins()
        values = [s.issue(i,[o])[0].retained for i,o in enumerate([self.a]*3+[self.b]*2+[self.a])]
        self.assertEqual(values,[BOTH,BOTH,ROUTINE,ACCESS,ACCESS,ROUTINE])

    def test_equal_times(self):
        s = Origins()
        self.assertEqual([x.retained for x in s.issue(0,[self.a]*2)],[BOTH,BOTH])
        with self.assertRaises(ValueError):
            s.issue(0,[self.a])
        self.assertEqual(s.issue(1,[self.b])[0].retained, ACCESS)

    def test_ambiguous_origins(self):
        s = Origins()
        s.issue(1,[self.a,self.b])
        s.issue(2,[self.b])
        self.assertEqual(s.issue(3,[self.b])[0].retained,BOTH)

    def test_expiry_not_reset(self):
        s = Origins()
        s.issue(1,[self.a,self.a])
        s.issue(2,[self.b])
        self.assertEqual(s.issue(HOUR+2,[self.b])[0].retained,ACCESS)
        self.assertEqual(s.issue(HOUR+3,[self.b])[0].retained,BOTH)

    def test_delay_is_strict(self):
        s = Origins(history_lag=5)
        s.issue(1,[self.a,self.a])
        self.assertEqual(s.issue(6,[self.b])[0].retained,BOTH)
        self.assertEqual(s.issue(7,[self.b])[0].retained,ACCESS)

    def test_absence_does_not_create_origin(self):
        s = Origins()
        s.issue(1,[None,None])
        self.assertEqual(s.issue(2,[self.a])[0],(ROUTINE,BOTH,ACCESS,BOTH))
        self.assertEqual(s.issue(3,[None])[0],(ROUTINE,BOTH,BOTH,BOTH))

    def test_invalid_no_mutation(self):
        s = Origins()
        for bad in ([],[0],['source']):
            with self.assertRaises(ValueError):
                s.issue(0,bad)
        self.assertEqual(s.issue(0,[self.a])[0].retained,BOTH)
        with self.assertRaises(ValueError):
            Origins(history_lag=-1)
