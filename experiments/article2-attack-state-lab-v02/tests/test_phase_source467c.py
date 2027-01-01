import unittest

from phase_source467c import Guard, RULES, train


class SourceGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t, _ = train([[('G',200,0),('R',200,0)],
                          [('H',200,4),('J',200,4),('R',200,5),('R',200,5)]])

    def test_denial_has_no_code(self):
        for r in ('hold','suffix','six','no_codes'):
            g = Guard(self.t,r)
            for op in 'HJ':
                self.assertFalse(g.begin(op)[1])
                g.finish(200)
            self.assertTrue(g.begin('R')[1])
            with self.assertRaises(ValueError):
                g.finish(200)
            g.finish(None)
            g.begin('R')
            g.finish(None)

    def test_one_call_and_independent_enrollments(self):
        for r in RULES:
            a = Guard(self.t,r)
            b = Guard(self.t,r)
            self.assertEqual(a.begin('G'), b.begin('G'))
            with self.assertRaises(ValueError):
                a.begin('C')
            a.finish(401)
            b.finish(200)
            with self.assertRaises(ValueError):
                b.finish(200)
            self.assertEqual(b.begin('R')[1],r=='hold')
            b.finish(None)
        with self.assertRaises(ValueError):
            Guard(self.t,'unknown')

    def test_only_read_is_suppressed(self):
        for r in RULES:
            g = Guard(self.t,r)
            for op in 'GOLCHJDXX':
                self.assertFalse(g.begin(op)[1])
                g.finish(200)


if __name__ == '__main__':
    unittest.main()
