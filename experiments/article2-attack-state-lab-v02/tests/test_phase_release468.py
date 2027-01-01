import unittest

from phase_source467c import train, Guard
from phase_release468 import Release, RULES


class TestRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t, _ = train([[('G',200,0),('R',200,0)],
                          [('H',200,4),('J',200,4),('R',200,5),('R',200,5)]])

    def test_completes_only_once(self):
        for r in RULES:
            a = Release(self.t, r)
            a.observe('G', None)
            self.assertFalse(a.issue(2, 2)[1])
            with self.assertRaises(ValueError):
                a.issue(2, 2)

    def test_match_and_change(self):
        for r in ('binding', 'with_six', 'with_once'):
            a = Release(self.t, r)
            self.assertEqual(a.issue(2, 3), (32, True))
            for wrong in [(1,3), (2,None), (2,2)]:
                with self.assertRaises(ValueError):
                    a.issue(*wrong)
            with self.assertRaises(ValueError):
                a.observe('H', 200)
            for _ in range(2):
                self.assertEqual(a.issue(2, 3), (32, True))
            with self.assertRaises(ValueError):
                a.issue(2, 3)

    def test_known_signal_and_unknown(self):
        for r in ('with_six', 'with_once', 'with_prior', 'with_suffix'):
            a, b = [Release(self.t, name) for name in (r, r.removeprefix('with_'))]
            for op in 'HJ':
                for lane in (a,b):
                    lane.observe(op,200)
            self.assertEqual(a.issue(33,None), b.issue(34,None))
        self.assertEqual(Release(self.t, 'binding').issue(0,None),(63,False))

    def test_repeats_reuse_first_result(self):
        a = Release(self.t, 'once')
        for op in 'HJ':
            a.observe(op,200)
        for _ in range(3):
            self.assertEqual(a.issue(1, None), (32,True))
        self.assertEqual(a.primary.history, '')
        self.assertEqual(a.attempts,3)

    def test_agreement_is_union(self):
        for line in ('G','HJ','GOG','OOHJ'):
            a = Release(self.t, 'agree')
            x, y = [Guard(self.t,r) for r in ('six','no_codes')]
            for j, op in enumerate(line):
                code = 401 if j == 0 else 200
                a.observe(op,code)
                for z in (x,y):
                    z.begin(op)
                    z.finish(code)
            m = x.begin('R')[0] | y.begin('R')[0]
            self.assertEqual(a.issue(2,3), (m, m==32))

    def test_bad_values(self):
        with self.assertRaises(ValueError):
            Release(self.t,'bogus')
        a = Release(self.t, 'prior')
        for op in ('R','?',False):
            with self.assertRaises(ValueError):
                a.observe(op,200)
        for who in (-1,True,'3',None):
            with self.assertRaises(ValueError):
                a.issue(who,None)
        for o,k in [('O',401),('L',200),('J',200)]:
            a.observe(o,k)
        self.assertEqual(a.issue(3,None), (32,True))


if __name__ == '__main__':
    unittest.main()
