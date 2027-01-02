import unittest
from itertools import product

from phase_effect478 import Job, direct, common, prepare, bind, BOTH, COLLECT, ROUTINE


class TestEffect(unittest.TestCase):
    def setUp(self):
        self.a = (0, 0, 1, 1)
        self.b = (2, 3, 3, 4)
        self.z = (0, 0, 0, 0)
        self.safe = Job(1, self.a, (8, 8, 7, 7), self.z)
        self.job = Job(2, self.a, self.b, self.z)

    def test_refuse_bad_domains(self):
        for values in ([], (2,), (), (7, 2, 1, True), None):
            with self.assertRaises(ValueError):
                Job(1, self.a, values, self.z)
        with self.assertRaises(ValueError):
            Job(True, self.a, self.a, self.z)

    def test_bridge_and_recoding(self):
        self.assertEqual(common(self.job), (True, self.z))
        self.assertEqual(common(self.safe), (False, (0, 0, 2, 2)))
        self.assertEqual(common(Job(1, self.a, self.b, (0, 1, 0, 1))),
                         (False, (0, 1, 2, 3)))

    def test_enumerated_maximality(self):
        for a, b, z in product(product(range(2), repeat=3), repeat=3):
            job = Job(0, a, b, z)
            extra, out = common(job)
            self.assertEqual(extra, direct(job))

            def factors(s, t):
                return all(z[i] != z[j] or s[i] != s[j] or t[i] == t[j]
                           for i, j in ((0, 1), (0, 2), (1, 2)))

            self.assertTrue(factors(a, out) and factors(b, out))
            for t in product(range(3), repeat=3):
                if factors(a, t) and factors(b, t):
                    self.assertTrue(factors(out, t))

    def test_same_size(self):
        job = Job(2, self.a, (1, 0, 1, 0), self.z)
        self.assertEqual(prepare('size', job).mask, ROUTINE)
        self.assertEqual(prepare('direct', job).mask, COLLECT)
        self.assertEqual(prepare('phase', job).mask, COLLECT)
        self.assertEqual(prepare('joint', job, ROUTINE).mask, BOTH)

    def test_rebind_including_reused_generation(self):
        new = Job(1, self.a, self.b, self.z)
        for rule in ('phase', 'direct', 'common', 'joint', 'size'):
            old = prepare(rule, self.safe, ROUTINE)
            self.assertEqual(bind(rule, old, new, True, ROUTINE),
                             prepare(rule, new, ROUTINE))
            self.assertEqual(bind(rule, old, new, False, ROUTINE).mode, 'stop')
        self.assertEqual(bind('stale', prepare('stale', self.safe), new, True).mode, 'pass')

    def test_missing(self):
        self.assertEqual(prepare('phase', None).mask, BOTH)
        with self.assertRaises(ValueError):
            prepare('joint', self.job, 4)
        with self.assertRaises(ValueError):
            prepare('invalid', self.job)


if __name__ == '__main__':
    unittest.main()
