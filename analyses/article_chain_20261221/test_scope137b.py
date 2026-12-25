"""Check the evidence sets against an independent enumeration of compatible roles."""
from contextlib import redirect_stdout
from io import StringIO
from itertools import product, permutations
import unittest

import scope137b as a
import bound137b
import endpoints137b

ROLES = (0, 3, 5)


class ScopeTest(unittest.TestCase):
    def test_scored_endpoints(self):
        with redirect_stdout(StringIO()):
            endpoints137b.main([])
        data = a.read('endpoints137b_result')['by_mode']['separate']
        self.assertEqual(data['changed'], {'n':108,'both':24,'new_only':64,'neither':20})
        self.assertEqual(data['unchanged'], {'n':54,'both':12,'new_only':18,'neither':24})

    def test_history_bound(self):
        data = bound137b.bounds()
        self.assertEqual(a.pack(data), a.pack(a.read('bound137b_result')))
        self.assertEqual([x['max_single'] for x in data['by_step']], [162]*4)
        self.assertEqual(sum(row['total'] for row in data['by_step']), 972)
        self.assertEqual(data['max_single'], 648)
        self.assertEqual(data['shared'], [{0:27,3:27,5:27}]*4)

    def test_isolation_and_transition(self):
        one, two = a.Scope(), a.Scope()
        first = one.update(0, 1, 3, 0, 1)
        self.assertEqual(first, (8, 9, 9))
        self.assertEqual(one.update(0, 2, 0, 1, 2), (1, 41, 1))
        self.assertEqual(two.update(0, 1, 0, 1, 2), (1, 41, 41))
        self.assertEqual(first.session, 9)
        self.assertEqual(one.update(1, 1, 5, 0, 3), (32, 33, 32))
        self.assertEqual(one.update(1, 2, 3, 0, 4), (8, 9, 8))

    def test_invalid_is_sticky(self):
        examples = [(0,1,3,2,3), (1,2,3,2,3), (1,1,3,3,3),
                    (1,1,3,4,3), (1,1,3,0,1), (1,1,3,-1,3)]
        for col, values in enumerate(((2, False), (0, 3, True), (1, 4, 6, 3.0),
                                      (1.0, False), (3.0, True))):
            for value in values:
                event = [1,1,3,2,3]
                event[col] = value
                examples.append(event)
        for args in examples:
            with self.subTest(event=args):
                estimator = a.Scope()
                estimator.update(0,1,3,0,1)
                self.assertEqual(estimator.update(*args), (63,)*3)
                self.assertFalse(estimator.valid)
                self.assertEqual(estimator.update(1,1,0,8,9), (63,)*3)

    def test_every_prefix_matches_compatible_worlds(self):
        # Maps from true roles 0, 3, 5 to possible visible changes in each design.
        designs = (((0,), (3,), (5,)), ((3,5), (3,), (5,)), ((0,), (0,), (0,)))
        compatible = {}
        for design in designs:
            for roles in product(ROLES, repeat=4):
                allowed = [design[ROLES.index(q)] for q in roles]
                for changes in product(*allowed):
                    for i, q in enumerate(roles):
                        compatible.setdefault(changes[:i+1], set()).add(q)
        self.assertEqual(len(compatible), 3 + 9 + 27 + 81)
        for schedule in permutations(((0,1),(0,2),(1,1),(1,2))):
            if any(schedule.index((s,1)) > schedule.index((s,2)) for s in (0,1)):
                continue
            for changes in product(ROLES, repeat=4):
                estimator = a.Scope()
                for i, ((slot, version), x) in enumerate(zip(schedule,changes)):
                    masks = estimator.update(slot, version, x, i, i+1)
                    self.assertTrue(estimator.valid)
                    self.assertEqual(masks.forced, 1 << x)
                    self.assertEqual(masks.independent, sum(1 << q for q in compatible[(x,)]))
                    self.assertEqual(masks.session, sum(1 << q for q in compatible[changes[:i+1]]))

    def test_archive_replay(self):
        with redirect_stdout(StringIO()):
            a.main([])
        data = a.read('scope137b_result')
        self.assertEqual(len(data['changes']), 6)
        for k, cells in data['by_mode'].items():
            for q in ROLES:
                single = 'independent/' + str(q)
                self.assertEqual(cells[single], {'n':108, 'unknown':108})
                self.assertEqual(cells['session/'+str(q)].get('wrong',0), 0)
            self.assertEqual(cells['session/transition'].get('ok',0),
                             88 if k == 'separate' else 0)
        self.assertEqual(data['changes']['mistake_shared']['session']['wrong'],108)


if __name__ == '__main__':
    unittest.main()
