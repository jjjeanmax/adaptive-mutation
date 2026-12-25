"""Проверки преобразований, справочника и сохранённых агрегатов без архива."""
import unittest

import identity163 as a
from phase_request_series import Intake, Query, Link


def item(n, service=3, obj=7):
    return Intake(Query(str(n), 'a', obj, 'GET'), service)


def sequence():
    return [(n, item(n), Link(str(n), 'a')) for n in range(1, 23)]


class Transform(unittest.TestCase):
    def test_offsets(self):
        rows = sequence()
        for mode in a.OFFSETS:
            for start in range(1, 11):
                result = list(a.replace(rows, mode, start))
                self.assertEqual([n for n, x, _ in result if x != item(n)],
                                 list(range(start, 23, 10)))
                for (n, x, link), (t, y, after) in zip(rows, result, strict=True):
                    self.assertEqual((n, link), (t, after))
                    self.assertEqual(x.query._replace(resource=y.query.resource), y.query)
                    if mode == 'resource10':
                        self.assertEqual(x.service, y.service)
                    else:
                        self.assertEqual(x.query.resource, y.query.resource)

    def test_rotation_persists_only_for_changed_key(self):
        rows = sequence()
        rows[10] = (11, item(11, obj=0), Link('11', 'a'))
        obs = list(a.replace(rows, 'resource_rotate'))
        values = [x.query.resource for _, x, _ in obs]
        self.assertEqual(values[:9], [7]*9)
        self.assertEqual(values[10], 0)
        self.assertEqual(values[11:19], [values[9]]*8)
        self.assertNotEqual(values[9], values[19])
        self.assertEqual([a.pair(x) for _,x,_ in a.replace(sequence(), 'service_period')],
                         [(30000000 + k//10, 7) for k in range(1, 23)])

    def test_merge_and_split(self):
        merged = [a.pair(x) for _,x,_ in a.replace(sequence(), 'merge')]
        self.assertEqual(set(merged), {(3, 0)})
        unique = [a.pair(x) for _,x,_ in a.replace(sequence(), 'distinct')]
        self.assertEqual(len(set(unique)), len(unique))
        self.assertEqual({s for s,_ in unique}, {3})


class Map(unittest.TestCase):
    def test_preexisting_exact_scoped_alias(self):
        m = a.PriorMap()
        self.assertIsNone(m.resolve(10,item(1)))
        m.register(10, (3,7), (0,10))
        m.register(12, (4,7), (0,11))
        self.assertIsNone(m.resolve(9,item(1)))
        self.assertIsNone(m.resolve(10,item(1)))
        self.assertEqual(m.resolve(11,item(1)),item(1,0,10))
        self.assertIsNone(m.resolve(11,item(1,4,7)))
        self.assertIsNone(m.resolve(11,item(1,3,8)))
        self.assertEqual(m.resolve(13,item(1,4,7)),item(1,0,11))

    def test_alias_collision_rejected(self):
        m = a.PriorMap()
        m.register(-1, (3,7), (3,7))
        for target in ((3,2),(4,7)):
            with self.assertRaises(ValueError):
                m.register(-1, (3,7), target)
        self.assertEqual(m.resolve(5,item(1)),item(1))

    def test_partial_lookup_does_not_infer(self):
        with self.assertRaisesRegex(ValueError, 'no prior mapping'):
            a.replay(a.model.fitted(),sequence(),a.PriorMap())


class Results(unittest.TestCase):
    def test_ledger(self):
        r = a.read('identity163')
        self.assertEqual(r['code'], a.digest(a.HERE/'identity163.py'))
        self.assertEqual(r['baseline'], a.SEAL)
        self.assertIsNone(r['corporate_validation'])
        self.assertEqual(r['prior_mapping_exact'], dict.fromkeys(a.REVERSIBLE,6088))
        self.assertEqual(set(r['primary']),set(a.PRIMARY))
        self.assertEqual(set(r['controls']),set(a.CONTROLS))
        self.assertEqual(set(r['offsets']),{f'{k}/{z}' for k in a.OFFSETS for z in range(1,10)})
        for stage in ('primary','controls','offsets'):
            for rec in r[stage].values():
                self.assertEqual(rec['all']['n'],6088)
                self.assertEqual(rec['regular_client']['n'],4319)
                self.assertEqual(rec['q0']['n'],4337)
                for k in ('n','right','excluded','unknown'):
                    self.assertEqual(rec['all'][k],sum(rec[q][k] for q in a.PHASES))
                for k in ('all','ordered','regular_client',*a.PHASES):
                    self.assertEqual(rec[k]['n'],sum(rec[k][x] for x in ('right','excluded','unknown')))
                self.assertEqual(rec['pairs']['n'],328)
                for k in ('n','right','excluded'):
                    self.assertEqual(rec['pairs'][k],sum(t[k] for tag,t in rec.items()
                                                        if tag.startswith('pairs_')))

    def test_primary(self):
        r = a.read('identity163')['primary']
        self.assertEqual(r['rename']['all']['different'],0)
        self.assertEqual(r['rename']['all']['modified_inputs'],6088)
        for k, expected in {
                'original': (5766,88,283,18), 'rename': (5766,88,283,18),
                'resource10': (5085,195,283,9), 'service10': (4226,243,105,9),
                'distinct': (4897,32,284,7), 'merge': (3687,18,5,1)}.items():
            g = r[k]
            self.assertEqual((g['all']['right'],g['all']['excluded'],
                              g['pairs']['right'],g['q0']['excluded']),expected)
        for k in a.OFFSETS:
            self.assertEqual(r[k]['all']['modified_inputs'],603)
            self.assertEqual(r[k]['q3']['right'],15)
            self.assertEqual(r[k]['q5']['right'],0)


if __name__ == '__main__':
    unittest.main()
