"""Regression tests on the sealed archives and deliberately changed detached copies."""
from copy import deepcopy
import unittest

from audit import archive, verify, BASE, change, counts, contrasts, ordinary_ceiling
from workflow_phase_review.task_input_influence import influence, forecast


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs,*cls.tables = archive(BASE/'observed')

    def test_primary_totals(self):
        for root,expected,matched,limit,flips in [
            ('observed',(5760,2280,1320,2160),900,(50,120,[7,11,9,7,8],162),2400),
            ('observed_mtd',(5760,2238,1294,2228),869,(50,119,[12,9,8,8,13],169),2357)]:
            pairs,*tables = archive(BASE/root)
            seen = set()
            rows = [v for pair in pairs for v in verify(*pair,*tables,seen)]
            self.assertEqual(counts(rows),expected)
            self.assertEqual(counts(rows,'open'),(5760,0,0,5760))
            self.assertEqual(counts(rows,'point'),(5760,0,0,5760))
            self.assertEqual(change(rows)['both'],matched)
            self.assertEqual(contrasts(rows)['matched'],120)
            self.assertEqual(contrasts(rows)['flipped'],flips)
            self.assertEqual(ordinary_ceiling(rows),limit)
            self.assertFalse(any(r['crossed'] for r in rows))
            self.assertTrue(all(len(r['answers']['multi'])==6 for r in rows if r['late_stage']))

    def test_sensitivity(self):
        both = [[0,0,0],[2,0,1],[0,2,1],[-2,0,-1],[0,-2,-1],[0,0,0]]
        self.assertEqual(influence(both,(2,)),{0,1})
        for malformed in (None,[],both[:-1],both+both,both[:-1]+[[0,0,1]],
                          [*both[:1],[2,0,True],*both[2:]]):
            self.assertIsNone(influence(malformed,(2,)))
        self.assertIsNone(influence(both))
        quiet = [[x,y,0] for x,y,z in both]
        self.assertEqual(influence(quiet,(2,)),set())
        doc = dict(scope=['t'],target=0,approved=1,available=3,end=10)
        opts = ['q0','q3']
        for entry in (None,dict(doc,scope=['b']),dict(doc,end=5),dict(doc,target=True),
                      dict(doc,available=4),dict(doc,approved=3)):
            self.assertEqual(forecast(opts,entry,['t'],2,4,5,both,(2,))[0],opts)
        self.assertEqual(forecast(opts,doc,['t'],2,4,5,both,(2,))[0],['q3'])
        self.assertEqual(forecast(opts,doc,['t'],2,4,5,quiet,(2,))[0],opts)
        self.assertEqual(opts,['q0','q3'])

    def rejects(self,edit):
        data = deepcopy(next(p for p in self.pairs if p[0][-1]=='correct'))
        edit(data[1][1],data[2]['jobs'][1],data[3][1])
        with self.assertRaises(ValueError):
            list(verify(*data,*self.tables,set()))

    def test_unrelated_task(self):
        self.rejects(lambda l,j,r:l['info']['rows'][0]['order']['scope'].__setitem__(2,'another'))

    def test_wrong_recipient(self):
        self.rejects(lambda l,j,r:l['info']['rows'][0].update(target='different'))

    def test_late_answer(self):
        self.rejects(lambda l,j,r:r[0].update(checked=r[0]['written']+1))

    def test_receiver_changes_prediction(self):
        self.rejects(lambda l,j,r:r[0]['answers'].update(multi=[]))

    def test_premature_challenge(self):
        self.rejects(lambda l,j,r:j[0].update(released=r[0]['applied']))

    def test_posthoc_role_change(self):
        self.rejects(lambda l,j,r:j[0].update(mode='alien'))

    def test_changed_probe(self):
        self.rejects(lambda l,j,r:l['info']['rows'][0]['samples'][1].__setitem__(2,99999))
