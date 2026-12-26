from copy import deepcopy
import unittest
import score214b as s


class RestartAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blocks = s.t.unpack(s.p.c.read('live214b')['blocks'])

    def test_denominators(self):
        verdict = s.report()
        d = verdict['counts']
        self.assertEqual(verdict['ledger'], {'completed':112, 'sum':47488})
        self.assertEqual(d['all']['n'], 96)
        self.assertEqual(d['all']['late'], 47)
        self.assertEqual(d['all']['already_late'], 45)
        self.assertEqual(d['active']['already_late'], 7)
        self.assertEqual(d['all']['old_stale'], 16)
        self.assertEqual(d['all']['new_stale'], 0)
        self.assertEqual(d['all']['new_kept'], 9)
        self.assertEqual(d['active']['late'], 7)
        self.assertEqual(d['blind']['old_kept'], 5)
        self.assertFalse(verdict['passes'])
        self.assertIsNone(verdict['phase_accuracy'])

    def test_ledger_and_replay(self):
        for name, pos, column in [('ledger',0,2), ('ledger',24,4), ('rows',0,4),
                                  ('rows',0,0), ('ledger',27,3)]:
            data = deepcopy(self.blocks)
            data[0][name][pos][column] += 1 if column!=3 else 10**10
            with self.assertRaises(ValueError):
                s.audit(data)
        data = deepcopy(self.blocks)
        data[1]['rows'][0][-1][0] = True
        with self.assertRaises(ValueError):
            s.audit(data)

    def test_missing_grant_and_replacement(self):
        data = deepcopy(self.blocks)
        k = data[0]['kinds'].index('missing')
        data[0]['after'][2][k] = data[0]['before'][2][k]
        with self.assertRaises(ValueError):
            s.audit(data)
        data = deepcopy(self.blocks)
        k = data[1]['kinds'].index('replaced')
        row = next(r for r in data[1]['ledger'] if r[:2]==['check', k])
        row[2] = k+1
        with self.assertRaises(ValueError):
            s.audit(data)
