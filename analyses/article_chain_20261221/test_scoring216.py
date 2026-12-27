from copy import deepcopy
import sqlite3
import unittest
from contextlib import closing
import score216 as s


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = s.p.c.read('live216')
        cls.data = (s.t.unpack(doc['reference']),s.t.unpack(doc['observed']),
                    s.p.c.read('horizon216'))
        cls.scores = s.report()

    def test_denominators_and_actual_effects(self):
        m = self.scores['counts']
        self.assertEqual((m['all']['n'],m['all']['final_unique']),(768,128))
        self.assertEqual((m['all']['committed_correct'],m['undo_b']['committed_correct']),(64,0))
        self.assertEqual(m['replace']['preview_unique'],64)
        for k in ('undo_a','lost','foreign','replace'):
            self.assertEqual((m[k]['all_phases'],m[k]['final_unique']),(128,0))
        self.assertIsNone(self.scores['incident_accuracy'])

    def test_timing(self):
        for size in ('short','long'):
            c = self.scores['counts'][size+'_once_ok']
            self.assertEqual((c['strict'],c['strict_paired'],c['n']),(32,8,32))
            self.assertEqual(c['excluded'],0)
        self.assertFalse(self.scores['diagnostic_passed'])

    def test_coincident_observations(self):
        self.assertEqual(self.scores['ceiling']['free'],
                         dict(best=32,cells=4,mixed=4,records=64))
        self.assertEqual(self.scores['fault_replay']['report']['exclusions'],0)
        self.assertEqual(self.scores['fault_replay']['both']['exclusions'],32)
        d = self.scores['counts']['long_once_ok']
        self.assertEqual((d['base_excludes_q0'],d['pair_q0_q4'],d['only_q0']),(32,32,0))

    def test_anomalous_trace(self):
        refs,pairs,h = self.data
        for path in [(15,3),(13,4),(1,2),(6,0,0,3),(9,3),(10,1,1),(3,0),(6,3)]:
            pair = deepcopy(pairs[0])
            rec = pair[1]
            for k in path[:-1]:
                rec = rec[k]
            rec[path[-1]] += 999999999
            with self.subTest(path=path),self.assertRaises(ValueError):
                s.audit(refs,[pair]+pairs[1:],h)
        with self.assertRaises(ValueError):
            s.audit(refs[1:],pairs[1:],h)

    def test_receiver_enforces_each_slot(self):
        for single in (0,1):
            with closing(sqlite3.connect(':memory:',isolation_level=None)) as db:
                s.run.schema(db)
                db.execute("insert into state values('s','t',1,'r',1,1,'p',?,0,0)",(single,))
                for pos in (0,1):
                    s.run.add(db,'t',pos,2)
                    if single:
                        with self.assertRaises(sqlite3.IntegrityError):
                            s.run.add(db,'t',pos,2)
                    else:
                        s.run.add(db,'t',pos,2)
                self.assertEqual(s.run.state(db,'t')[-2:],(2,2) if single else (4,4))
