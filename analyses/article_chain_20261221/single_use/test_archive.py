"""Cross-check every held prediction and reject inconsistent journal entries."""
import unittest

if __package__:
    from . import verify as v, observer as o
else:
    import verify as v, observer as o


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logs,cls.frozen = v.read(v.ROOT/'measured')

    def test_exact_replay_without_hidden_inputs(self):
        for j,p in enumerate(self.logs['predictions']):
            identity = {k:p[k] for k in ('session','version','tasks','ops')}
            seen = self.logs['calls'][j*5:j*5+3]
            v.same(p['answer'],o.estimate(identity,*seen,p['tick_ns']))

    def test_reject_early_debit_wrong_output_or_forced_decision(self):
        for key,field,change in [('predictions','received_ns',self.logs['calls'][3]['sent_ns']+1),
                                  ('sink_final','route',2),('predictions','answer',[]),
                                  ('audit','views',[]),('truth','condition',3)]:
            with self.subTest(key=key,field=field):
                altered = dict(self.logs)
                altered[key] = [dict(self.logs[key][0],**{field:change}),*self.logs[key][1:]]
                with self.assertRaises(ValueError):
                    v.validate(altered,self.frozen)

    def test_completeness_and_reconciliation(self):
        rows = v.validate(self.logs,self.frozen)
        self.assertEqual(len(rows),1200)
        self.assertEqual(sum(sum(l['delivered']['local'] for l in p['lanes']) for p in rows),1200)
        self.assertTrue(all(l['actual']==l['expected'] or not l['delivered']['local']
                            for p in rows for l in p['lanes']))


if __name__=='__main__':
    unittest.main()
