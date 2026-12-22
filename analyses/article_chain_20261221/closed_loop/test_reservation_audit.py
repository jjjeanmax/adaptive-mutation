from collections import Counter
from contextlib import closing
from unittest import TestCase

import audit_reservation as a


class Audit(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=a.load()
        cls.db=a.sqlite3.connect(':memory:')
        with closing(a.sqlite3.connect((a.OBS/'recipient.sqlite').as_uri()+'?mode=ro',uri=True)) as src:
            src.backup(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_fragment_tamper(self):
        try:
            self.db.execute("UPDATE receipts SET payload=x'01' WHERE rowid=1")
            with self.assertRaises(ValueError):
                list(a.reconcile(self.data,self.db))
        finally:
            self.db.rollback()

    def test_forecast_swap_or_time_change(self):
        for k,bad in [('issued',0),('answer',dict(phases=['q0']))]:
            d=dict(self.data)
            d['issued']=self.data['issued'].copy()
            d['issued'][0]=dict(d['issued'][0],**{k:bad})
            with self.assertRaises(ValueError):
                list(a.reconcile(d,self.db))

    def test_outcome_and_confounds(self):
        s=a.score(list(a.reconcile(self.data,self.db)))
        self.assertEqual(s['policies']['direct']['same_action_as_linked'],160)
        self.assertEqual(s['conditions']['linked/wrong']['routine_complete'],0)
        self.assertEqual(s['conditions']['linked/steady']['extra_strict'],10)
        self.assertEqual(s['by_case']['shadow']['false_routine'],10)
        self.assertEqual(sum(r['correct'] for r in s['by_phase'].values()),90)
        self.assertEqual((s['upper']['deterministic_ceiling'],s['upper']['max_correct_under_budget'],
                          s['upper']['required']),(110,32,129))

    def test_budget_is_per_class_and_includes_exact_boundary(self):
        self.assertEqual(a.frontier({0:Counter(q0=1,q1=1)})['max_correct_under_budget'],0)
        # 20 q0 rows allow exactly one error against q0.
        sample={0:Counter(q0=19),1:Counter(q0=1,q1=2)}
        self.assertEqual(a.frontier(sample)['max_correct_under_budget'],21)
