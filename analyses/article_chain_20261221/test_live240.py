"""Audit the archived process experiment. These tests never launch a workload."""
import json
import unittest

import score240 as s


class NumericReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.read()
        cls.saved = json.loads(s.OUT.read_bytes())

    def test_exact_replay(self):
        self.assertEqual(s.pack(s.audit(self.data)),s.pack(self.saved))
        self.assertIsNone(self.saved['phase_accuracy'])

    def test_denominators(self):
        rows = self.saved['counts']
        x = rows['total']
        self.assertEqual((x['n'],x['ended'],x['lost'],x['wrong']), (576,192,96,0))
        self.assertEqual(x['n'],x['read_first']+x['drained']+x['lost'])
        self.assertEqual(x['n'],x['linked']+x['missing']+x['conflict'])
        self.assertEqual(rows['first']['n'],rows['first']['all_six'])
        self.assertEqual(rows['first/attempt1']['all_six'],96)
        self.assertEqual(x['timely'],x['paired']+x['hidden_late'])
        self.assertLessEqual(x['paired'],x['read_by_control'])
        self.assertLessEqual(x['read_by_control'],x['emitted_by_control'])
        self.assertEqual(x['still_after'],0)
        self.assertGreater(x['single_after_attempt'],0)

    def test_strict_boundaries(self):
        # Entirely artificial times. Test equality without using another clock.
        t = dict(issued=0,accepted=3,fields=5,issue=6,emitted=7,received=8,used=9,
                 finish=10,main=1,state='source',bound=True,claimed=True,applied=True,
                 ended=11,before_end=True,after_end=False)
        c = dict(fields=1,used=5)
        self.assertEqual(s.metrics(t,c,11)['hidden_late'],1)
        self.assertEqual(s.metrics(t,dict(c,used=6),11)['paired'],1)
        self.assertEqual(s.metrics(t,c,9)['timely'],0)
        self.assertEqual(s.metrics(dict(t,finish=9),c,11)['timely'],0)
        for kwargs in (dict(received=9),dict(used=s.DUE),dict(main=63),dict(bound=False)):
            with self.assertRaises(ValueError):
                s.metrics(dict(t,**kwargs),c,11)

    def test_no_owner_substitution_or_backdating(self):
        one = self.data['pairs'][0]['trials']['1'][0]
        for kwargs in (dict(attempt=1),dict(marker=1),dict(received=one['emitted']),
                       dict(accepted=one['sent']),dict(fields=one['poll'])):
            with self.assertRaises(ValueError):
                s.verify_times(dict(one,**kwargs),0,True,'normal')

    def test_observer_rejects_relabelled_result(self):
        t = dict(self.data['pairs'][0]['trials']['1'][0],main=1)
        observer = s.trial.reader.Session('s',0,s.trial.observe239.model(),original=True)
        with self.assertRaises(ValueError):
            s.verify_record(observer,0,t)


if __name__ == '__main__':
    unittest.main()
