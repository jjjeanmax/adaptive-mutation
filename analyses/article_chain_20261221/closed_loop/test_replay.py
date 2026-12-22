from copy import deepcopy
from unittest import TestCase
import verify as v


class Replay(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=v.read()

    def test_post_decision_and_changed_receipts(self):
        for name,field,value in [('forecasts','tick',0),('decisions','at',0),
                                 ('calls','ticket','other'),('recorder','kind','another')]:
            data=dict(self.data)
            data[name]=data[name].copy()
            data[name][0]=dict(data[name][0],**{field:value})
            with self.assertRaises(ValueError):
                list(v.reconcile(data))

    def test_not_just_success_flags(self):
        calls=self.data['calls']
        i=next(i for i,r in enumerate(calls) if r['reply']['kind']=='step')
        rows=deepcopy([(calls[j],calls[j+1]) for j in range(i,i+8,2)])
        x=next((x for x in rows if x[0]['reply']['answer']['task']['status']==200))
        op=x[0]['reply']['identity']['operation']
        start=rows[0][0]['sent']
        ok=v.outcome(rows,op,start)
        self.assertIsNone(v.outcome(rows,op,start-4_000_000_000)['y'])
        self.assertIn(ok['y'],(0,1))
        left,right=x
        bad=left['reply']['answer']
        bad['task']['value']='another'
        right['inputs']['observed']=bad
        right['reply']['answer']['payload_sha']=v.c.digest(v.c.encode(bad))
        with self.assertRaises(ValueError):
            v.outcome(rows,op,start)
        with self.assertRaises(ValueError):
            v.outcome(rows[:3],op,start)

    def test_paired_results(self):
        report=v.summary(list(v.reconcile(self.data)))
        self.assertEqual(sum(r['n'] for r in report['phases'].values()),20)
        pairs=report['by_side']['extra']['PI_phase']['vs_no_phase']
        self.assertEqual([pairs[k] for k in ('wins','losses','ties','unresolved')],[4,2,4,0])
        self.assertEqual(report['by_side']['ordinary']['PI_phase']['stats']['completed'],9)
        self.assertEqual(report['maximum_ns']['received'],47444900)
