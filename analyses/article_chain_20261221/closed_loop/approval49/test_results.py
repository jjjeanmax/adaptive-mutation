"""Additional checks on frozen data. No external requests or current clock reads."""
from collections import Counter
import json
from unittest import TestCase

from approval49 import replay,audit,independent,checkpoint,observer,run
from reservation import monitor


class Archive(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = replay.load(audit,independent.INDEX)
        cls.pin = cls.data['public']['inventory']['snapshot']
        cls.fixed = checkpoint.Epoch.load(audit.OBS/'initial.sqlite',cls.pin)

    def test_epoch_is_bound_to_snapshot(self):
        with self.assertRaises(ValueError):
            checkpoint.Epoch.load(audit.OBS/'recipient.sqlite',self.pin)
        self.assertEqual(len(self.fixed.by_box),3200)
        with self.assertRaises(TypeError):
            self.fixed.by_box['a']=None
        who,_,seed,records,packet,f,_ = next(replay.inputs(self.data))
        for p in ('ledger_phase','ledger_direct'):
            r=self.fixed.estimate(who,(p,seed,records,packet),f['tick'],'another')
            self.assertEqual((r['valid'],r['selected']),(False,'a0'))

    def test_fault_counts(self):
        rows=json.loads((run.BASE/'replay.json').read_bytes())
        for mode, counts in rows['current'].items():
            self.assertEqual(counts['n'],320)
            self.assertEqual(counts['checked_rejected'],0 if mode=='intact' else 320)
            if mode!='intact':
                self.assertEqual(counts['checked_excluded']+counts['checked_selected'],0)
        for k,r in rows['preceding'].items():
            if k.endswith('/new'):
                self.assertEqual(r['selected'],0)

    def test_shadow_twins(self):
        # Normalize opaque identifiers by equality and ignore measurement noise.
        # Retain ALL movements, even amounts. Never group by a measured outcome.
        twins={}
        for i,(who,arm,seed,records,packet,frame,truth) in enumerate(replay.inputs(self.data)):
            ref=self.data['truth'][i+1]
            if arm!='ledger_phase' or ref['case']!='shadow':
                continue
            order,service,receipt=[r['reply']['answer'] for r in records]
            h = packet['history']
            a,b = [e[3] for e in h['events'][:2]]
            key={a:1,b:2}
            code,=monitor.classify(who['operation'],service['service'])
            moves=sorted([key[r[0]],*r[1:]] for r in packet['movements'] or [])
            value=[code,service['history'],service['refresh'],moves,h['version'],
                   [[i,j,e,key[d]] for i,j,e,d in h['events']],key[order['grant']],
                   key[receipt['box']],key[service['target']]]
            pair=twins.setdefault(ref['block'],[])
            pair.append((value,truth,frame['answer']['phases']))
        self.assertEqual(len(twins),20)
        for (x,y,p),(a,b,q) in twins.values():
            self.assertEqual(x,a)
            self.assertEqual({y,b},{'q0',x[0]})
            self.assertEqual(p,q)
            self.assertEqual(p,['q0'])

    def test_same_input_action_contrast(self):
        # Evaluate both on exactly the same observation, covering every allocated
        # seed. Compare only choices, never fill in unobserved timing or outcomes.
        groups=Counter()
        for who,_,seed,records,packet,f,_ in replay.inputs(self.data):
            def ask(arm):
                return observer.estimate(who,(arm,seed,records,packet),f['tick'])
            for p,d in [('phase','observable'),('ledger_phase','ledger_direct')]:
                result=ask(p)
                self.assertTrue(result['valid'])
                self.assertEqual(result['selected'],ask(d)['selected'])
                groups[p]+=1
        self.assertEqual(groups,{'phase':1600,'ledger_phase':1600})
