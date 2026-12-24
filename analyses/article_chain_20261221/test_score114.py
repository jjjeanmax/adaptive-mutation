"""Causal prefix, deltas and observation time at the receiver."""
from collections import Counter
import unittest
from score114 import b,gate,signatures,read,RULES
from exposure114 import difference
from phase_returns import Returns
from random import Random


class Selection(unittest.TestCase):
    def test_scoped_support_agrees_with_prefix(self):
        for pooled in (True,False):
            rng=Random(114)
            rows=[]
            for tick in range(4,240):
                rows.append([])
                for lane in (11,25):
                    if rng.random()<.25:
                        continue
                    at=tick*b.STEP-rng.randrange(1,b.STEP)
                    event=max(0,at-rng.randrange(150000000))
                    rows[-1].append([at,event,lane,rng.choice([200,401,403])])
                rows[-1].sort()
            flags=signatures(rows,pooled)
            for q in (2,3):
                decision=Returns('pooled' if pooled else 'separate')
                for t,(batch,tag) in enumerate(zip(rows,flags,strict=True),4):
                    resp=decision.apply(('x','y'),t,q,6,[(t-2,6,'uncertain')],batch,
                                        available=True,observed=True,final=t==239)
                    self.assertEqual(resp[0][1],q if tag==q else 6)

    def test_gate_requires_improvement_in_both_targets(self):
        def row(n3=100,e2=10,e0=2,failed=()):
            return dict(phase=[{'wrong':e0},{},{'use_wrong':e2},{'hit':n3}],failed=failed)
        control=row(failed=(['p',2,100],))
        self.assertTrue(gate(row(101,9),control,0)['passed'])
        for bad in (row(100,9),row(101,10),row(101,9,3),row(101,9,2,(['p',4,0],))):
            self.assertFalse(gate(bad,control,0)['passed'])
        self.assertFalse(gate(row(110,0),control,1)['passed'])

    def test_score_coverage(self):
        verified=read('verify114_result')
        for mode in ('single','bursts'):
            all_data=read(mode+'114_result')
            self.assertEqual(all_data['trace'],verified[mode]['trace'])
            self.assertEqual(set(all_data['results']),set(RULES))
            self.assertEqual(verified[mode]['ticks'],103032)
            for m,result in all_data['results'].items():
                totals=result['total']['totals']
                self.assertEqual(totals['n'],verified[mode]['ticks'])
                self.assertEqual(sum(z['n'] for z in result['two_clients']),180*477)
                for prefix in ('','use_'):
                    self.assertEqual(totals[prefix+'n'],sum(totals.get(prefix+z,0)
                                     for z in ('hit','wrong','late','unknown')))


class Exposure(unittest.TestCase):
    @staticmethod
    def packets():
        return [((i+4)*b.STEP,(i+4)*b.STEP+1,6,0,6) for i in range(477)]

    def test_correct_then_wrong_in_one_holding_interval(self):
        base=self.packets()
        trial=base.copy()
        trial[0]=(4*b.STEP,4*b.STEP+1,3,0,3)
        counts,span=difference(([0,4*b.STEP+10],[3,4]),base,trial)
        self.assertEqual(counts['gain_held'],1)
        self.assertEqual(span['q3_added_correct'],9)
        self.assertEqual(span['q4_added_incorrect'],b.STEP-9)

    def test_same_packet_and_late_answer_have_no_effect(self):
        for off,reason in ((1,'same_packet'),(2,'same_packet')):
            base=self.packets()
            cut,at,*_=base[0]
            base[0]=(cut,at+off*b.STEP,6,off,6)
            trial=base.copy()
            trial[0]=(cut,at+off*b.STEP,3,off,3)
            count,span=difference(([0],[4]),base,trial)
            self.assertEqual(count['wrong_'+reason],1)
            self.assertEqual(span,Counter())

    def test_expired_decision_cannot_be_used(self):
        base=self.packets()
        base[:6]=[(t,9*b.STEP+i+1,6,0,6) for i,(t,*_) in enumerate(base[:6])]
        trial=base.copy()
        trial[0]=(4*b.STEP,9*b.STEP+1,3,0,3)
        count,span=difference(([0],[4]),base,trial)
        self.assertEqual(count['wrong_expired'],1)
        self.assertEqual(span,Counter())


if __name__=='__main__':
    unittest.main()
