import json
import unittest
from pathlib import Path
import score247 as s
import capture247e as trial
from capture247 import fit,check,ARMS,HERE,NUM
from phase_request_routine_refit import PairedModel
from phase_request_routine_domain import Domain, Scoped, combined, route
from phase_request_handler_history import signature, OPEN, CATALOG, COUNT
from phase_request_relative_span import extend
from phase_request_opening_scope import outcome, CLEAR


class Stub:
    def __init__(self, value):
        self.pair = (value,value)

    def infer(self,*args):
        return self.pair


class Unit(unittest.TestCase):
    def test_support(self):
        actual = signature((), 'GET', 0, CATALOG)
        base,other = Stub(8),Stub(1)
        self.assertEqual(PairedModel(base,other,{actual},'unseen').infer((),'GET',1,CATALOG),(8,8))
        for mode,mask in [('unseen',1),('union',9)]:
            p = PairedModel(base,other,set(),mode)
            self.assertEqual(p.infer((),'GET',0,CATALOG),(mask,mask))
            self.assertEqual(p.infer((),'GET',0,COUNT),(63,63))

    def test_scope_keeps_unseen_kind_and_rejects_bad_domain(self):
        base,other = Stub(2),Stub(1)
        x = signature((), 'GET', 0, CATALOG)
        model = Scoped(base,other,Domain([x]))
        self.assertEqual(model.infer((),'GET',4,CATALOG),(1,1))
        self.assertEqual(model.infer((),'GET',4,1),(2,2))
        self.assertEqual(model.infer((),'NONE',4,1),(63,63))
        for rows in ([],[(1,)],[(False,)*len(x)]):
            with self.assertRaises(ValueError):
                Domain(rows)

    def test_coordinates_are_less_strict_than_full_matching(self):
        x = signature((),'GET',0,CATALOG)
        y = (1,1)+x[2:]
        between = (1,0)+x[2:]
        d = Domain([x,y])
        self.assertTrue(d.contains(between))
        self.assertNotIn(between,d.exact)
        self.assertFalse(d.contains((1,2)+x[2:]))
        self.assertFalse(d.contains((True,0)+x[2:]))
        for exact,value in [(True,0),(False,1)]:
            predict = route(lambda x:0,lambda x:1,d,exact)
            self.assertEqual(predict(between),value)

    def test_late_union_preserves_every_original_candidate(self):
        span = ('GET',0,12,2,10)
        before = extend((2|1,1),span)[0]
        after = combined(extend((2,2),span)[0],extend((1,1),span)[0])
        self.assertEqual((before,after),(3,7))
        for x in range(1,64):
            for y in range(1,64):
                self.assertEqual(combined(x,y)&x,x)
                self.assertEqual(combined(x,y)&y,y)
        self.assertEqual(combined(False,1),63)
        self.assertEqual(combined(0,1),63)

    def test_unavailable_period_is_not_a_401(self):
        for witness in (None,False):
            self.assertEqual(outcome('POST',OPEN,409,witness=witness,rotated=False),CLEAR)

    def test_previous_results_only(self):
        variants,added,_ = s.c.fitted()
        before = [('POST',0,OPEN,200),('GET',0,CATALOG,200)]
        other = before[:1]+[('GET',0,CATALOG,409),('GET',0,1,200)]
        a = s.c.numeric(before,0,'clean',variants,added)
        b = s.c.numeric(other,0,'clean',variants,added)
        self.assertEqual(a,b[:2])
        self.assertEqual(a[0][:4],(63,)*4)
        self.assertEqual(s.c.decode(s.c.encode(a)),a)
        corrupt = s.c.encode(a)
        corrupt[2] = '0'*64
        with self.assertRaises(Exception):
            s.c.decode(corrupt)

    def test_replay_development(self):
        first,late = fit.routine()
        d = json.loads(fit.OUT.read_bytes())
        self.assertEqual((len(first),len(late)),(1215,600))
        self.assertEqual(fit.pack(first+late),d['added'])
        self.assertFalse(fit.unpack(d['prior']).intersection(late))

    def test_counts(self):
        d = json.loads(s.OUT.read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        self.assertEqual(d['script'],s.digest(Path(s.__file__)))
        raw,second=s.sealed()
        self.assertEqual(d['ordinary'],s.ordinary(raw,second))
        z=d['ordinary']['cells']
        self.assertEqual(z['clean/extended/ordinary247b']['correct'],8388)
        self.assertEqual(z['clean/extended/ordinary247b_new']['correct'],7704)
        self.assertEqual(z['clean/extended/ordinary247c']['correct'],483)
        self.assertEqual(d['ordinary']['readiness'],dict(events=1350,changed=0,other=0))
        for mode in s.MODES:
            values=d['archive'][f'r08b/{mode}/extended']
            self.assertEqual(values['cells']['pairs']['loss'],37)
            self.assertEqual(values['cells']['pair_q3']['correct'],0)
            self.assertEqual(values['totals']['passed'],2)

    def test_projected_and_exact_agree_on_examples(self):
        variants,added,_=s.c.fitted()
        bound,seen,_=trial.setup()
        self.assertEqual(seen,added)
        for events in [next(s.c.development()),list(s.c.development())[-1]]:
            a=s.c.numeric(events,0,'clean',variants,added)
            b=s.c.numeric(events,0,'clean',bound,added)
            for x,y in zip(a[-5:],b[-5:],strict=True):
                self.assertEqual(y[1:3],(x[1],x[1]))
