"""Indexed projection must preserve timing boundaries and trusted group rules."""
from random import Random
import unittest

from phase_request_indexed import (ALL, UNKNOWN, Observer, Missing, Hint,
                                   compile_union, build, resolve)
from phase_request_resilient import Observer as Original, conditioned
from phase_request_series import Link
from phase_request_visible import Window
from test_phase_request_projected import create, item, entry
from test_phase_request_continuity import tables


class Indexed(unittest.TestCase):
    def test_mask_agreement_requires_consensus(self):
        for entries in ([],[entry(2),entry(4)],[entry(3)],[entry(63)]):
            self.assertEqual(resolve(compile_union(entries),0),ALL)
        self.assertEqual(resolve(compile_union([entry(1),entry(1)]),0),1)

    def test_span_union_is_inclusive(self):
        plan = compile_union([entry(4,((2,4),(6,7))),entry(4,((5,5),(10,11)))])
        self.assertEqual(plan,(4,((2,7),(10,11))))
        for t in range(13):
            self.assertEqual(resolve(plan,t),ALL if 2<=t<=7 or 10<=t<=11 else 4)

    def test_known_other_and_new_classes(self):
        windows = (Window().append(item(0,3,7)),)
        row = {7:(entry(2),entry(4)),None:(entry(2),entry(1)),-1:(entry(8),entry(1))}
        table = {3:row,None:{None:(entry(16),entry(32))}}
        idx = build(table,windows)
        for host in (3,4):
            for m,method in enumerate(('GET','POST')):
                for k,bit in enumerate((None,False,True)):
                    seen = frozenset((7,)) if host==3 else frozenset()
                    value = conditioned(table,0,method,host,seen,bit)
                    self.assertEqual(resolve(idx.get(host,idx[None])[m][k],0),
                                     value if value.bit_count()==1 else ALL)
        with self.assertRaises(ValueError):
            build({3:{None:row[None]}},windows)

    def test_invalid_group_invalidates_prepared_state(self):
        for bad in (Hint('x','a','GET',1,1),Hint('x','a','POST',False),
                    Hint('x','a','GET',-1),Hint('x','a','BAD',1),Missing(' ','a'),
                    Missing('0','a'),item('y',obj=True),item(1,key='retired'),None):
            o = create(Observer)
            o.begin(0,(item(0,key='retired'),),complete=True)
            self.assertTrue(o.finish((Link('0','a'),)))
            self.assertIn('a',o.index)
            self.assertEqual(o.begin(1,(item(2,key='b'),bad),complete=True),(UNKNOWN,)*2)
            self.assertFalse(o.valid)
            self.assertFalse(o.index or o.windows or o.hints or o.ready)

    def test_lost_current_field_does_not_vote(self):
        o = create(Observer)
        o.begin(0,(item(0),),complete=True)
        self.assertTrue(o.finish((Link('0','a'),)))
        o.begin(1,(Hint('1','a','GET',1,True),),complete=True)
        self.assertFalse(o.hints)
        self.assertTrue(o.finish((Link('1','b'),)))
        self.assertNotIn('a',o.index)
        self.assertTrue(all(x.votes[-1]==ALL and x.end==0 for x in o.recent['b']))
        self.assertTrue(all(w.last==(item(0),) for w in o.windows['b']))
        self.assertEqual(o.begin(2,(Missing('2','b'),),complete=True),(UNKNOWN,))
        self.assertFalse(o.finish((Link('wrong','a'),)))
        self.assertFalse(o.index)

    def test_parity_on_rotations_gaps_and_simultaneous_calls(self):
        rng = Random(177)
        for flag in (True,False):
            a,b = (cls(*tables(),(10,)*5,prepared=flag) for cls in (Observer,Original))
            keys = ['a','b']
            for t in range(60):
                batch,links = [],[]
                for side,name in enumerate(keys):
                    width = 2 if t%5==1 else 1
                    if t%9==2 and width==1:
                        keys[side] = f'{t}-{side}'
                    for j in range(width):
                        req = f'{t}_{side}_{j}'
                        service,method = rng.randrange(3),rng.choice(('GET','POST'))
                        v = item(req,service,rng.randrange(9),method,name)
                        if t%8==0:
                            v = Missing(req,name)
                        elif rng.random()<.30:
                            v = Hint(req,name,method,service,rng.choice((True,False,None)))
                        batch.append(v)
                        links.append(Link(req,keys[side]))
                out = a.begin(t*5,tuple(batch),complete=True)
                ref = b.begin(t*5,tuple(batch),complete=True)
                self.assertEqual(out,tuple((x.base,x.projected,x.enriched) for x in ref))
                for obs in (a,b):
                    self.assertTrue(obs.finish(tuple(reversed(links))))
                for attr in ('ready','recent','paths','windows','counts','objects','closed'):
                    self.assertEqual(getattr(a,attr),getattr(b,attr))
