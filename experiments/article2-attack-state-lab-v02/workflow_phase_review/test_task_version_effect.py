"""Invented fixtures. These check the program, not the accuracy of attack labels."""
from dataclasses import replace
from itertools import product
import unittest

from . import test_task_route_pairs as route
from .task_lineage import supported
from .task_replay import TaskPhaseObserver
from .task_version_effect import EffectPolicy, Origin, Inputs, Product, coefficients

t = route.t
E = ((1,"v1"),(2,"v2"),(3,"v3"))
P = EffectPolicy("versions","readers","products",35)
S = ((1,1),(2,2),(3,3))
W = (1,-1,1)


def specimen(spans=S, weights=W, policy=P):
    batch = t.sample("q0")
    for src in ("returned","sink","audit"):
        del t.find(batch,src)["items"][1:]
    t.find(batch,"queue")["items"][0]["remaining_units"]=2
    roots = [t.find(batch,k)["items"][0]["root"] for k in ("orders","anchors")]
    obs = TaskPhaseObserver(t.KEY,t.SOURCES,measured_work=True,
                            route_policy=route.POLICY,effect_policy=policy)
    t.feed(obs,batch)
    links = route.frames(batch)
    def frame(*r):
        return replace(links["outbox"],rows=r)
    source = Origin("call-1-0",1,"1"*64,("one",),5,"v2",E)
    data = dict(versions=frame(source),
                readers=frame(*(Inputs(k,k+"-w",6,spans) for k in roots)),
                products=frame(*(Product(k,k+"-w",7,spans,weights,source) for k in roots)))
    return obs,links,data


def decide(triple,tick=10):
    obs,links,frames = triple
    return obs.decide(tick,route_frames=links,effect_frames=frames)


class EffectTests(unittest.TestCase):
    def test_isolated(self):
        r=decide(specimen())
        self.assertEqual(r["effect_status"],"present")
        self.assertEqual(r["effect_coefficients"],(-1,))
        self.assertEqual(r["phases"],["q0","q3"])
        self.assertEqual(r["route_phases"],["q0"])
        self.assertIsNone(r["valid_until_ns"])
        self.assertFalse(supported(r))
        self.assertFalse(r["automatic_defender_action_authorized"])

    def test_cancel_or_repeat(self):
        for seq,truth,total in [((2,2,3),"absent",(0,)),((2,2,2),"present",(1,)),
                                ((1,3,3),"absent",(0,))]:
            r=decide(specimen(tuple((x,x) for x in seq)))
            self.assertEqual((r["effect_status"],r["effect_coefficients"]),(truth,total))
        self.assertEqual(decide(specimen(((1,3),)*3))["effect_status"],"unknown")

    def test_source_registration(self):
        for name in (" ReAders ","owner","demand","products"):
            with self.assertRaises(ValueError):
                specimen(policy=replace(P,versions=name))
        with self.assertRaises(ValueError):
            TaskPhaseObserver(t.KEY,t.SOURCES,measured_work=True,effect_policy=P)
        with self.assertRaises(ValueError):
            decide(specimen(policy=None))

    def test_missing_and_late(self):
        for k in ("versions","readers","products"):
            a=specimen()
            del a[-1][k]
            self.assertEqual(decide(a)["effect_status"],"unknown")
            a=specimen()
            a[-1][k]=replace(a[-1][k],received=10,rows=None)
            self.assertEqual(decide(a)["effect_status"],"unknown")
        a=specimen()
        a[1].clear()
        self.assertEqual(decide(a)["phases"],["q0","q3"])

    def test_single_use_and_ttl(self):
        a=specimen()
        self.assertEqual(decide(a)["effect_status"],"present")
        self.assertNotEqual(decide(a,11)["effect_status"],"present")
        self.assertEqual(decide(specimen(policy=replace(P,ttl=3)))["effect_status"],"invalid")

    def test_bad_snapshot(self):
        for k in ("versions","readers","products"):
            for change in (dict(key=t.KEY[:-1]+("other",)),dict(token="other"),dict(cut=6),
                           dict(version=True),dict(version=2),dict(complete=False),dict(received=6),
                           dict(rows=()),dict(rows=(None,))):
                a=specimen()
                a[-1][k]=replace(a[-1][k],**change)
                self.assertEqual(decide(a)["effect_status"],"invalid",change)

    def test_inconsistent_rows(self):
        for k,variants in dict(
            versions=[dict(call="X"),dict(part=2),dict(digest="3"*64),dict(written=4),
                      dict(result=("X",)),dict(entries=()),dict(target="v1"),dict(target="v9"),
                      dict(entries=((1,"v1"),(3,"v3")))],
            readers=[dict(read=4),dict(read=8),dict(root="X"),dict(write="X"),
                     dict(spans=((0,1),)+S[1:]),dict(spans=S[:2]+((3,4),)),
                     dict(spans=((2,2),)*3)],
            products=[dict(weights=(True,1,1)),dict(weights=(1,)),dict(write="X"),
                      dict(root="X"),dict(stored=8),dict(stored=5),dict(operands=((3,3),)*3),
                      dict(provenance=None)]).items():
            for change in variants:
                a=specimen()
                f=a[-1][k]
                a[-1][k]=replace(f,rows=(*f.rows[:-1],replace(f.rows[-1],**change)))
                self.assertEqual(decide(a)["effect_status"],"invalid",change)

    def test_bad_stream(self):
        for entries in (E+((4,"v2"),), E[::-1], E+((3,"v4"),), E[1:], ((1,"v1"),)):
            with self.assertRaises(ValueError):
                coefficients(entries,"v2",S,W)
        for spans in (((1,4),)*3,((3,3),(1,3),(1,2)),((0,3),)*3):
            with self.assertRaises(ValueError):
                coefficients(E,"v2",spans,W)

    def test_general_order(self):
        self.assertEqual(coefficients(((2,"a"),(7,"b"),(11,"c")),"b",
                                      ((3,7),(8,9),(9,11)),W),(-1,0,1))
        self.assertEqual(coefficients(E,"v2",((1,3),)*64,(1,)*64),tuple(range(65)))
