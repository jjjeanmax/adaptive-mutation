"""Synthetic unit checks. No independent task labels or performance claims."""
from dataclasses import replace
import unittest

from . import test_task_lineage as t
from .task_lineage import supported
from .task_route_pairs import Snapshot, RoutePolicy
from .task_replay import TaskPhaseObserver

POLICY = RoutePolicy("allow", "outbox", "demand", 35)


def frames(batch):
    b = t.find(batch, "owner")
    cut = t.find(batch, "dispatch")["asof_ns"]
    edges = (("resource", 1, "X"), ("e", 4, "Y"))
    view = Snapshot(t.KEY, b["operation_id"], 1, cut, 9, True, edges)
    return dict(allow=replace(view, rows=tuple(x+(False,) for x in edges)),
                outbox=view, demand=replace(view, rows=tuple(x+(x[1],0) for x in edges)))


def decide(phase="q0", modify=None, policy=POLICY, data=True):
    batch = t.sample(phase)
    observer = TaskPhaseObserver(t.KEY, t.SOURCES, measured_work=True, route_policy=policy)
    t.feed(observer, batch)
    f = frames(batch) if data else None
    if modify:
        modify(f)
    return observer.decide(10, route_frames=f)


class RouteTests(unittest.TestCase):
    def test_matched_shadow(self):
        r = decide()
        self.assertEqual(["q0"], r["phases"])
        self.assertEqual("consistent_at_cut", r["route_reason"])
        self.assertFalse(r["automatic_defender_action_authorized"])
        self.assertFalse(supported(r))

    def test_unchanged_default(self):
        self.assertEqual(["q0"], decide(policy=None, data=False)["phases"])
        with self.assertRaises(ValueError):
            decide(policy=None)

    def test_alias(self):
        with self.assertRaises(ValueError):
            decide(policy=replace(POLICY, dispatcher=" OWNER "))

    def test_unknown(self):
        self.assertEqual(["q0", "q3"], decide(data=False)["phases"])
        for src in ("allow", "outbox", "demand"):
            self.assertEqual(["q0", "q3"], decide(modify=lambda d:d.pop(src))["phases"])

    def test_crossed_pair(self):
        def cross(f):
            f["outbox"] = replace(f["outbox"], rows=(("resource",1,"Y"), ("e",4,"X")))
        r = decide(modify=cross)
        self.assertEqual(["q0", "q3"], r["phases"])
        self.assertEqual("match", r["route_status"]["marginal"])
        self.assertEqual("mismatch", r["route_status"]["pairs"])
        self.assertIsNone(r["valid_until_ns"])

    def test_outside_scope(self):
        def extra(f):
            f["outbox"] = replace(f["outbox"], rows=f["outbox"].rows+(("resource",1,"Y"),))
        self.assertEqual("mismatch", decide(modify=extra)["route_status"]["pairs"])

    def test_repeated_output(self):
        def old(f):
            f["demand"] = replace(f["demand"], rows=(("resource",1,"X",1,1),("e",4,"Y",4,1)))
        def explicit(f):
            old(f)
            f["allow"] = replace(f["allow"], rows=(("resource",1,"X",True),("e",4,"Y",False)))
        self.assertEqual(["q0", "q3"], decide(modify=old)["phases"])
        self.assertEqual(["q0"], decide(modify=explicit)["phases"])

    def test_missing_and_invalid_are_not_negative_evidence(self):
        for bad in (dict(received=10), dict(received=11), dict(received=0), dict(cut=5),
                    dict(version=True), dict(version=2), dict(token="foreign"),
                    dict(complete=False), dict(key=t.KEY[:5]+("foreign",)), dict(rows=()),
                    dict(rows=(("resource",1,"X"),)*2), dict(rows=(("d",True,"X"),))):
            def change(f):
                f["outbox"] = replace(f["outbox"], **bad)
            with self.subTest(bad=bad):
                r = decide(modify=change)
                self.assertEqual(["q0", "q3"], r["phases"])
                self.assertEqual("unresolved_or_inconsistent" if bad.get("received",0) >= 10 else
                                 "invalid_route_observation",r["route_reason"])

    def test_same_cut_is_not_rewritable(self):
        batch = t.sample("q0")
        observer = TaskPhaseObserver(t.KEY, t.SOURCES, measured_work=True, route_policy=POLICY)
        t.feed(observer,batch)
        f = frames(batch)
        first = dict(f, outbox=replace(f["outbox"],rows=(("resource",1,"Y"),)))
        self.assertEqual(["q0","q3"],observer.decide(10,route_frames=first)["phases"])
        self.assertEqual(["q0","q3"],observer.decide(11,route_frames=f)["phases"])

    def test_identical_foreign_lists(self):
        def foreign(f):
            for src in f:
                f[src] = replace(f[src], rows=(f[src].rows[-1],))
        self.assertEqual(["q0","q3"],decide(modify=foreign)["phases"])

    def test_future_consumer_cannot_erase_a_conflict(self):
        def swapped(f):
            f["outbox"] = replace(f["outbox"], rows=(("resource",1,"Y"),("e",4,"X")))
        def missing(f):
            swapped(f)
            f.pop("demand")
        def late(f):
            swapped(f)
            f["demand"] = replace(f["demand"],key=(),received=100)
        self.assertEqual(decide(modify=missing),decide(modify=late))

    def test_other_sources_are_not_orders(self):
        for i in range(1,6):
            q = f"q{i}"
            self.assertEqual([q],decide(q, data=False)["phases"])

    def test_time_limit(self):
        self.assertEqual(["q0", "q3"], decide(policy=replace(POLICY, ttl=3))["phases"])
