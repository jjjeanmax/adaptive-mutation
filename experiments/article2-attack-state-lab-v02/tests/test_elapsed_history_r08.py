"""R08 synthetic unit fixtures only; no experiment/enterprise effectiveness claim."""
import copy
import json
from pathlib import Path
import unittest

from elapsed_history import ElapsedHistory, HISTORY_FEATURE_NAMES

PROTOCOL = json.loads((Path(__file__).resolve().parents[1]/"config/enterprise_research_r08.json").read_bytes())


def event(identifier, occurred, received=None, route="/api/items", target="API"):
    return {"event_id": identifier, "source": "http", "operation": "http_request", "occurred_s": occurred,
            "received_s": occurred if received is None else received, "route": route, "target": target}


def observe(history, key, cutoff, events, coverage="observed"):
    return history.observe({"family_id": key, "events": events}, decision_time_s=cutoff, coverage=coverage)


class ElapsedHistoryR08Tests(unittest.TestCase):
    def test_occurrence_horizon_receipt_causality_and_detached_snapshot(self):
        history=ElapsedHistory(PROTOCOL);original=event("one",1,10);before=copy.deepcopy(original)
        first=observe(history,"entity",10,[original]);self.assertEqual(tuple(first["features"]),HISTORY_FEATURE_NAMES)
        self.assertEqual(first["features"]["short_event_count"],1);self.assertEqual(original,before)
        second=observe(history,"entity",70,[event("two",65,70,route="/api/users")])
        self.assertEqual(second["features"]["short_event_count"],1);self.assertEqual(second["features"]["long_event_count"],2)
        self.assertEqual(second["features"]["short_new_route_count"],1)
        snapshot=history.snapshot("entity");self.assertEqual(snapshot[0]["occurred_s"],1);self.assertEqual(snapshot[0]["received_s"],10)
        snapshot[0]["occurred_s"]=999;self.assertEqual(history.snapshot("entity")[0]["occurred_s"],1)

    def test_future_duplicate_and_out_of_order_refuse_without_backfill(self):
        history=ElapsedHistory(PROTOCOL);observe(history,"entity",10,[event("one",10)])
        for cutoff,events in((11,[event("future",12)]),(11,[event("one",10,11)]),(9,[event("backwards",9)]),(11,[event("late_receipt",5,9)])):
            with self.subTest(cutoff=cutoff,events=events),self.assertRaises(ValueError):observe(history,"entity",cutoff,events)
        self.assertEqual([e["event_id"]for e in history.snapshot("entity")],["one"])
        with self.assertRaises(ValueError):observe(history,"entity",11,[event("same",11),event("same",11)])

    def test_late_received_fact_not_inserted_into_old_history_and_expiry_boundary(self):
        history=ElapsedHistory(PROTOCOL);old=observe(history,"entity",10,[event("one",10)])
        current=observe(history,"entity",4000,[event("delivered_old",1,4000)])
        self.assertEqual(current["received_outside_long_horizon"],1);self.assertEqual(current["features"]["long_event_count"],0)
        self.assertEqual(old["features"]["long_event_count"],1)
        observe(history,"entity",4001,[event("new",4001)])
        expired=observe(history,"entity",7601,[],"healthy_idle")
        self.assertEqual(expired["features"]["long_event_count"],0);self.assertEqual(history.snapshot("entity"),[])

    def test_missing_is_not_idle_or_same_and_only_unobserved_gap_resets(self):
        history=ElapsedHistory(PROTOCOL);observe(history,"entity",0,[event("first",0)])
        for t in(10,20):self.assertFalse(observe(history,"entity",t,[],"unobserved")["unobserved_reset"])
        reset=observe(history,"entity",30,[],"unobserved");self.assertTrue(reset["unobserved_reset"]);self.assertFalse(reset["state_claimed"])
        self.assertEqual(reset["features"]["long_event_count"],0)
        healthy=ElapsedHistory(PROTOCOL);observe(healthy,"entity",0,[event("first",0)])
        idle=observe(healthy,"entity",60,[],"healthy_idle")
        self.assertFalse(idle["unobserved_reset"]);self.assertEqual(idle["features"]["short_event_count"],0);self.assertEqual(idle["features"]["long_event_count"],1)
        with self.assertRaises(ValueError):observe(healthy,"entity",61,[],"observed")
        with self.assertRaises(ValueError):observe(healthy,"entity",61,[event("invalididle",61)],"healthy_idle")

    def test_capacity_refuses_without_dropping_old_or_fabricating_features(self):
        policy=copy.deepcopy(PROTOCOL);policy["history_policy"].update(max_events_per_entity=2,max_total_events=3,max_entities=2)
        history=ElapsedHistory(policy);observe(history,"A",1,[event("a1",1)]);observe(history,"B",2,[event("b1",2)])
        cap=observe(history,"C",3,[event("c1",3)]);self.assertFalse(cap["accepted"]);self.assertEqual(cap["reason"],"max_entities");self.assertIsNone(cap["features"])
        observe(history,"A",3,[event("a2",3)])
        cap=observe(history,"B",4,[event("b2",4)]);self.assertEqual(cap["reason"],"max_total_events")
        self.assertEqual(len(history.snapshot("A")),2);self.assertEqual(len(history.snapshot("B")),1)
        cap=observe(history,"A",4,[event("a3",4)]);self.assertEqual(cap["reason"],"max_events_per_entity")

    def test_repeated_resets_bound_heap_and_global_clock_reset_is_explicit(self):
        history=ElapsedHistory(PROTOCOL)
        for i in range(50):
            observe(history,"entity",i,[event("event"+str(i),i)]);history.reset("entity",reason="verified_session_changed")
        self.assertLessEqual(len(history._expiry),16);self.assertEqual(len(history._ids),0)
        with self.assertRaises(ValueError):observe(history,"new",1,[event("past",1)])
        history.reset_all(reason="clock_domain_changed");observe(history,"new",1,[event("newclock",1)])


if __name__=="__main__":unittest.main()
