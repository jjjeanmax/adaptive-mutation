"""Synthetic records only. No download is needed for these checks."""
import json
import unittest
from pathlib import Path

if __package__:
    from . import audit
else:
    import audit


def event(key, obj="FLOW", action="START"):
    return dict(id=key, actorID="actor-placeholder", objectID="object-placeholder",
                hostname="host-placeholder", timestamp="2019-09-17T01:02:03+03:00",
                object=obj, action=action, properties={"payload": "payload-placeholder"})


def card(key, *events, scope="event", verdict="benign"):
    first, last = events[0], events[-1]
    process = last["objectID"] if last["object"] == "PROCESS" and last["action"] == "CREATE" else last["actorID"]
    return dict(task_id=key, actor_id=first["actorID"], object_id=process, hostname=first["hostname"],
                event_id=first["id"], timestamp=first["timestamp"],
                labels=[scope, verdict, "ground"], log="note-placeholder",
                raw=[json.dumps(e) for e in events])


class CoverageTest(unittest.TestCase):
    def test_distinct_first_events_without_propagating_to_context(self):
        first = event("event-placeholder")
        extra = event("extra", "FLOW", "MESSAGE")
        extra["properties"].update(start_time=1, end_time=2)
        other = event("other")
        other["properties"]["sid"] = "value-placeholder"
        result = audit.audit([card("annotation-placeholder", first, extra), card("two", first),
                              card("three", other, verdict="malicious")])
        self.assertEqual(result["distinct_embedded"], 3)
        self.assertEqual(result["distinct_direct"], 2)
        self.assertEqual(result["distinct_literal_three_ids"], 0)
        self.assertEqual(result["field_counts_distinct_direct"]["start_and_end"], 0)
        self.assertEqual(result["field_counts_distinct_embedded"]["start_and_end"], 1)
        self.assertEqual(result["field_counts_distinct_direct"]["session"], 0)
        self.assertEqual(result["field_counts_distinct_direct"]["sid_unspecified"], 1)
        self.assertEqual(result["direct_event_time"]["utc_dates"], {"2019-09-16": 2})
        self.assertEqual(result["type_only_in_sample"]["mixed_labeled"], 2)
        self.assertEqual(result["type_only_in_sample"]["mixed_max_correct"], 1)
        self.assertNotIn("-placeholder", json.dumps(result))

    def test_process_verdict_is_not_an_event_verdict(self):
        first = event("first", "PROCESS", "CREATE")
        second = dict(event("second"), objectID="flow-placeholder")
        result = audit.audit([card("one", first, scope="process"),
                              card("two", second, first, scope="process")])
        self.assertEqual(result["distinct_literal_three_ids"], 1)
        self.assertEqual(result["direct_verdicts"]["process_only"], 2)
        self.assertEqual(result["event_verdict_ground_with_log"], 0)
        self.assertEqual(result["type_only_in_sample"]["all_labeled"], 0)
        self.assertIsNone(result["phase_accuracy"])

    def test_conflicting_annotation_does_not_count_twice(self):
        e = event("one")
        result = audit.audit([card("a", e), card("b", e, verdict="malicious")])
        self.assertEqual(result["direct_verdicts"]["conflict"], 1)
        self.assertEqual(result["type_only_in_sample"]["all_labeled"], 0)

    def test_summaries_do_not_add_primary_records(self):
        e = event("one", "PROCESS", "CREATE")
        summary = card("one", e)
        summary.update(raw=[], object="PROCESS", action="CREATE", proces_table={"process": dict(
            event_id=e["id"], object_id=e["objectID"], parent_object_id=e["actorID"],
            create=e["timestamp"], hostname=e["hostname"])})
        result = audit.audit([summary, {"task_id": "blank"}])
        self.assertEqual(result["links"], {"no_event": 1, "summary_only": 1})
        self.assertEqual(result["distinct_direct"], 0)

    def test_integrity(self):
        first = event("one")
        good = card("a", first)
        for field in ("actor_id", "hostname", "object_id", "event_id", "timestamp"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit.audit([{**good, field: "1900-01-01T00:00:00+00:00"}])
        with self.assertRaises(ValueError):
            audit.audit([good, good])
        with self.assertRaises(ValueError):
            audit.audit([good, card("b", {**first, "properties": {}})])
        with self.assertRaisesRegex(ValueError, "pin mismatch"):
            audit.archive(Path(__file__))

    def test_saved_denominators(self):
        rec = json.loads(Path(__file__).with_name("result.json").read_bytes())
        self.assertEqual(rec["sha256"], audit.PIN)
        data = rec["counts"]
        rows = list(data["by_operation"].values())
        self.assertEqual(sum(r["direct_cards"] for r in rows), data["links"]["embedded"])
        self.assertEqual(sum(r["distinct_direct"] for r in rows), data["distinct_direct"])
        self.assertEqual(sum(data["direct_verdicts"].values()), data["distinct_direct"])
        self.assertEqual(sum(data["direct_event_time"]["utc_dates"].values()), data["distinct_direct"])
        self.assertEqual(data["type_only_in_sample"],
                         {"all_labeled": 18, "max_correct": 16, "mixed_labeled": 6,
                          "mixed_max_correct": 4, "mixed_types": ["FILE/CREATE", "FLOW/START"]})


if __name__ == "__main__":
    unittest.main()
