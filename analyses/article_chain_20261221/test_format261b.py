"""Neutral controls for the historical response-format lookup. No archive access."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import format261b as f


def group(n=10, families=3, *, good=True, kind=f.CATALOG):
    return f.summarize((("GET", 40), i % families, good, kind) for i in range(n))


def archive():
    rows = []
    for i, status in enumerate((199, 200, 299, 300, 404)):
        rows.append(dict(source="http", received_s=i, target="local", status=status,
                         method="GET", path="/items", bytes=40))
    rows.extend([dict(source="http", received_s=4, target="peer"),
                 dict(source="http", received_s=5, target="local"),
                 dict(source="internal", received_s=1)])
    return [dict(observation_end_s=5, family="type", events=rows)]


class Learn(unittest.TestCase):
    def test_support_is_required_in_each_partition(self):
        baseline = group()
        self.assertEqual(f.validate_rules(f.learn(baseline, baseline)),
                         {("GET", 40):(True, f.CATALOG)})
        for insufficient in (group(9), group(11, 2), {}):
            self.assertEqual(f.learn(baseline, insufficient), [])
            self.assertEqual(f.learn(insufficient, baseline), [])

    def test_disagreeing_bits_drop_entire_rule_but_mixed_classes_keep_bit(self):
        self.assertEqual(f.learn(group(), group(good=False)), [])
        conflict = group()
        conflict["GET", 40][2].add(False)
        self.assertEqual(f.learn(conflict, group()), [])
        for kind in (f.READ_REMOTE, f.DESCRIBE, f.UNMAPPED):
            found = f.learn(group(good=False), group(good=False, kind=kind))
            self.assertEqual(f.validate_rules(found), {("GET", 40):(False, f.UNKNOWN)})

    def test_method_and_size_are_a_joint_key(self):
        learned = group()
        other = f.summarize((("POST", 40), i % 3, False, f.OPEN) for i in range(10))
        other.update(f.summarize((("GET", 41), i % 3, False, f.CATALOG) for i in range(10)))
        self.assertFalse(f.learn(learned, other))
        self.assertEqual(len(f.learn(learned | other, learned | other)), 3)

    def test_window_peer_and_success_boundaries(self):
        events = list(f.records(archive(), training=False))
        self.assertEqual([x[2] for x in events], [False, True, True, False, False])
        self.assertTrue(all(x[1] is None for x in events))
        self.assertEqual(f.compare(events, {("GET", 40):(True, f.DESCRIBE)}),
                         dict(n=5, bit_checked=5, bit_errors=3, kind_checked=5, kind_errors=5))
        self.assertEqual(f.compare(events, {("GET", 40):(False, f.UNKNOWN)}),
                         dict(n=5, bit_checked=5, bit_errors=2, kind_checked=0, kind_errors=0))
        self.assertEqual(f.compare(events, {})["bit_checked"], 0)

    def test_invalid_source_fields(self):
        for field, value in (("method", "OTHER"), ("bytes", True), ("bytes", -1),
                             ("status", 600), ("status", 200.0), ("path", "")):
            sample = archive()
            sample[0]["events"][0][field] = value
            with self.assertRaises(ValueError):
                list(f.records(sample, training=True))


class Artifact(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(f.DEST.read_bytes())

    def test_load_without_archives_or_cached_state(self):
        with patch.object(f.a, "source", side_effect=AssertionError):
            rules = f.table()
            self.assertEqual(len(rules), 10)
            self.assertEqual(rules, f.decode(self.doc))
            for (method, size), (bit, kind) in rules.items():
                f.check_fields(method, size, bit, kind)
            rules.clear()
            self.assertTrue(f.table())

    def test_duplicate_keys_and_invalid_documents(self):
        with self.assertRaises(ValueError):
            f.unique([("kind", 0), ("kind", 0)])
        for d in ([], {}, 1, dict(self.doc, sha256="stale"), dict(self.doc, extra=1)):
            with self.assertRaises(ValueError):
                f.decode(d)

    def test_even_rehashed_invalid_rows_are_rejected(self):
        for field, value in (("method", "get"), ("size", -1), ("size", False),
                             ("ok", 1), ("kind", f.OPEN), ("kind", True),
                             ("records", [9, 20]), ("families", [4, 2])):
            d = deepcopy(self.doc)
            row = next(r for r in d["payload"]["rules"] if r["method"] == "GET")
            row[field] = value
            d["sha256"] = f.checksum(d["payload"])
            with self.assertRaises(ValueError):
                f.decode(d)

    def test_duplicated_rule_and_fabricated_totals(self):
        d = deepcopy(self.doc)
        d["payload"]["rules"].append(d["payload"]["rules"][0])
        d["sha256"] = f.checksum(d["payload"])
        with self.assertRaises(ValueError):
            f.decode(d)
        d = deepcopy(self.doc)
        d["payload"]["checks"]["test"]["kind_errors"] = f.a.N["test"] + 1
        d["sha256"] = f.checksum(d["payload"])
        with self.assertRaises(ValueError):
            f.decode(d)


if __name__ == "__main__":
    unittest.main()
