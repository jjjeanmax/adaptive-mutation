from collections import Counter
import json
from pathlib import Path
import unittest

import capture226b as c
from score226b import compare


class HistoryTests(unittest.TestCase):
    def test_strict_gap(self):
        day = c.ref.DAY
        detail = (((("alert",), ("x",)), ("y",), ""),)
        other = (((("alert",), ("t",)), ("z",), ""),)
        history = [(i, (1, i), ("a",), (), True) for i in range(8)]
        old = {(1, i):detail if i < 2 else other for i in range(8)}
        data = {(1, k):(day + k, None, ("b",), ()) for k in (7, 8)}
        r = list(c.predict(history, old, data, {i:((), detail) for i in data}, 1))
        self.assertEqual([x.status for _,x in r], ["none", "used"])
        out = compare([(r[0][0], r[1][0])], dict(r))
        self.assertEqual(out["different"]["newly"], 1)

    def test_baseline_and_accounting(self):
        d = Path(__file__).parent
        before = json.loads((d / "score226.json").read_bytes())
        after = json.loads((d / "score226b.json").read_bytes())
        self.assertEqual(after["cases"], before["cases"])
        self.assertEqual(after["composition"], before["composition"])
        self.assertFalse(after["passed"])
        self.assertIsNone(after["phase_accuracy"])
        for lag, item in after["lag"].items():
            self.assertEqual(before["lag"][lag]["methods"]["local"], item["methods"]["local"])
            self.assertEqual(sum(item["selection"].values()), item["dropout_equals_local"])
            self.assertEqual(item["dropout_equals_local"], sum(after["cases"].values()))
            for name in ("pairs", "without_leader"):
                group = item[name]
                x = Counter(group["different"])
                self.assertEqual(x["either"], x["local"] + x["newly"])
                for model in group["outputs"].values():
                    for field in ("ranking", "stable", "forced"):
                        self.assertEqual(sum(model[field].values()), group["n"])
