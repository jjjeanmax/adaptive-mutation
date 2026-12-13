import json
import unittest
from .score import keyed, order, overlap
from .study import HERE, plan


class MatchedUseTests(unittest.TestCase):
    def test_schedule_contains_three_orders_once_per_delay_and_block(self):
        protocol = json.loads((HERE / "protocol.json").read_bytes())
        schedule = plan(protocol)
        self.assertEqual(len(schedule), 72)
        for block in range(8):
            for delay in (30, 60, 90):
                group = [r["condition"] for r in schedule if (r["block"],r["delay_ms"])==(block,delay)]
                self.assertCountEqual(group, protocol["snapshot_to_finish_fraction"].keys())

    def test_timing_boundaries(self):
        self.assertEqual(order(5, 5, 10), "before_probe")
        self.assertEqual(order(10, 5, 10), "between_probe_and_use")
        self.assertEqual(order(11, 5, 10), "after_use")

    def test_intersection_is_for_every_group_not_their_union(self):
        self.assertEqual(overlap([[1,4],[3,6],[2,5]]), [3,4])
        self.assertIsNone(overlap([[1,2],[4,6]]))
        self.assertIsNone(overlap([[1,2],[]]))

    def test_duplicate_task_cannot_be_paired(self):
        with self.assertRaisesRegex(ValueError, "duplicate task"):
            keyed([{"task":"a"},{"task":"a"}])
