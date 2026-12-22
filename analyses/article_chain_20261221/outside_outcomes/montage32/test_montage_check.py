"""Offline tests. The small graph contains no real requests or personal data."""
from collections import defaultdict
import unittest

import montage_check as mc


def small():
    tasks = [
        dict(id="p", name="producer", parents=[], children=["t", "m"],
             inputFiles=[], outputFiles=["image.fits"]),
        dict(id="t", name="mImgtbl_ID001", parents=["p"], children=["m"],
             inputFiles=["image.fits"], outputFiles=["list.tbl"]),
        dict(id="m", name="mAdd_ID002", parents=["p", "t"], children=["v"],
             inputFiles=["image.fits", "list.tbl", "image_area.fits"],
             outputFiles=["mosaic.fits"]),
        dict(id="v", name="mViewer_ID003", parents=["m"], children=[],
             inputFiles=["mosaic.fits"], outputFiles=[]),
    ]
    files = [dict(id=name, sizeInBytes=13)
             for name in ("image.fits", "image_area.fits", "list.tbl", "mosaic.fits", "other.fits")]
    return {"specification": dict(tasks=tasks, files=files),
            "execution": dict(tasks=[dict(id=t["id"], runtimeInSeconds=2) for t in tasks])}


def inspect(wf):
    groups = [defaultdict(lambda: [0, 0]) for _ in range(4)]
    return mc.inspect(wf, "example", groups)


class Tests(unittest.TestCase):
    def test_exact_published_counts(self):
        data = mc.read("aggregates.json")
        sources = mc.read("sources.json")
        self.assertEqual(len(sources), 17)
        self.assertEqual(set(data["control"]["runs"]), set(sources) - {mc.PILOT})
        self.assertEqual(list(data["pilot"]["runs"]), [mc.PILOT])
        self.assertEqual(mc.summarize(data["pilot"])["shared"], 12)
        r = mc.summarize(data["control"])
        self.assertEqual((r["runs"], r["complete_runs"], r["blocks"], r["valid_blocks"]),
                         (16, 15, 48, 45))
        self.assertEqual((r["unique"], r["shared"], r["repeated"]), (4035, 4035, 0))
        self.assertEqual(r["min_errors"], dict(object=4035, object_bytes=4035,
                                                input_count=12, input_bytes=0))
        self.assertEqual(r["correct_tasks"], [44, 51, 96])
        self.assertEqual(r["times"], [16, 0, 0, 36006])

    def test_exceptions_retained(self):
        data = mc.read("aggregates.json")["control"]["runs"]["2mass-02d"]
        self.assertEqual(sum(b["missing_size"] for b in data["blocks"]), 78)
        for b in data["blocks"]:
            self.assertFalse(b["checks"]["duration"])
            self.assertFalse(b["checks"]["products"])
            self.assertEqual(b["viewer_count"], 2)

    def test_positive_example(self):
        r = inspect(small())
        self.assertEqual((r["unique"], r["repeated"]), (1, 0))
        self.assertTrue(all(r["blocks"][0]["checks"].values()))

    def test_equal_size_is_not_identity(self):
        w = small()
        w["specification"]["tasks"][1]["inputFiles"] = ["other.fits"]
        b = inspect(w)["blocks"][0]
        self.assertEqual((b["table_only"], b["mosaic_only"], b["shared"]), (1, 1, 0))
        self.assertFalse(b["checks"]["equal_nonempty"])

    def test_no_invented_timestamps_or_receiver(self):
        w = small()
        w["execution"]["tasks"].pop(1)
        w["specification"]["tasks"][3]["parents"].clear()
        r = inspect(w)
        self.assertFalse(r["blocks"][0]["checks"]["duration"])
        self.assertFalse(r["blocks"][0]["checks"]["viewer"])
        self.assertEqual(r["task_starts"], 0)

    def test_shared_table_not_one_to_one(self):
        w = small()
        tasks = w["specification"]["tasks"]
        tasks.append(dict(tasks[2], id="m2"))
        r = inspect(w)
        self.assertEqual(r["blocks"], [])
        self.assertEqual((r["mImgtbl_multiple"], r["mAdd"]), (1, 2))

    def test_same_id_twice_rejected(self):
        w = small()
        w["specification"]["files"].append(dict(id="image.fits", sizeInBytes=13))
        with self.assertRaisesRegex(ValueError, "duplicate ID"):
            inspect(w)


if __name__ == "__main__":
    unittest.main()
