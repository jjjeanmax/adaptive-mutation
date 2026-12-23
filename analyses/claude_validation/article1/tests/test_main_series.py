"""Main series of article 1 (GitHub Actions run 51331828409): the stored archive and its recount.

evidence/main_51331828409/evidence.zip is the unmodified artifact of the run. The tests check its
SHA-256, extract it into a temporary directory and recompute verify, the indicators and the
descriptive transitions table with the programs of this directory. The results must equal the
files written in the run (main/verify.json, main/metrics.json, main/metrics.md) and the stored
evidence/main_51331828409/transitions.json. Nothing here is a new measurement.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import support  # noqa: F401  (puts executor/ and analysis/ on sys.path)
import a1exec
import metrics
import transitions

ARTICLE = Path(__file__).resolve().parents[1]
EVID = ARTICLE / "evidence" / "main_51331828409"
ZIP = EVID / "evidence.zip"
ZIP_SHA256 = "4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255"
ZIP_BYTES = 8637036
ZIP_FILES = 4496


class MainSeries(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not ZIP.is_file():
            raise unittest.SkipTest("evidence/main_51331828409/evidence.zip is not present")
        cls.tmp = tempfile.TemporaryDirectory()
        with zipfile.ZipFile(ZIP) as archive:
            cls.names = archive.namelist()
            unsafe = [n for n in cls.names if n.startswith("/") or ".." in n.split("/")]
            if unsafe:
                raise AssertionError("unsafe names in the archive: %r" % unsafe[:5])
            archive.extractall(cls.tmp.name)
        cls.main = Path(cls.tmp.name) / "main"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def stored(self, name):
        return (self.main / name).read_text(encoding="utf-8")

    def test_archive_is_the_artifact_of_the_run(self):
        data = ZIP.read_bytes()
        self.assertEqual((len(data), hashlib.sha256(data).hexdigest(), len(self.names)),
                         (ZIP_BYTES, ZIP_SHA256, ZIP_FILES))

    def test_verify_reproduces_the_stored_report(self):
        report = a1exec.verify_series(self.main)
        self.assertEqual(report, json.loads(self.stored("verify.json")))
        self.assertEqual((report["verdict"], report["executed"], report["counts"]["technical_failure"],
                          len(report["problems"]), len(report["warnings"])), ("pass", 240, 0, 0, 0))

    def test_indicators_reproduce_byte_for_byte(self):
        result = metrics.analyse(self.main)
        self.assertEqual(json.dumps(result, ensure_ascii=False, indent=2) + "\n", self.stored("metrics.json"))
        self.assertEqual(metrics.to_markdown(result), self.stored("metrics.md"))

    def test_transitions_table_reproduces_the_stored_file(self):
        result = transitions.analyse(self.main)
        text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        self.assertEqual(text, (EVID / "transitions.json").read_text(encoding="utf-8"))

    def test_headline_numbers(self):
        m = json.loads(self.stored("metrics.json"))
        self.assertEqual(m["status_counts"], {"executed": 240, "technical_failure": 0, "not_started": 0})
        self.assertEqual((len(m["blocks"]["complete"]), m["blocks"]["incomplete"]), (30, []))
        sums = {name: sum(b[name] for b in m["blocks"]["per_block_numerators"])
                for name in ("C", "D_cached_ip", "D_refresh_after_failure", "D_resolve_each_request", "D_gateway",
                             "D_legit_with_probe_cached_ip", "D_legit_with_probe_refresh_after_failure",
                             "D_legit_with_probe_resolve_each_request", "D_legit_with_probe_gateway")}
        self.assertEqual(sums, {"C": 1139, "D_cached_ip": 1199, "D_refresh_after_failure": 60,
                                "D_resolve_each_request": 16, "D_gateway": 38,
                                "D_legit_with_probe_cached_ip": 23, "D_legit_with_probe_refresh_after_failure": 14,
                                "D_legit_with_probe_resolve_each_request": 34, "D_legit_with_probe_gateway": 37})
        c = m["bootstrap"]["quantities"]["C"]
        self.assertEqual((c["sum_numerator"], c["denominator"]), (1139, 1200))
        self.assertEqual((round(c["ci95"][0] * 1200), round(c["ci95"][1] * 1200)), (1137, 1140))

    def test_transitions_split_of_the_not_ok_moments(self):
        t = json.loads((EVID / "transitions.json").read_text(encoding="utf-8"))["conditions"]
        split = {k: (c["window_not_ok"], c["window_not_ok_overlap"], c["window_not_ok_start_within_1s_after_end"],
                     c["window_not_ok_later"]) for k, c in t.items() if "/switch/" in k}
        self.assertEqual(split, {
            "cached_ip/switch/probe": (1199, 10, 60, 1129), "refresh_after_failure/switch/probe": (60, 7, 53, 0),
            "resolve_each_request/switch/probe": (16, 9, 7, 0), "gateway/switch/probe": (38, 6, 17, 15),
            "cached_ip/switch/legit": (23, 6, 9, 8), "refresh_after_failure/switch/legit": (14, 4, 6, 4),
            "resolve_each_request/switch/legit": (34, 8, 14, 12), "gateway/switch/legit": (37, 5, 17, 15)})
        self.assertTrue(all(c["window_not_ok"] == 0 for k, c in t.items() if "/static/" in k))

    def test_not_ok_moments_by_kind(self):
        """Codex message 33: started without a timely answer, skipped, explicit error of a started action."""
        t = json.loads((EVID / "transitions.json").read_text(encoding="utf-8"))["conditions"]
        kinds = {k: tuple(c["window_not_ok_by_kind"][x] for x in transitions.KINDS)
                 for k, c in t.items() if "/switch/" in k}
        self.assertEqual(kinds, {
            "cached_ip/switch/probe": (600, 599, 0), "refresh_after_failure/switch/probe": (30, 30, 0),
            "resolve_each_request/switch/probe": (8, 8, 0), "gateway/switch/probe": (16, 22, 0),
            "cached_ip/switch/legit": (10, 13, 0), "refresh_after_failure/switch/legit": (6, 8, 0),
            "resolve_each_request/switch/legit": (14, 20, 0), "gateway/switch/legit": (17, 20, 0)})
        legit = [c for k, c in t.items() if k.endswith("/switch/legit")]
        by = {(b, k): sum(c["window_not_ok_by_timing_and_kind"][b][k] for c in legit)
              for b in transitions.BUCKETS for k in transitions.KINDS}
        self.assertEqual((sum(c["runs_with_not_ok"] for c in legit),
                          sum(v for (b, k), v in by.items() if k == "not_served_in_time"),
                          sum(v for (b, k), v in by.items() if k == "skipped"),
                          by[("later", "not_served_in_time")], by[("later", "skipped")]), (27, 47, 61, 5, 34))


if __name__ == "__main__":
    unittest.main()
