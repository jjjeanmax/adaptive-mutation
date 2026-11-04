import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / "deployment/eve-ng/monitor-eve-iso.py"
SPEC = importlib.util.spec_from_file_location("iso_monitor", HELPER)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
PAYLOAD = bytes(range(101))
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="iso-monitor-test-")
        self.root = Path(self.temp.name)
        self.monitor = MODULE.Monitor(self.root, len(PAYLOAD), DIGEST)
        self.monitor.parts.mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def part(self, index, data):
        (self.monitor.parts / f"part-{index:02d}.bin").write_bytes(data)

    def test_part_rate_and_slowest_eta_do_not_count_preserved_sequential(self):
        (self.root / "ISO" / (MODULE.ISO_NAME + ".sequential.partial")).write_bytes(b"x" * 500)
        self.monitor.sample(now=0)
        for index in range(8):
            self.part(index, b"x" * (2 if index == 0 else 10))
        sample = self.monitor.sample(now=10)
        self.assertEqual(sample["downloaded_bytes"], 72)
        self.assertAlmostEqual(sample["bytes_per_second"], 7.2)
        self.assertEqual(sample["estimated_seconds_remaining"], 55)
        self.assertEqual(sample["part_bytes_per_second"][0], .2)
        self.assertLess(100 * 72 / 101, sample["percent"] + .001)

    def test_stall_detected_and_recovers_without_process_actions(self):
        self.monitor.sample(now=0)
        self.assertEqual(self.monitor.sample(now=300)["state"], "stalled")
        self.part(0, b"x")
        sample = self.monitor.sample(now=301)
        self.assertEqual(sample["state"], "stalled_ranges")
        self.assertEqual(sample["seconds_without_progress"], 0)
        self.assertEqual(sample["part_seconds_without_progress"][1], 301)
        self.assertIsNone(sample["estimated_seconds_remaining"])

    def test_partial_stall_is_visible_despite_total_progress_and_clears_on_resume(self):
        for index in range(8):
            self.part(index, b"x" * 5)
        self.monitor.sample(now=0)
        self.part(0, b"x" * 13)  # Completed range must not be called stalled.
        self.monitor.sample(now=1)
        self.part(1, b"x" * 6)  # Other unfinished ranges remain stuck.
        sample = self.monitor.sample(now=300)
        self.assertEqual(sample["state"], "stalled_ranges")
        self.assertEqual(sample["phase"], "downloading")
        self.assertEqual(sample["stalled_range_indices"], [2, 3, 4, 5, 6, 7])
        self.assertEqual(sample["seconds_without_progress"], 0)
        self.assertIn("Часть загрузок не растёт 5 минут", MODULE.render_html(sample))
        for index in range(1, 8):
            self.part(index, b"x" * 7)
        resumed = self.monitor.sample(now=301)
        self.assertEqual(resumed["state"], "downloading")
        self.assertEqual(resumed["stalled_range_indices"], [])
        self.monitor.final.write_bytes(PAYLOAD)
        final = self.monitor.sample(now=601)
        self.assertEqual(final["state"], "verifying")
        self.assertEqual(final["stalled_range_indices"], [])
        self.assertEqual(self.monitor.verify(final)["state"], "verified")

    def test_complete_parts_are_not_a_verified_iso(self):
        for index in range(8):
            self.part(index, PAYLOAD[index * 13:min(101, (index + 1) * 13)])
        sample = self.monitor.sample(now=0)
        self.assertEqual(sample["percent"], 100)
        self.assertEqual(sample["state"], "downloading")
        assembly = self.monitor.final.with_suffix(".iso.assembling")
        assembly.write_bytes(PAYLOAD[:10])
        self.assertEqual(self.monitor.sample(now=1)["state"], "assembling")

    def test_verification_requires_exact_size_and_sha256(self):
        self.monitor.final.write_bytes(PAYLOAD)
        status = self.monitor.sample(now=0)
        self.assertEqual(status["state"], "verifying")
        self.assertEqual(self.monitor.verify(status)["state"], "verified")
        self.monitor.final.write_bytes(b"x" * len(PAYLOAD))
        self.assertEqual(self.monitor.verify(status)["reason"], "sha256_mismatch")
        self.monitor.final.write_bytes(PAYLOAD[:-1])
        self.assertEqual(self.monitor.verify(status)["reason"], "size_mismatch")

    def test_oversized_part_refuses_success(self):
        self.part(7, b"x" * 11)
        sample = self.monitor.sample(now=0)
        self.assertEqual(sample["state"], "invalid_extent")
        self.assertEqual(sample["invalid_parts"], ["part-07.bin"])

    def test_status_and_html_publish_without_external_resources_or_unescaped_text(self):
        status = self.monitor.sample(now=0)
        status["reason"] = "<script>alert(1)</script>"
        with contextlib.redirect_stdout(io.StringIO()):
            MODULE.publish(self.root, status)
            MODULE.publish(self.root, status)
        parsed = json.loads((self.root / "iso-monitor.status.json").read_text(encoding="utf-8"))
        self.assertEqual(parsed, status)
        self.assertEqual(len((self.root / "iso-monitor.history.jsonl").read_text(encoding="utf-8").splitlines()), 2)
        html = (self.root / "status.html").read_text(encoding="utf-8")
        self.assertIn('&lt;script&gt;', html)
        self.assertNotIn('<script>', html)
        self.assertIn('http-equiv="refresh" content="30"', html)
        self.assertNotIn('https://', html)
        self.assertEqual(list(self.root.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
