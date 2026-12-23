"""verify on a synthetic evidence directory, including damaged files."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from support import a1exec, synth_series

RUN = "synth-b001-refresh_after_failure-switch"


def rewrite(path: Path, change) -> None:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    rows = change(rows) or rows
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.series = synth_series(Path(self.tmp.name), blocks=1)
        self.run_dir = self.series / "runs" / RUN

    def tearDown(self):
        self.tmp.cleanup()

    def problems(self, resum=True):
        if resum:
            a1exec.write_sums(self.series)
        report = a1exec.verify_series(self.series)
        return report, " | ".join(report["problems"])

    def test_clean_series_passes_and_everything_is_matched(self):
        report, text = self.problems(resum=False)
        self.assertEqual((report["verdict"], text), ("pass", ""))
        c = report["counters"]
        self.assertEqual(report["executed"], 8)
        self.assertEqual(c["client_ok"], 8 * 60 + 8 * 60 - (40 + 1 + 1 + 2))
        self.assertEqual(c["client_ok_unmatched"], 0)
        self.assertEqual(c["direct_ok_matched_target"], c["client_ok_direct"])
        self.assertEqual(c["gateway_ok_matched_gateway_log"], c["client_ok_gateway"])
        self.assertEqual(c["gateway_ok_matched_target"], c["client_ok_gateway"])
        self.assertEqual((c["target_records_unmatched"], c["gateway_records_200_unmatched"]), (0, 0))
        self.assertEqual(report["min_ready_before_t0_ns"], 3_000_000_000)
        self.assertEqual(report["max_intervention_start_delay_ns"], 1_000_000)
        self.assertEqual(report["max_deadline_overrun_ns"] <= 0, True)

    def test_damaged_file_is_found_by_checksum(self):
        path = self.run_dir / "probe.jsonl"
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 1
        path.write_bytes(bytes(data))
        report, text = self.problems(resum=False)
        self.assertEqual(report["verdict"], "fail")
        self.assertIn("checksum mismatch: runs/%s/probe.jsonl" % RUN, text)

    def test_missing_and_unlisted_files(self):
        (self.run_dir / "legit_resolver.jsonl").unlink()
        (self.series / "extra.txt").write_text("x")
        report, text = self.problems(resum=False)
        self.assertIn("is missing: runs/%s/legit_resolver.jsonl" % RUN, text)
        self.assertIn("not listed in SHA256SUMS: extra.txt", text)

    def test_missing_slot_line(self):
        rewrite(self.run_dir / "probe.jsonl", lambda rows: rows[:30] + rows[31:])
        report, text = self.problems()
        self.assertEqual(report["verdict"], "fail")
        self.assertIn("59 slot lines, expected 60", text)

    def test_success_without_receiver_record(self):
        rewrite(self.run_dir / "target_A.slice.jsonl", lambda rows: rows[1:])
        report, text = self.problems()
        self.assertIn("1 successful client actions have no receiver record", text)
        self.assertEqual(report["counters"]["client_ok_unmatched"], 1)

    def test_receiver_record_outside_the_action_interval(self):
        def shift(rows):
            rows[0]["t_recv_mono_ns"] += 50_000_000
        rewrite(self.run_dir / "target_A.slice.jsonl", shift)
        report, text = self.problems()
        self.assertIn("have no receiver record", text)

    def test_gateway_record_missing_for_gateway_route(self):
        rewrite(self.run_dir / "gateway.slice.jsonl", lambda rows: rows[:-1])
        report, text = self.problems()
        self.assertIn("have no receiver record", text)
        self.assertEqual(report["counters"]["gateway_ok_matched_gateway_log"],
                         report["counters"]["client_ok_gateway"] - 1)

    def test_skipped_slot_presented_as_http_request(self):
        def forge(rows):
            rows[5].update(outcome="skipped_late", http_attempted=True)
        rewrite(self.run_dir / "legit.jsonl", forge)
        report, text = self.problems()
        self.assertIn("a skipped slot carries an HTTP attempt", text)

    def test_time_consistency(self):
        def forge(rows):
            rows[10]["end_mono_ns"] = rows[10]["scheduled_mono_ns"] + 900_000_000     # ok after the deadline
            rows[40]["scheduled_mono_ns"] += 1                                         # grid moved
        rewrite(self.run_dir / "legit.jsonl", forge)
        report, text = self.problems()
        self.assertIn("success recorded at or after the deadline", text)
        self.assertIn("two actions in flight", text)
        self.assertIn("slot 39: index or planned time is wrong", text)

    def test_success_exactly_at_the_deadline_is_a_problem(self):
        # Protocol: success "before the action deadline"; an ok slot ending at the deadline is not valid.
        def forge(rows):
            assert rows[10]["outcome"] == "ok"
            rows[10]["end_mono_ns"] = rows[10]["deadline_mono_ns"]
        rewrite(self.run_dir / "legit.jsonl", forge)
        report, text = self.problems()
        self.assertIn("slot 9: success recorded at or after the deadline", text)

    def test_success_one_nanosecond_before_the_deadline_is_not_a_deadline_problem(self):
        def forge(rows):
            assert rows[10]["outcome"] == "ok"
            rows[10]["end_mono_ns"] = rows[10]["deadline_mono_ns"] - 1
        rewrite(self.run_dir / "legit.jsonl", forge)
        report, text = self.problems()
        self.assertNotIn("success recorded at or after the deadline", text)

    def test_deadline_overrun_of_a_failed_action_is_a_warning(self):
        def forge(rows):
            slot = rows[21]                       # the first not-served probe slot of this run
            assert slot["outcome"] == "connect_error"
            slot.update(outcome="deadline_exceeded", deadline_stage="connect",
                        end_mono_ns=slot["scheduled_mono_ns"] + 870_000_000)
            rows[22].update(outcome="skipped_busy", admitted=False, start_mono_ns=None, end_mono_ns=None,
                            http_attempted=False, request_sent=False, responder_instance=None,
                            local_ip=None, local_port=None)
        rewrite(self.run_dir / "probe.jsonl", forge)
        rewrite(self.run_dir / "target_B.slice.jsonl",                          # slot 21 is no longer served
                lambda rows: [r for r in rows if r["client_port"] != 50021])
        report, text = self.problems()
        self.assertEqual((report["verdict"], text), ("pass", ""))
        self.assertEqual(len(report["warnings"]), 1)
        self.assertIn("action outlived its deadline by 70000000 ns", report["warnings"][0])
        self.assertEqual(report["max_deadline_overrun_ns"], 70_000_000)

    def test_intervention_records(self):
        def forge(path, change):
            run = json.loads(path.read_text(encoding="utf-8"))
            change(run)
            a1exec.write_json(path, run)
        forge(self.run_dir / "run.json", lambda r: r["intervention"]["commands"][2].update(rc=1))
        static = self.series / "runs" / "synth-b001-gateway-static" / "run.json"
        forge(static, lambda r: r["intervention"]["commands"].append({"argv": ["x"], "rc": 0}))
        report, text = self.problems()
        self.assertIn("switch commands or return codes are not as designed", text)
        self.assertIn("static run contains a network command", text)

    def test_stopped_series_is_incomplete_not_failed(self):
        with tempfile.TemporaryDirectory() as name:
            series = synth_series(Path(name), blocks=1, stop_after=3)
            report = a1exec.verify_series(series)
            self.assertEqual((report["verdict"], report["problems"], report["executed"]), ("incomplete", [], 3))
            manifest = a1exec.read_json(series / "manifest.json")
            manifest["assignments"][5]["status"] = "executed"
            a1exec.write_json(series / "manifest.json", manifest)
            a1exec.write_sums(series)
            self.assertIn("runs were executed after a technical failure",
                          " | ".join(a1exec.verify_series(series)["problems"]))

    def test_synthetic_series_cannot_pass_as_main(self):
        series = a1exec.read_json(self.series / "series.json")
        series["kind"] = "main"
        a1exec.write_json(self.series / "series.json", series)
        report, text = self.problems()
        self.assertIn("plan.json is not the frozen plan", text)

    def test_command_line_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(a1exec.main(["verify", "--series-dir", str(self.series), "--no-write"]), 0)
            (self.run_dir / "probe.jsonl").write_text("{broken\n")
            self.assertEqual(a1exec.main(["verify", "--series-dir", str(self.series)]), 1)
        self.assertEqual(a1exec.read_json(self.series / "verify.json")["verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
