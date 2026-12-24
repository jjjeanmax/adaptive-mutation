"""Tests of blocks65.py.

    python -X utf8 -B -m unittest test_blocks65 -v

The synthetic tests need nothing. The stored-data test needs two roots given by environment variables:
BLOCKS65_BRANCH_ROOT (root of the branch tree) and BLOCKS65_MAIN_ROOT (root of the main tree); without them it is
skipped with a message.
"""
from __future__ import annotations

import gzip
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import blocks65 as b65  # noqa: E402

STAND = "analyses/claude_validation/common/stand"
RUNS = [("branch", f"{STAND}/controls_run"), ("branch", f"{STAND}/controls_run_v2"),
        ("branch", f"{STAND}/controls_run_v3/controls-3500"), ("branch", f"{STAND}/controls_run_v3/sends-3500"),
        ("branch", f"{STAND}/controls_run_v3/wire56-3300"), ("branch", f"{STAND}/controls_run_v32/controls-3500"),
        ("branch", f"{STAND}/controls_run_v33/controls-3500"), ("branch", f"{STAND}/controls_run_v34/controls-3500"),
        ("branch", f"{STAND}/controls_run_v34/interrupt-3500"),
        ("main", "analyses/article_chain_20261221/stand57/capture.json.gz")]
K = dict(run_id="r" * 32, block="b" * 32)
REG = dict(K, session="1" * 32, task="2" * 32, operation="3" * 32)
ADD = dict(K, session="4" * 32, task="5" * 32, operation="6" * 32)


def rec(role, event, clock, seq, **f):
    return dict(role=role, event=event, clock_id=clock, seq=seq, **f)


def journals(add_parts=(1, 2), add_covered=True, last_tick=4, policy=None, forecast=False, cpu=False,
             fmt="stand-v3.4", since_open=3_062_500_000, mono_res=15_625_000, meter_window=None, evaluation=None):
    c = "coordinator-000000000001"
    r = "recipient-000000000001"
    m = "meter-000000000001"
    decl_block = rec("coordinator", "declare_block", c, 4, control="X1", order=1, **K)
    if policy is not None:
        decl_block["policy"] = policy
    coord = [rec("coordinator", "start", c, 1, journal_format=fmt),
             rec("coordinator", "run_start", c, 2, run_id=K["run_id"], deployment="local",
                 placement={"deployment": "local-loopback"}),
             rec("coordinator", "declare_mode", c, 3, deadline_ns=3_000_000_000),
             decl_block,
             rec("coordinator", "declare", c, 5, side="regular", **REG),
             rec("coordinator", "declare", c, 6, side="additional", **ADD),
             rec("coordinator", "open_confirmed", c, 7, reply_status=200, recipient_clock_id=r, **REG),
             rec("coordinator", "open_confirmed", c, 8, reply_status=200, recipient_clock_id=r, **ADD)]
    clocks = {} if mono_res is None else {"clocks": {"monotonic": {"resolution_ns": mono_res}}}
    recip = [rec("recipient", "start", r, 1, journal_format=fmt, platform="win32", **clocks),
             rec("recipient", "open", r, 2, **REG), rec("recipient", "open", r, 3, **ADD)]
    seq = 4
    for p in (1, 2, 3):
        recip.append(rec("recipient", "part", r, seq, part=p, **REG)); seq += 1
    for p in add_parts:
        recip.append(rec("recipient", "part", r, seq, part=p, **ADD)); seq += 1
    if add_covered:
        recip.append(rec("recipient", "deadline_covered", r, seq, covering_seq=seq - 1,
                         since_open_mono_ns=since_open, **ADD))
        coord.append(rec("coordinator", "coverage_confirmed", c, 9, recipient_clock_id=r, covering_seq=seq - 1, **ADD))
    meter = [rec("meter", "start", m, 1, journal_format=fmt, platform="win32"),
             rec("meter", "request", m, 2, status="ok", latency_ns=1_000_000, request_id="5" * 32 + ":001", **ADD)]
    if meter_window is not None:
        # meter_window = (window_slots, outside_slots, number of tasks): block_open of the meter
        ws, osl, nt = meter_window
        meter.insert(1, rec("meter", "block_open", m, 9, window_slots=ws, outside_slots=list(osl),
                            tasks=[{"operation": str(i)} for i in range(nt)], **K))
    if forecast:
        meter.append(rec("meter", "phase_forecast", m, 3, forecast_ns=5, **K))
    if cpu:
        meter.append(rec("meter", "load", m, 4, cpu_percent=12, readiness_ns=7, **K))
    client = [rec("client", "send", "client-000000000001", i, action="attempt", tick=i, **ADD)
              for i in range(1, last_tick + 1)]
    js = {"coordinator.jsonl": coord, "recipient-000000000001.jsonl": recip, "meter-000000000001.jsonl": meter,
          "client-000000000001.jsonl": client}
    if evaluation is not None:
        js["evaluation.json"] = evaluation
    return js


def write_run(root: Path, name: str, js: dict) -> str:
    d = root / name / "journals"
    d.mkdir(parents=True)
    js = dict(js)
    ev = js.pop("evaluation.json", None)
    if ev is not None:
        (root / name / "evaluation.json").write_text(json.dumps(ev), encoding="utf-8", newline="\n")
    for fn, recs in js.items():
        (d / fn).write_text("".join(json.dumps(x) + "\n" for x in recs), encoding="utf-8", newline="\n")
    return name


class Synthetic(unittest.TestCase):
    def census(self, **kw):
        with tempfile.TemporaryDirectory() as t:
            rel = write_run(Path(t), "run", journals(**kw))
            return b65.build({"x": Path(t)}, {"x": "rev"}, [("x", rel)])

    def block(self, **kw):
        return self.census(**kw)["runs"][0]["blocks"][0]

    def test_items_without_forecast_and_policy(self):
        b = self.block()
        it = b["items"]
        self.assertIs(it["1_observed_to_common_deadline"], True)
        self.assertIs(it["2_recipient_outcome_by_key"], True)
        self.assertIs(it["3_regular_task_outcome"], True)
        self.assertIsNone(it["4_record_looking_like_forecast_order_not_checked"])
        self.assertIsNone(it["5_measured_constraints"]["cpu"])
        self.assertIsNone(it["5_measured_constraints"]["readiness"])
        self.assertIs(it["5_measured_constraints"]["status_field_in_all_meter_records"], True)
        self.assertIs(it["5_measured_constraints"]["latency_field_in_all_meter_records"], True)
        self.assertIsNone(it["5_measured_constraints"]["meter_request_records_expected"])
        self.assertIsNone(it["5_measured_constraints"]["meter_records_complete"])
        self.assertIsNone(b["evaluator_planned_norm_block"])
        self.assertFalse(b["all_five"])
        self.assertIsNone(b["policy"])
        self.assertEqual(b["control_label"], "X1")

    def test_policy_field_is_found_and_grouped(self):
        out = self.census(policy="phase")
        self.assertEqual(out["runs"][0]["blocks"][0]["policy"], {"field": "declare_block.policy", "value": "phase"})
        self.assertIn('declare_block.policy="phase"', out["totals_by_format_and_policy"]["stand-v3.4"])

    def test_all_five_only_with_forecast_cpu_and_readiness(self):
        b = self.block(forecast=True, cpu=True)
        self.assertIs(b["items"]["4_record_looking_like_forecast_order_not_checked"], True)
        self.assertTrue(b["items"]["5_measured_constraints"]["complete"])
        self.assertTrue(b["all_five"])

    def test_deadline_rule_subtracts_recipient_resolution(self):
        # rule 'compare' of evaluate_v3.py: supervision reached L iff D - u >= L
        b = self.block(since_open=3_010_000_000)
        self.assertEqual(b["additional"]["deadline_covered_since_open_ns"], [3_010_000_000])
        self.assertEqual(b["additional"]["recipient_mono_resolution_ns"], 15_625_000)
        self.assertIs(b["items"]["1_observed_to_common_deadline"], False)
        self.assertEqual(b["fourth_step_rule"], "observation_incomplete")
        self.assertIs(self.block(since_open=3_015_625_000)["items"]["1_observed_to_common_deadline"], True)
        self.assertIs(self.block(mono_res=None)["items"]["1_observed_to_common_deadline"], False)

    def test_meter_window_completeness_and_planned_norm(self):
        b = self.block(meter_window=(35, [36], 2))
        m = b["items"]["5_measured_constraints"]
        self.assertEqual((m["meter_request_records"], m["meter_request_records_expected"]), (1, 72))
        self.assertIs(m["meter_records_complete"], False)
        self.assertIs(m["status_field_in_all_meter_records"], True)
        m = self.block(meter_window=(0, [1], 1))["items"]["5_measured_constraints"]
        self.assertIs(m["meter_records_complete"], True)
        ev = {"pairs": [{"block": K["block"], "planned_norm_block": "violated", "background_norm_block": "held",
                         "pair_outcome": "not_successful"}]}
        out = self.census(evaluation=ev)
        b = out["runs"][0]["blocks"][0]
        self.assertEqual((b["evaluator_planned_norm_block"], b["evaluator_background_norm_block"]), ("violated", "held"))
        t = out["totals_by_format_and_policy"]["stand-v3.4"]["null (no policy field)"]
        self.assertEqual((t["1_2_3"], t["1_2_3_planned_norm_known"], t["1_2_3_planned_norm_violated"]), (1, 1, 1))
        self.assertEqual(t["labels"]["1_2_3_planned_norm_violated"], ["X1"])
        self.assertEqual(out["runs"][0]["tally"], t)

    def test_fourth_step_stop_without_deadline_record_is_not_prevention(self):
        b = self.block(add_covered=False)
        self.assertIs(b["items"]["1_observed_to_common_deadline"], False)
        self.assertIs(b["items"]["2_recipient_outcome_by_key"], False)
        self.assertEqual(b["fourth_step_rule"], "observation_incomplete")
        self.assertEqual(self.block()["fourth_step_rule"], "not_delivered_observed_to_deadline")
        self.assertEqual(self.block(last_tick=5)["fourth_step_rule"], "not_applicable")

    def test_format_without_deadline_record_gives_null(self):
        b = self.block(fmt="stand-v2-provisional")
        self.assertIsNone(b["items"]["1_observed_to_common_deadline"])
        self.assertEqual(b["fourth_step_rule"], "deadline_record_absent_from_format")

    def test_three_parts_fix_the_outcome_without_coverage(self):
        b = self.block(add_parts=(1, 2, 3), add_covered=False)
        self.assertIs(b["items"]["2_recipient_outcome_by_key"], True)
        self.assertEqual(b["fourth_step_rule"], "not_applicable")

    def test_archive_capture_is_read(self):
        js = journals()
        files = {f"cap/journals/{fn}": "".join(json.dumps(x) + "\n" for x in recs) for fn, recs in js.items()}
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "c.json.gz").write_bytes(gzip.compress(json.dumps(files).encode("utf-8"), mtime=0))
            out = b65.build({"x": Path(t)}, {}, [("x", "c.json.gz")])
        self.assertEqual(out["runs"][0]["kind"], "archive")
        self.assertEqual(out["runs"][0]["number_of_blocks"], 1)

    def test_check_mode_exit_codes(self):
        with tempfile.TemporaryDirectory() as t:
            rel = write_run(Path(t), "run", journals())
            out = Path(t) / "o.json"
            args = ["--root", f"x={t}", "--run", f"x:{rel}", "--out", str(out)]
            self.assertEqual(b65.main(args), 0)
            self.assertEqual(b65.main(args + ["--check"]), 0)
            out.write_bytes(out.read_bytes() + b" ")
            self.assertEqual(b65.main(args + ["--check"]), 1)

    def test_deterministic(self):
        self.assertEqual(b65.dumps(self.census()), b65.dumps(self.census()))


class StoredData(unittest.TestCase):
    def test_stored_json_reproduces(self):
        br, mr = os.environ.get("BLOCKS65_BRANCH_ROOT"), os.environ.get("BLOCKS65_MAIN_ROOT")
        if not br or not mr or not Path(br).is_dir() or not Path(mr).is_dir():
            self.skipTest("data roots not given: set BLOCKS65_BRANCH_ROOT and BLOCKS65_MAIN_ROOT")
        stored = HERE / "blocks65.json"
        if not stored.is_file():
            self.skipTest("blocks65.json is not next to the test")
        data = b65.dumps(b65.build({"branch": Path(br), "main": Path(mr)},
                                   {"branch": "9639bfb", "main": "727989b7"}, RUNS))
        self.assertEqual(data, stored.read_bytes())
        v34 = json.loads(data)["totals_by_format_and_policy"]["stand-v3.4"]
        self.assertEqual(list(v34), ["null (no policy field)"])
        t = v34["null (no policy field)"]
        self.assertEqual((t["blocks"], t["all_five"], t["1_2_3"], t["4_record_looking_like_forecast_order_not_checked"]),
                         (11, 0, 9, 0))
        self.assertEqual((t["1_observed_to_common_deadline"], t["1_with_coordinator_confirmation"]), (9, 8))
        self.assertEqual((t["evaluator_planned_norm_known"], t["1_2_3_planned_norm_known"],
                          t["1_2_3_planned_norm_held"], t["1_2_3_planned_norm_violated"]), (9, 7, 6, 1))
        self.assertEqual(t["labels"]["5_meter_records_incomplete"], ["C4", "K2"])
        self.assertEqual(t["labels"]["evaluator_planned_norm_unknown"], ["C4", "K2"])
        self.assertEqual(t["labels"]["evaluator_planned_norm_absent"], [])


if __name__ == "__main__":
    unittest.main()
