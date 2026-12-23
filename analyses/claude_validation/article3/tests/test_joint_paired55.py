"""Tests for joint/paired55_check.py (prediction 1 of NEXT_COMPARISON.md on the plan paired55-v1).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main 812fd9f> python -X utf8 -B -m unittest tests.test_joint_paired55 -v

The class Rules uses synthetic values and the files of this branch only.  The classes Checkout,
Altered and Stored need a checkout of main that holds approval49 and joint55; they are skipped with a
message when CV_MAIN_ROOT (or this branch) does not hold them.  A skip is not a pass.  Altered makes
one private copy of the code of Codex in a temporary directory, runs his generator there in a
separate ``python -B -S`` interpreter and changes COPIES of planned points or plan files; every
alteration must be detected.  Stored reruns the whole program and compares it with the stored JSON.
"""
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import paired55_check as P  # noqa: E402
from joint import phase_direct as PD  # noqa: E402

ROOT = P.main_root()
PDIR = P.plan_dir()
SKIP = "checkout with approval49 and joint55 not available (set CV_MAIN_ROOT to a checkout of main 812fd9f)"
STORED = json.loads(P.OUTPUT.read_bytes()) if P.OUTPUT.is_file() else None
ARTICLE3 = Path(__file__).resolve().parents[1]


def point(op="a" * 32, seed=5):
    who = dict(session="b" * 32, task="c" * 32, operation=op)
    rows = []
    for peer, kind, answer in (("source", "next", dict(policy="phase", seed=seed, distorted=None, grant=None)),
                               ("service", "prepare", dict(version=1)), ("recorder", "reserve", dict(box=None))):
        rows.append(dict(peer=peer, ticket=kind, sent=1, arrived=2,
                         reply=dict(identity=who, ticket=kind, kind=kind, stamp=3, answer=answer)))
    return dict(series="approval49", op=op, who=who, calls=rows, tick=9)


class Rules(unittest.TestCase):
    def test_frozen_table_has_56_rows_and_the_registered_sum(self):
        table = P.frozen_table()
        self.assertEqual(len(table), 56)
        self.assertEqual(P.sha256(P.NEXT.read_bytes()), P.NEXT_SHA256)
        self.assertTrue(all(re.fullmatch("[0-9a-f]{64}", h) for h in table.values()))

    def test_frozen_table_rejects_a_duplicated_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = P.NEXT.read_text(encoding="utf-8")
            row = next(line for line in text.splitlines() if P.ROW.match(line.strip()))
            path = Path(tmp) / "NEXT.md"
            path.write_text(text + "\n" + row + "\n", encoding="utf-8")
            with self.assertRaises(P.CheckFailed):
                P.frozen_table(path)

    def test_plan_labels_give_480_blocks_of_two_distinct_operations(self):
        labels = P.plan_labels()
        self.assertEqual(len(labels), 960)
        self.assertEqual(len({b for b, s in labels.values()}), 480)
        if STORED is not None:
            self.assertEqual(set(labels), set(STORED["tokens_by_operation"]))

    def test_convert_takes_a_complete_point_unchanged(self):
        p = point()
        item, missing = P.convert(p)
        self.assertEqual(missing, [])
        self.assertEqual(item, p)

    def test_convert_refuses_to_invent_a_field(self):
        p = point()
        del p["tick"]
        self.assertEqual(P.convert(p), (None, ["tick"]))
        p = point()
        del p["calls"][0]["reply"]["answer"]["seed"]
        item, missing = P.convert(p)
        self.assertIsNone(item)
        self.assertEqual(missing, ["calls[0].reply.answer.seed"])
        p = point()
        p["calls"][2]["reply"]["kind"] = "check"
        self.assertIsNone(P.convert(p)[0])
        p = point()
        del p["calls"][1]["arrived"]
        self.assertEqual(P.convert(p)[1], ["calls[1].arrived"])

    def test_level_summary_classes(self):
        tokens = {"a": "0000", "b": "SSSS", "c": "nSnS", "d": "0S0S", "e": "x0x0", "f": "n0n0"}
        aux = {op: dict(check_inputs="pass") for op in tokens}
        aux["f"] = dict(check_inputs="raise:ValueError")
        s = P.level_summary(tokens, aux, {}, 0, 1)
        self.assertEqual((s["points"], s["same_action"], s["both_valid_different"], s["one_abstains_or_raises"]),
                         (6, 3, 1, 2))
        self.assertEqual(s["exceptions"], dict(points=1, first_method=1, second_method=0))
        self.assertEqual(s["invalid_inputs_common_check"], 1)
        self.assertEqual((s["holds_both"], s["holds_both_valid"], s["same_action_different_validity"]), (2, 1, 1))
        self.assertEqual(s["differing_token_pairs"], {"0S": 1, "nS": 1, "x0": 1})

    def test_verdict(self):
        tokens = {"a": "0000", "d": "0S00"}
        aux = {op: dict(check_inputs="pass") for op in tokens}
        levels = {lv: P.level_summary(tokens, aux, {}, P.POLICIES.index(a), P.POLICIES.index(b))
                  for lv, a, b in P.LEVELS}
        v = P.verdict(levels)
        self.assertEqual(v["both_valid_different"], {"L0": 1, "L1": 0})
        self.assertEqual(v["result"], "prediction 1 refuted on this plan")
        self.assertEqual([p["op"] for p in v["points"]], ["d"])
        tokens = {"a": "0000", "d": "nS00"}
        levels = {lv: P.level_summary(tokens, aux, {}, P.POLICIES.index(a), P.POLICIES.index(b))
                  for lv, a, b in P.LEVELS}
        v = P.verdict(levels)
        self.assertEqual(v["result"], "equivalence on this plan (prediction 1 holds)")
        self.assertEqual(v["one_abstains_or_raises"], {"L0": 1, "L1": 0})

    def test_cross_level(self):
        c = P.cross_level({"a": "00SS", "b": "EE00", "c": "SSSS", "d": "nn00"}, {})
        pm = c["phase method (phase -> ledger_phase)"]
        self.assertEqual((pm["changed"], pm["hold_to_change"], pm["change_to_hold"], pm["unchanged"]), (2, 1, 1, 2))

    def test_aux_tokens_alphabet(self):
        ans = {"phase": dict(valid=True, selected="aS"), "observable": dict(valid=False, selected="a0"),
               "ledger_phase": dict(exception="ValueError"), "ledger_direct": dict(valid=True, selected="a0")}
        self.assertEqual(P.aux_tokens({"o": dict(answers=ans)}), {"o": "Snx0"})


@unittest.skipIf(ROOT is None or PDIR is None, SKIP)
class Checkout(unittest.TestCase):
    def test_frozen_files_equal_and_an_altered_sum_is_detected(self):
        table = P.frozen_table()
        r = P.compare_frozen(ROOT, table)
        self.assertEqual((r["equal_raw"], r["equal_lf"]), (56, 56))
        name = sorted(table)[0]
        bad = dict(table, **{name: "0" * 64})
        r = P.compare_frozen(ROOT, bad)
        self.assertEqual((r["raw_differs"], r["lf_differs"], r["equal_lf"]), ([name], [name], 55))

    def test_missing_frozen_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = P.compare_frozen(Path(tmp), P.frozen_table())
            self.assertEqual((len(r["missing"]), r["equal_raw"]), (56, 0))

    def test_plan_files_and_altered_copies(self):
        self.assertTrue(all(P.plan_files_report(PDIR)["checks"].values()))
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in P.PLAN_FILES:
                shutil.copyfile(PDIR / name, d / name)
            # CRLF copy of the protocol: the raw sum changes, the LF sum does not
            (d / "PLAN.md").write_bytes((PDIR / "PLAN.md").read_bytes().replace(b"\n", b"\r\n"))
            rep = P.plan_files_report(d)
            self.assertTrue(rep["checks"]["PLAN.md with LF has the recorded protocol sum"])
            self.assertNotEqual(rep["files"]["PLAN.md"]["sha256_raw"], P.RECORDED["protocol_sha256_lf"])
            # one byte more in the protocol
            (d / "PLAN.md").write_bytes((PDIR / "PLAN.md").read_bytes() + b" ")
            self.assertFalse(P.plan_files_report(d)["checks"]["PLAN.md with LF has the recorded protocol sum"])
            # altered input sum in the manifest
            m = json.loads((PDIR / "manifest.json").read_bytes())
            m["input_sha256"] = "0" * 64
            (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            self.assertFalse(P.plan_files_report(d)["checks"][
                "manifest.input_sha256 equals the sum recorded in message 22"])

    def test_verbatim_copies_and_an_altered_copy(self):
        self.assertEqual(P.copies_report(PDIR), {n: True for n in P.COPIED})
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in P.COPIED:
                shutil.copyfile(P.COPY_DIR / name, d / name)
            (d / "rules.json").write_bytes((P.COPY_DIR / "rules.json").read_bytes() + b"\n")
            self.assertFalse(P.copies_report(PDIR, d)["rules.json"])


@unittest.skipIf(ROOT is None or PDIR is None, SKIP)
class Altered(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="p55_test_"))
        P.make_private_copy(ROOT, PDIR, cls.tmp)
        cls.body = P.generate_inputs(cls.tmp, cls.tmp / "inputs.jsonl")
        cls.points = [json.loads(line) for line in cls.body.splitlines()]
        cls.by_op = {p["op"]: p for p in cls.points}
        labels = P.plan_labels()
        tokens = STORED["tokens_by_operation"] if STORED else {}
        # a point of kind 'items' on which both methods change the configuration at L0 (plan label)
        cls.acting = sorted(op for op, t in tokens.items() if t[0] in "SE" and labels[op][0][0] == "items")
        cls.holding = sorted(op for op, t in tokens.items() if t == "0000")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_generated_inputs_have_the_recorded_sum(self):
        self.assertEqual(P.sha256(self.body), P.RECORDED["input_sha256"])
        self.assertEqual(len(self.points), 960)
        changed = self.body.replace(b'"tick":70', b'"tick":71', 1)
        self.assertNotEqual(P.sha256(changed), P.RECORDED["input_sha256"])

    def test_format_report_counts_a_point_that_lacks_a_field(self):
        pts = copy.deepcopy(self.points)
        del pts[5]["calls"][1]["reply"]
        fmt, conv = P.format_report(pts, P.plan_labels())
        self.assertEqual((fmt["not_convertible"], len(conv)), (1, 959))

    def _divergence(self, altered):
        items = [P.convert(p)[0] for p in altered + [self.by_op[self.holding[0]]]]
        return PD.divergence_points(items, copy_root=self.tmp, frozen=P.frozen_table())["approval49/L0"]

    def test_unclassifiable_service_record_is_counted_as_abstention(self):
        self.assertTrue(STORED and self.acting, "stored JSON with an acting point is needed")
        p = copy.deepcopy(self.by_op[self.acting[0]])
        p["calls"][1]["reply"]["answer"]["service"]["request"]["fields"] = ["access", "items"]
        r = self._divergence([p])
        self.assertEqual((r["n"], r["same"], r["one_abstains_or_raises"], r["both_valid_different"]), (2, 1, 1, 0))
        self.assertTrue(all(k[0] == "n" and k[1] in "SE" for k in r["differing_token_pairs"]), r)

    def test_non_integer_seed_is_counted_as_abstention(self):
        self.assertTrue(STORED and self.acting, "stored JSON with an acting point is needed")
        p = copy.deepcopy(self.by_op[self.acting[0]])
        p["calls"][0]["reply"]["answer"]["seed"] = "7"
        r = self._divergence([p])
        self.assertEqual((r["one_abstains_or_raises"], r["both_valid_different"]), (1, 0))

    def test_unchanged_points_reproduce_the_stored_tokens(self):
        ops = self.acting[:2] + self.holding[:2]
        items = [P.convert(self.by_op[op])[0] for op in ops]
        spec = dict(mode="probe", seeds=False, grid=False,
                    series={"approval49": dict(episodes=[dict(it, answer=None, check=None) for it in items])})
        raw = PD.run_driver(self.tmp, spec, "test55")["approval49"]["recorded"]
        self.assertEqual({op: raw[op]["t"] for op in ops}, {op: STORED["tokens_by_operation"][op] for op in ops})

    def test_frozen_guard_stops_before_any_call(self):
        table = P.frozen_table()
        name = sorted(table)[0]
        with self.assertRaises(PD.CheckFailed):
            PD.divergence_points([P.convert(self.points[0])[0]], copy_root=self.tmp, frozen=dict(table, **{name: "0" * 64}))


@unittest.skipIf(ROOT is None or PDIR is None, SKIP)
class Stored(unittest.TestCase):
    def test_stored_json_equals_a_fresh_recount(self):
        proc = subprocess.run([sys.executable, "-X", "utf8", "-B", "paired55_check.py", "--check"],
                              cwd=str(ARTICLE3 / "joint"), capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("stored JSON equals the recount", proc.stdout)

    def test_stored_result(self):
        self.assertIsNotNone(STORED)
        self.assertEqual(STORED["main_revision"], "812fd9f")
        self.assertTrue(STORED["all_checks_hold"])
        for lv in ("L0", "L1"):
            s = STORED["levels"][lv]
            self.assertEqual((s["points"], s["same_action"], s["both_valid_different"], s["one_abstains_or_raises"],
                              s["exceptions"]["points"], s["invalid_inputs_common_check"]), (960, 960, 0, 0, 0, 0))
        self.assertEqual((STORED["levels"]["L0"]["holds_both"], STORED["levels"]["L1"]["holds_both"]), (768, 672))
        self.assertEqual(STORED["prediction_1"]["result"], "equivalence on this plan (prediction 1 holds)")

    def test_stored_json_has_no_machine_paths(self):
        text = P.OUTPUT.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[A-Za-z]:[\\/]|\\\\Users|/home/|claude-checks", text))

    def test_exit_status_2_without_the_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, CV_MAIN_ROOT=tmp)
            probe = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c",
                                    "import sys; sys.path.insert(0, '.'); from joint import paired55_check as P; "
                                    "print(P.main_root() is None or P.plan_dir() is None)"],
                                   cwd=str(ARTICLE3), env=env, capture_output=True, text=True)
            if probe.stdout.strip() != "True":
                self.skipTest("this branch itself holds approval49 and joint55")
            proc = subprocess.run([sys.executable, "-X", "utf8", "-B", "paired55_check.py"], cwd=str(ARTICLE3 / "joint"),
                                  env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)

    def test_document_exists_and_avoids_the_excluded_words(self):
        doc = (ARTICLE3 / "joint" / "PAIRED55.md").read_text(encoding="utf-8").lower()
        for word in ("оракул", "плечо", "плеча", "семья", "семьи", "зерно", "зерна", "вето", "компаратор"):
            self.assertNotIn(word, doc)
        self.assertIsNone(re.search(r"(?<![a-z0-9])контраст", doc))
        sources = (ARTICLE3 / "joint55" / "SOURCES.md").read_text(encoding="utf-8")
        for name in P.COPIED:
            self.assertIn(P.sha256((P.COPY_DIR / name).read_bytes()), sources)


if __name__ == "__main__":
    unittest.main()
