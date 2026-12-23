"""Tests for joint/disagreement48_check.py (message 15, item 1; series closed_loop/disagreement48).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B -m unittest tests.test_joint_disagreement48 -v

The classes Rules and Document use synthetic inputs and the stored files of this branch only.
The classes Archive and Altered need the series; they are skipped with a message when
CV_MAIN_ROOT (or this branch) has no closed_loop/disagreement48.  A skip is not a pass.
Altered builds COPIES of the series in a temporary directory, changes one input and checks
that the recount fails; the checkout is never written.
"""
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import disagreement48_check as D  # noqa: E402

SERIES = D.series_dir()
PROGRAM = Path(D.__file__).resolve()
DOCUMENT = PROGRAM.parent / "DISAGREEMENT48.md"
SKIP = "series closed_loop/disagreement48 is absent (set CV_MAIN_ROOT to a checkout of main c10df67)"
# Whole words only ("ответов" contains the letters of a banned word).
BANNED = re.compile(r"\b(оракул\w*|плеч(о|а|у|ом|е|и)|семь(я|и|е|ей|ям|ями|ях)|зерн(о|а|у|ом|е)|вето"
                    r"|контраст\w*|компаратор\w*)\b", re.IGNORECASE)


def ledger(a, b, threshold=10, base=20, inbound=1, debit_a=14, debit_b=9):
    return [[box, threshold, j, x] for box, debit in ((a, debit_a), (b, debit_b))
            for j, x in enumerate((base, inbound, -debit))]


def task(**kw):
    t = dict(grant=None, target="t", reserve_box="t", distorted=None, ledger=None, fields=["access"],
             history=[["use", "e", 200], ["advertise", "s", 200]], stored_secondary=False, mechanism="q2",
             applied="a0", lookups=[["s"]] * 4, work_status=[200] * 4, work_total=[1] * 4)
    t.update(kw)
    return t


class Rules(unittest.TestCase):
    def test_shortage(self):
        self.assertEqual(D.shortage(ledger("x", "y"), "y"), "x")          # x: 21-14=7 < 10
        self.assertIsNone(D.shortage(ledger("x", "y", debit_a=9), "y"))   # nobody short
        self.assertEqual(D.shortage(ledger("x", "y", debit_b=0), "y"), "invalid")   # third movement 0
        self.assertEqual(D.shortage(ledger("x", "y")[:-1], "y"), "invalid")
        self.assertEqual(D.shortage(ledger("x", "y"), "z"), "invalid")

    def test_three_semantics_on_a_contradiction(self):
        # Assignment points elsewhere, the statement says the target itself is short.
        t = task(grant="o", ledger=ledger("t", "o"))
        self.assertEqual(D.effective(t, "assignment_only"), ("o", None))
        self.assertEqual(D.effective(t, "ledger_priority"), ("t", "needed"))
        self.assertEqual(D.effective(t, "contradiction_check"), (None, "disagreement"))
        # Agreement: both say elsewhere; check equals priority.
        t = task(grant="o", ledger=ledger("o", "t"))
        self.assertEqual(D.effective(t, "contradiction_check"), D.effective(t, "ledger_priority"))
        self.assertEqual(D.effective(t, "ledger_priority"), ("o", "elsewhere"))
        # No statement: fall back to the assignment; no assignment: priority of the statement.
        self.assertEqual(D.effective(task(grant="o"), "contradiction_check"), ("o", "fallback"))
        self.assertEqual(D.effective(task(ledger=ledger("o", "t")), "contradiction_check"), ("o", "elsewhere"))
        # Reserve conflict (distorted box).
        self.assertEqual(D.effective(task(grant="o", ledger=ledger("o", "t"), distorted="d"), "ledger_priority"),
                         (None, "conflict"))

    def test_direct_rule_and_phase_set(self):
        t = task()
        self.assertEqual(D.direct_rule(t, None), "a0")
        self.assertEqual(D.direct_rule(t, "t"), "a0")
        self.assertEqual(D.direct_rule(t, "o"), "aS")                     # advertised coordinate s
        self.assertEqual(D.direct_rule(task(stored_secondary=True), "o"), "aE")   # used coordinate e
        self.assertEqual(D.direct_rule(task(fields=["channel"]), "o"), "a0")
        self.assertEqual(D.phase_set(t, "t"), ["q0"])
        self.assertEqual(D.phase_set(t, "o"), ["q2"])
        self.assertEqual(D.phase_set(t, None), ["q0", "q2"])

    def test_check_tick_classes(self):
        self.assertEqual(D.check_tick_class(task(distorted="d")), "reserve_conflict")
        self.assertEqual(D.check_tick_class(task(grant="o")), "no_statement")
        self.assertEqual(D.check_tick_class(task(ledger=ledger("o", "t"))), "no_assignment")
        self.assertEqual(D.check_tick_class(task(grant="o", ledger=ledger("o", "t"))), "sources_agree")
        self.assertEqual(D.check_tick_class(task(grant="o", ledger=ledger("t", "o"))), "sources_disagree")

    def test_model_of_the_client(self):
        missed = task(applied="aE", lookups=[["s"]] * 4)
        self.assertEqual(D.model_ticks(missed, 4), [0, 0, 1, 2])
        self.assertEqual(D.model_ticks(missed, 5)[-1], 3)
        self.assertEqual(D.model_ticks(task(applied="aE", lookups=[["e", "s"]] * 4), 4), [1, 2, 3, 3])
        self.assertEqual(D.model_ticks(task(), 4), [1, 2, 3, 3])

    def test_background_norm_boundary(self):
        self.assertTrue(D.norm_kept(task(work_total=[D.NORM_NS] * 4)))
        self.assertFalse(D.norm_kept(task(work_total=[1, 1, 1, D.NORM_NS + 1])))
        self.assertFalse(D.norm_kept(task(work_status=[200, 410, 200, 200])))

    def test_exact_generator_probability(self):
        data = dict(allocation=[dict(link="aligned")] * 3 + [dict(link="missing")],
                    initial=dict(third_movement_not_negative=0, third_movements=24,
                                 visible_third_movements_not_negative=0, groups_with_non_negative_third_movement=[]),
                    tasks={})
        g = D.stock_generator(data)
        self.assertEqual((g["combinations_threshold_base_inbound_r2"], g["failing_combinations"]), (17850, 15))
        self.assertEqual(g["per_group"], [1, 1190])
        self.assertEqual((g["failing_with_first_debit"], g["inventory_boundary_violations"]), (0, 0))
        self.assertEqual(g["visible_groups_per_run"], 120)
        self.assertAlmostEqual(g["computed_per_test_run"], 1 - (1189 / 1190) ** 120, places=12)


class Document(unittest.TestCase):
    def test_files_are_lf_utf8_without_machine_paths(self):
        for path in (PROGRAM, PROGRAM.with_suffix(".json"), DOCUMENT, Path(__file__)):
            if not path.is_file():
                self.fail("missing " + path.name)
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, path.name)
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), path.name)
            text = raw.decode("utf-8")
            for marker in ("F:/", "F:\\", "C:/", "C:\\", "claude-checks", "Users/"):
                if path != Path(__file__):
                    self.assertNotIn(marker, text, path.name + " " + marker)

    def test_banned_words(self):
        text = DOCUMENT.read_text("utf-8")
        self.assertEqual([m.group(0) for m in BANNED.finditer(text)], [])
        self.assertIsNotNone(BANNED.search("одно вето"))
        self.assertIsNone(BANNED.search("ответов семь семи"))

    def test_document_quotes_the_stored_numbers(self):
        stored = json.loads(PROGRAM.with_suffix(".json").read_bytes())
        text = DOCUMENT.read_text("utf-8")
        codex = stored.get("codex_commands")
        if codex:
            self.assertIn("%d из %d" % (codex["command_1"]["failed_runs"], codex["command_1"]["runs"]), text)
        self.assertIn("1/1190", text)
        self.assertIn("main_revision", json.dumps(stored))


class Program(unittest.TestCase):
    def test_exit_2_without_the_series(self):
        env = dict(os.environ)
        env.pop("CV_MAIN_ROOT", None)
        with tempfile.TemporaryDirectory() as tmp:
            env["CV_MAIN_ROOT"] = tmp
            done = subprocess.run([sys.executable, "-X", "utf8", "-B", str(PROGRAM)], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        fallback = (D.paths.REPO_ROOT / D.SERIES_REL).is_dir()
        if fallback:
            self.skipTest("this branch itself contains the series; exit 2 cannot be produced")
        self.assertEqual(done.returncode, 2)
        self.assertNotIn(b"Traceback", done.stderr)


@unittest.skipIf(SERIES is None, SKIP)
class Archive(unittest.TestCase):
    def test_check_mode_recount_equals_stored_json(self):
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", str(PROGRAM), "--check"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(PROGRAM.parent))
        self.assertEqual(done.returncode, 0, done.stdout.decode() + done.stderr.decode())

    def test_stored_numbers(self):
        s = json.loads(PROGRAM.with_suffix(".json").read_bytes())
        self.assertEqual(s["main_revision"], "c10df67")
        self.assertTrue(s["all_checks_hold"])
        pm = s["per_mode"]
        self.assertEqual([pm[m]["changes"][0] for m in D.ARMS], [0, 100, 100, 68, 68])
        self.assertEqual([pm[m]["extra_goal_not_reached"] for m in D.ARMS], [[0, 160], [29, 160], [29, 160],
                                                                             [22, 160], [22, 160]])
        self.assertEqual([pm[m]["regular_failed"][0] for m in D.ARMS], [0, 14, 14, 5, 5])
        self.assertEqual([pm[m]["pair_success_message16"][0] for m in D.ARMS], [0, 26, 26, 22, 22])
        c = s["comparison"]["phase>ledger_phase"]
        self.assertEqual(c["changed_actions"], [32, 20, 12])
        self.assertEqual(c["changed_outcomes"], [16, 9, 7])
        self.assertEqual(c["success"]["only_priority"], 4)
        self.assertEqual(s["profiles"]["incomplete_profiles"], {"refused,renewed,delivered,delivered|0-0-1-2": 140})
        self.assertEqual(s["stock_generator"]["series_groups_with_non_negative_third_movement"][0]["link"], "missing")


def mirror(tmp: Path) -> Path:
    """Copy of the series and of every file the program reads, under the same relative paths."""
    repo = SERIES.parents[3]
    chain, closed = SERIES.parents[1], SERIES.parent
    files = [p for p in (SERIES / "observed").iterdir() if p.is_file()]
    files += [SERIES / n for n in ("README.md", "PLAN.md", "run.py", "receiver_check.py", "compare.py")]
    files += [closed / "ledger48" / n for n in ("stock.py", "layout.py", "observer.py", "test_observer.py")]
    files += [closed / "reservation" / n for n in ("client.py", "sink.py", "run.py", "monitor.py")]
    files += [closed / "operation_control.py", closed / "fixture.py", chain / "PURPOSE_BOUND48.md"]
    public = json.loads((SERIES / "observed" / "public.json").read_bytes())
    files += [D.pinned_path(k, chain, repo) for k in public["code"]]
    for p in files:
        target = tmp / p.resolve().relative_to(repo.resolve())
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, target)
    return tmp / SERIES.resolve().relative_to(repo.resolve())


def rewrite_jsonl(path: Path, change):
    rows = [json.loads(x) for x in path.read_bytes().splitlines()]
    change(rows)
    path.write_bytes(b"".join(D.encode(r) for r in rows))


@unittest.skipIf(SERIES is None, SKIP)
class Altered(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.series = mirror(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def test_unaltered_copy_holds(self):
        self.assertTrue(D.compute(folder=self.series)["all_checks_hold"])

    def test_changed_payload_fails(self):
        db = sqlite3.connect(self.series / "observed" / "recipient.sqlite")
        try:
            with db:
                box, slot, payload = db.execute("SELECT box,slot,payload FROM receipts LIMIT 1").fetchone()
                db.execute("UPDATE receipts SET payload=? WHERE box=? AND slot=?",
                           (bytes(payload).replace(b'"status":200', b'"status":201', 1), box, slot))
        finally:
            db.close()
        checks = D.compute(folder=self.series)["checks"]
        self.assertFalse(checks["files_match_index"])
        self.assertFalse(checks["payload_equals_service_and_forwarded_rows"])

    def test_changed_applied_action_fails(self):
        def change(rows):
            for r in rows:
                if r["kind"] == "apply" and r["answer"]["applied"] == "a0":
                    r["answer"]["applied"] = "aE"
                    return
        rewrite_jsonl(self.series / "observed" / "service.jsonl", change)
        result = D.compute(folder=self.series)
        self.assertFalse(result["checks"]["files_match_index"])
        self.assertFalse(result["checks"]["node_journals_equal_calls"])
        self.assertFalse(result["all_checks_hold"])

    def test_swapped_operation_fails(self):
        def change(rows):
            accepts = [r for r in rows[1:] if r["kind"] == "accept"]
            a, b = accepts[0]["identity"], accepts[1]["identity"]
            accepts[0]["identity"], accepts[1]["identity"] = b, a
        rewrite_jsonl(self.series / "observed" / "recorder.jsonl", change)
        with self.assertRaises(D.CheckError):
            D.compute(folder=self.series)

    def test_program_exit_1_on_altered_copy(self):
        def change(rows):
            rows[1]["answer"]["policy"] = "static" if rows[1]["answer"]["policy"] != "static" else "phase"
        rewrite_jsonl(self.series / "observed" / "source.jsonl", change)
        env = dict(os.environ, CV_MAIN_ROOT=str(self.root))
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", str(PROGRAM)], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(done.returncode, 1, done.stderr.decode()[-500:])
        self.assertNotIn(b"Traceback", done.stderr)


if __name__ == "__main__":
    unittest.main()
