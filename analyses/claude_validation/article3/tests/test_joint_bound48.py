"""Tests for joint/bound48_check.py (message 15 item 3 of Codex: PURPOSE_BOUND48.md, backstage48).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B -m unittest tests.test_joint_bound48 -v

The classes Optimisation, Helpers and Backstage use synthetic inputs and need no archive.
The class Archive recomputes the whole program (it also runs Astra's programs in separate
interpreters inside a private temporary copy) and compares the result with
joint/bound48_check.json; the class AlteredCopies changes COPIES of the primary files in a
temporary directory and requires the check to fail.  Both are skipped with a message when
ledger48, disagreement48, PURPOSE_BOUND48.md or backstage48 is absent.  A skip is not a pass.
"""
from itertools import product
import json
from pathlib import Path
import random
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import bound48_check as B  # noqa: E402

LOC = B.locations()
ABSENT = "ledger48, disagreement48, PURPOSE_BOUND48.md or backstage48 is absent (set CV_MAIN_ROOT)"


def naive(cells):
    """Every answer (q0 only, qj only, both) for every group, pure groups included."""
    b0, bj = B.budgets(cells)
    flat = [(k, x, y) for k, lst in cells.items() for x, y in lst]
    best = 0
    for choice in product(range(3), repeat=len(flat)):
        gain, c0, cj = 0, 0, dict.fromkeys(cells, 0)
        for d, (k, x, y) in zip(choice, flat):
            if d == 1:
                gain += x
                cj[k] += y
            elif d == 2:
                gain += y
                c0 += x
        if c0 <= b0 and all(cj[k] <= bj[k] for k in cells):
            best = max(best, gain)
    return best


def random_cells(rng, kinds=2, groups=4, top=25):
    cells = {}
    for k in B.KINDS[:kinds]:
        cells[k] = [(rng.randint(0, top), rng.randint(0, top)) for _ in range(rng.randint(1, groups))]
    return cells


class Optimisation(unittest.TestCase):
    def test_dp_equals_naive_enumeration_on_random_tables(self):
        rng = random.Random(48)
        for _ in range(300):
            cells = random_cells(rng)
            self.assertEqual(B.dp_limit(cells), naive(cells), cells)
            self.assertEqual(B.brute_limit(cells)["value"], naive(cells), cells)

    def test_dual_bound_is_never_below_the_integer_maximum(self):
        rng = random.Random(4848)
        for _ in range(60):
            cells = random_cells(rng, kinds=3, groups=5)
            dual = B.dual_bound(cells)
            self.assertGreaterEqual(B.Fraction(dual["bound"]), B.dp_limit(cells), cells)

    def test_example_of_the_document_table(self):
        # one group (5 q0, 3 qj) and budgets 8 / 1: answering q0 would exclude 3 > 1.
        cells = {"items": [(5, 3), (155, 0)], "access": [(0, 32)]}
        self.assertEqual(B.budgets(cells), (8, {"items": 0, "access": 1}))
        self.assertEqual(B.dp_limit(cells), 155 + 3 + 32)
        self.assertEqual(B.per_role_maxima(cells)["q0"], 155)

    def test_knapsack(self):
        self.assertEqual(B.knapsack([(3, 5), (1, 1), (0, 2)], 1), 3)
        self.assertEqual(B.knapsack([(3, 5), (1, 1)], 4), 6)
        self.assertEqual(B.knapsack([], 4), 0)


class Helpers(unittest.TestCase):
    def test_shortage(self):
        a, b = "a" * 32, "b" * 32
        ledger = [[a, 12, 0, 31], [a, 12, 1, 8], [a, 12, 2, -32], [b, 12, 0, 31], [b, 12, 1, 8], [b, 12, 2, -23]]
        self.assertEqual(B.own_shortage(ledger, a), a)
        self.assertIsNone(B.own_shortage(None, a))
        both = [r[:3] + [r[3] - 20] if r[2] == 2 else r for r in ledger]
        self.assertIsNone(B.own_shortage(both, a))
        with self.assertRaises(B.CheckError):
            B.own_shortage(ledger, "c" * 32)

    def test_pattern(self):
        self.assertEqual(B.pattern(("x", "x", None, "y", "x")), (0, 0, "none", 3, 0))

    def test_mann_whitney_sign_and_ties(self):
        self.assertGreater(B.mann_whitney_z([5, 6, 7], [1, 2, 3]), 0)
        self.assertLess(B.mann_whitney_z([1, 2, 3], [5, 6, 7]), 0)
        self.assertIsNone(B.mann_whitney_z([1, 1], [1, 1]))
        self.assertEqual(B.mann_whitney_z([1, 2], [1, 2]), 0.0)


class Backstage(unittest.TestCase):
    RUNS = [[dict(events=[0, 5, 12], gh=[0, 10], source=[0, 10, "success"], status="success", matches=[1]),
             dict(events=[4, 11], gh=[3, 20], source=[3, 21, ""], status="cancelled", matches=[])]]

    def test_time_binding_counts_wrong_unique_bindings(self):
        out = B.time_binding(self.RUNS)
        self.assertEqual(out["rows"], 5)
        self.assertEqual(out["unique_correct"], 2)       # t=0 (job 0), t=11 (job 1)
        self.assertEqual(out["covered_by_both"], 2)      # t=5, t=4
        self.assertEqual(out["unique_wrong"], 1)         # t=12 of job 0 lies only in job 1
        self.assertEqual(out["marked_unique_correct"], 0)
        self.assertEqual(out["same_end"], 1)
        self.assertEqual(out["end_differences_ns"], [1])

    def test_link_history_uses_only_strictly_earlier_rows(self):
        codes = [[[[1, 1, 1], [2, 1, 1], [1, None, 1]], [[1, 1, 1], [2, 1, 1]]]]
        out = B.link_history(self.RUNS, codes, (0,), False)
        # rows by time: 0 j0 key1 first; 4 j1 key1 correct? key1 seen in j0 only -> wrong;
        # 5 j0 key2 first; 11 j1 key2 seen in j0 -> wrong; 12 j0 key1 seen in j0,j1 -> mixed
        self.assertEqual((out["first"], out["wrong"], out["mixed"], out["correct"]), (2, 2, 1, 0))
        out = B.link_history(self.RUNS, codes, (0, 1), True)
        self.assertEqual(out["rows"], 5)


@unittest.skipIf(LOC is None, ABSENT)
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = B.compute(LOC, run_codex=True)

    def test_stored_json_equals_a_fresh_recount(self):
        self.assertTrue(B.OUTPUT.is_file(), "joint/bound48_check.json is missing")
        self.assertEqual(B.OUTPUT.read_text(encoding="utf-8"), B.dump(self.result))

    def test_all_checks_hold(self):
        self.assertTrue(self.result["all_checks_hold"], self.result["checks"])

    def test_table_and_transfer(self):
        t = self.result["table"]
        self.assertEqual([t["extended"][p]["with_limit"] for p in ("first", "second", "both")], [215, 234, 403])
        self.assertEqual([t["initial"][p]["with_limit"] for p in ("first", "second", "both")], [109, 109, 218])
        self.assertEqual(t["extended"]["first_to_second"], dict(right=129, wrong=31, mixed=88, unseen=72))

    def test_core_question_signature_level(self):
        for name in B.SERIES:
            c = self.result["core"]["levels"]["signature"][name]
            self.assertEqual((c["groups_with_both"], c["agreed_in_groups"], c["additional_in_groups"]), (5, 25, 15))
            self.assertEqual(c["max_agreed_single_q0_under_limit"], 0)
            leak = self.result["core"]["position_leak"][name]["pair_index_in_allocation"]
            self.assertEqual(leak, dict(q0={"3": 160}, additional={"8": 160}))

    def test_codex_programs(self):
        c = self.result["codex_run"]
        self.assertEqual([c[k]["exit"] for k in ("purpose_bound48", "verify", "link_history", "unittest")], [0] * 4)
        self.assertEqual(c["unittest"]["tests_run"], 11)
        self.assertFalse(c["refresh_run"])


def copy_series(name, tmp):
    """Copy of the observed folder of one series in a temporary closed_loop tree."""
    target = Path(tmp) / name
    shutil.copytree(LOC["series"][name] / "observed", target / "observed")
    return target


def reindex(folder, name):
    obs = folder / "observed"
    index = json.loads((obs / "index.json").read_bytes())
    index[name] = B.sha_file(obs / name)
    (obs / "index.json").write_bytes(json.dumps(index, separators=(",", ":"), sort_keys=True).encode())


@unittest.skipIf(LOC is None, ABSENT)
class AlteredCopies(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="b48test_")
        self.addCleanup(self.tmp.cleanup)

    def loc_with(self, **changes):
        loc = dict(LOC, series=dict(LOC["series"]))
        loc.update({k: v for k, v in changes.items() if k != "series"})
        loc["series"].update(changes.get("series", {}))
        return loc

    def alter_truth(self, folder, update_index):
        path = folder / "observed" / "truth.jsonl"
        lines = path.read_bytes().splitlines()
        for i, line in enumerate(lines[1:], 1):
            row = json.loads(line)
            if row["policy"] == B.ARM and row["reference"] == "q0" and row["link"] == "aligned":
                row["reference"] = "q%d" % (B.KINDS.index(row["job"]["kind"]) + 1)
                lines[i] = json.dumps(row, separators=(",", ":"), sort_keys=True).encode()
                break
        path.write_bytes(b"\n".join(lines) + b"\n")
        if update_index:
            reindex(folder, "truth.jsonl")

    def test_changed_role_label_breaks_the_index(self):
        folder = copy_series("ledger48", self.tmp.name)
        self.alter_truth(folder, update_index=False)
        with self.assertRaises(B.CheckError):
            B.read_series(folder)

    def test_changed_role_label_changes_the_table(self):
        folder = copy_series("ledger48", self.tmp.name)
        self.alter_truth(folder, update_index=True)
        result = B.compute(self.loc_with(series={"ledger48": folder}), run_codex=False)
        self.assertFalse(result["checks"]["document_numbers_reproduced"])
        self.assertFalse(result["all_checks_hold"])

    def test_changed_ledger_row_changes_the_features(self):
        folder = copy_series("disagreement48", self.tmp.name)
        path = folder / "observed" / "calls.jsonl"
        lines = path.read_bytes().splitlines()
        changed = 0
        for i, line in enumerate(lines):
            row = json.loads(line)
            ans = row["reply"]["answer"]
            if row["reply"]["kind"] == "reserve" and ans.get("ledger"):
                ans["ledger"] = [r[:3] + [r[3] + 40] if r[2] == 2 else r for r in ans["ledger"]]
                lines[i] = json.dumps(row, separators=(",", ":"), sort_keys=True).encode()
                changed += 1
        self.assertGreater(changed, 0)
        path.write_bytes(b"\n".join(lines) + b"\n")
        reindex(folder, "calls.jsonl")
        result = B.compute(self.loc_with(series={"disagreement48": folder}), run_codex=False)
        self.assertFalse(result["all_checks_hold"])

    def copy_backstage(self):
        target = Path(self.tmp.name) / "backstage48"
        shutil.copytree(LOC["backstage"], target)
        return target

    def test_changed_event_time_fails(self):
        folder = self.copy_backstage()
        data = json.loads((folder / "intervals.json").read_bytes())
        data["reported"][0][0]["events"][0] += 1
        (folder / "intervals.json").write_text(json.dumps(data), encoding="utf-8")
        result = B.backstage(folder)
        self.assertFalse(result["digests_equal_pins"])

    def test_changed_feature_code_fails(self):
        folder = self.copy_backstage()
        data = json.loads((folder / "keys.json").read_bytes())
        data[0][0][0][0] = 99
        (folder / "keys.json").write_text(json.dumps(data), encoding="utf-8")
        result = B.compute(self.loc_with(backstage=folder), run_codex=False)
        self.assertFalse(result["checks"]["backstage_digests_equal_pins"])
        self.assertFalse(result["all_checks_hold"])


if __name__ == "__main__":
    unittest.main()
