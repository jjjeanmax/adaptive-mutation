"""stand/final74: variant 1 applied to every prefix separately and the order inside a block (Codex message 74).

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_final74 -v

Only stored records are recounted: no processes, no network.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
FINAL73 = STAND / "final73"
FINAL74 = STAND / "final74"
for p in (STAND, FINAL73, FINAL74, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import evaluate_v36 as V  # noqa: E402
import final73 as F  # noqa: E402
import prefix74 as P  # noqa: E402
import inner74 as I  # noqa: E402

BIND = "controls_v37_run/binding-3500"
STAG = "controls_v36_run/staggered-3500"
UNDET = "controls_v37_run/undetermined-3500"
FAULTY = ("F8", "G8", "F9", "G9")
CLEAN = ("R8", "S8", "R9", "S9")
# the frozen programs (stand/README.md, sec. 0.18.2) and the files of final73 as committed at 0b0ed89
FROZEN = {"evaluate_v3.py": "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b",
          "evaluate_v35.py": "a03492ca817c56baf11f8f43e8ea57960b08aa860f00c795bd58c74f7f9132b1",
          "evaluate_v36.py": "28ea014ba8f1461782b21b6d0ae5439ce97badd9a77f68ba097db737e3e423b6",
          "evaluate_v37.py": "44669d696dbe2a84233f0ca81a69dea02025e379f225805221ea0fefef0bad7b",
          "reference_v37.py": "906a0c2845d649b9cd361c9c4a9b8d805efaad43f5d99f90307f788ad6089888",
          "run_controls_v37.py": "e6ff46b195163208ac041e23d499db98c25213078f22ff0d68d2c037ec8f1366",
          "final73/final73.py": "baa15ed092dade0daba7ae43f581204e58e2596174b1cec9dc54055227670dac",
          "final73/primary73.py": "838e8e240fd3c2e85344054df13f7a371ae6a054663ce5c1821e3df17bff96e1",
          "final73/FINAL73.md": "a4624e318bcbbcd9ea3edeeaf75bcd32fafbfdd18dc94219904a2b7b30b5f498",
          "final73/out/controls_run_v32__controls-3500.json": "93192f1a5f2ad9ea54b01dc0d034ab65cb7c063966a91f10b50e755761e2246e",
          "final73/out/controls_run_v33__controls-3500.json": "653a1f807d845dca72b23172d04248d732c7981d96b92381aeaf47bed56469b1",
          "final73/out/controls_run_v34__controls-3500.json": "653faaa17356e218a3efe10f98fe8c9a169d1f1ce2f4148938bec9bfdaf3918d",
          "final73/out/controls_run_v34__interrupt-3500.json": "cd110007882d251da01198da3c65e3bf2c1b74f5e2b5606f83ef71eb725ab80c",
          "final73/out/controls_run_v34__tamper__a.json": "3f2490ed47739a1c91e6844965cd9864c4f18575c3230ca3586451efd5e77bea",
          "final73/out/controls_run_v34__tamper__b.json": "54afd2a9f6d87934d55f07a4a8ce44f45fd07e8472563ddd21be4fb02034096d",
          "final73/out/controls_run_v34__tamper__c1.json": "0c394765ae349b6e8db08d1888b6a728d0132ede699bf14e164ca48f26dc9e60",
          "final73/out/controls_run_v34__tamper__c2.json": "15433eab50810d325d4115b3fd518c975504daf813ee9af7b0c2607662ed1a7f",
          "final73/out/controls_run_v34__tamper__d.json": "365878f06e4a53af8d4466b9bc8cc1215b10c3f6f254c91b7dc3dd284b25e263",
          "final73/out/controls_run_v35__controls-3500.json": "59310b9da9e7fa7c86892af909aba38f6eb053c38d0709c43f681083a84793c9",
          "final73/out/controls_run_v3__controls-3500.json": "e641edae46d5f3fdde49d6de4752d8ccc9e3f28243fa7fd50ac1de17580ca4e8",
          "final73/out/controls_run_v3__sends-3500.json": "3a490874986e644cdfa419fcb298cdf38ff1c06c7463bdd68a3a9953b3f4f56c",
          "final73/out/controls_run_v3__tamper__a.json": "c317e6034a3850bdc18a40420ded758a352b46f4c263df6e394597a9f7cfd1be",
          "final73/out/controls_run_v3__tamper__b.json": "82f0e8692988b1689c656dcb61722157dbda057c0239c882301666bda2000430",
          "final73/out/controls_run_v3__tamper__c1.json": "3e508e281685a9dd09f738fd0531928712e7746d50b3e7f954f4185d87b1a4aa",
          "final73/out/controls_run_v3__tamper__c2.json": "b746ed5c0441f9aaff848be8c808a729fac69f01e8470afb45aaf78efbf793e0",
          "final73/out/controls_run_v3__tamper__d.json": "b7aff2e962df9c92de776d28da03b0cff136ae78efc68b20305f90bf3cf5cd3f",
          "final73/out/controls_run_v3__wire56-3300.json": "97e7b7df4447a05451ab9ea3447ed862438bca87f76d358ef91ef5a95ab9e6fb",
          "final73/out/controls_v36_run__controls-3500.json": "3c888615073671afae9899f6ea9db063016e2262df6caf71218fe20562305443",
          "final73/out/controls_v36_run__staggered-3500.json": "a717134d66e4cf67d950ab8a70c8e224ef4031f152dd331b7a5b07e65813a6d6",
          "final73/out/controls_v37_run__binding-3500.json": "13a2e1e3493aa437ac7711c0c643341ca3f3cf3c3d644b5ca19a4c3c5df8c6b4",
          "final73/out/controls_v37_run__undetermined-3500.json": "b84cae7400593fbe7108e5c724ac0be6c8995d2399f1f174ca1911a794d751f7",
          "final73/out/copy_S4_staggered.json": "0929f7332a6be97c90ff18cbf83501fad95782aecf143cb121d22e8f5368339d",
          "final73/out/primary73.json": "478956c8fe81a8ebdeac536f420c1af271bf5f251ea125454a996d1e2d4d92d7"}
# runs recomputed by the tests (the others are recomputed by prefix74.py --check and inner74.py --check)
INNER_SUBSET = (BIND, F.S4_NAME, UNDET, "controls_run_v34/tamper/b", "controls_run_v35/controls-3500")
PREFIX_SUBSET = (BIND, F.S4_NAME, UNDET, "controls_run_v34/tamper/d", "controls_run_v34/interrupt-3500")

RUNS, PREFIX, INNER = [], {}, {}


def runs():
    if not RUNS:
        RUNS.extend(F.all_runs())
    return RUNS


def run_named(name):
    return next(r for r in runs() if r.name == name)


def prefix_result(name):
    """prefix74 result of one run, computed once per test process."""
    if name not in PREFIX:
        PREFIX[name] = P.result_of(run_named(name), runs())
    return PREFIX[name]


def inner_result(name):
    if name not in INNER:
        INNER[name] = I.evaluate_run(run_named(name))
    return INNER[name]


def stored(kind, name):
    run = run_named(name)
    f = P.file_of(run) if kind == "prefix" else I.file_of(run)
    return json.loads(f.read_text(encoding="utf-8"))


def by_ctl(res):
    return {b["control"]: b for b in res["blocks"]}


class Frozen74(unittest.TestCase):
    def test_frozen_programs_and_final73_unchanged(self):
        for name, want in FROZEN.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((STAND / name).read_bytes()).hexdigest(), want)
        self.assertEqual(len([p for p in (FINAL73 / "out").glob("*.json")]), 24)

    def test_substitutions_counted_and_refused_otherwise(self):
        text = (STAND / "evaluate_v3.py").read_text(encoding="utf-8")
        for old, new, count in V.SUBSTITUTIONS + F.SUBST73:
            text = text.replace(old, new)
        for old, _, count in (P.S5, P.S4):
            self.assertEqual(text.count(old), count)
        self.assertEqual(P.S5[2], 1)
        self.assertEqual(P.S4[2], 1)
        # s4: the same call of _overlap once before the side loop and once at its place, each under the hook
        self.assertEqual(P.S4[1].count("ov = _overlap("), 2)
        self.assertEqual(P.S4[1].count("_F74.overlap_first"), 2)
        for sub in (P.S5, P.S4):
            bad = (sub[0], sub[1], 2)
            with self.subTest(sub=sub[0][:40]):
                with self.assertRaises(V.Refused):
                    P.load(V, (bad,), P.Hooks74())
        self.assertEqual([c for _, _, c in V.SUBSTITUTIONS], [8, 1, 1])
        self.assertIsNot(P.MP36, V.M)
        self.assertIsNot(I.MI36, V.M)
        self.assertFalse(hasattr(V.M, "_F74"))
        self.assertIs(P.MP36._F74, P.H)
        self.assertIs(I.MI36._F74, I.HI)

    def test_hooks_default_is_the_frozen_behaviour(self):
        """With no set and the overlap at its place, the modules of 74 give the frozen prefix rows and outcomes."""
        run = run_named(BIND)
        j = P.journals_of(run)
        rows, caps, applied = P.prefix_pass(P.MP36, j, {}, "identity")
        frozen = V.M.prefix_outcomes(json.loads(json.dumps(j)))
        self.assertEqual(P.canon(sorted(rows.values(), key=lambda x: x["block"])),
                         P.canon(sorted(frozen["blocks"], key=lambda x: x["block"])))
        self.assertTrue(all(a == [] for _, a in applied))
        self.assertEqual(len(caps), 8)


class Prefix74(unittest.TestCase):
    def test_pass1_reproduces_every_base_row(self):
        tot = {"rows": 0, "frozen": 0, "stored": 0, "stored_rows": 0, "files": 0, "core": 0, "full": 0}
        for run in runs():
            d = stored("prefix", run.name)
            p = d["pass1_reproduction"]
            tot["rows"] += p["rows"]
            tot["frozen"] += p["equal_frozen"]
            tot["stored"] += p["equal_stored"]
            tot["stored_rows"] += p["stored_rows"]
            tot["files"] += p["block_files"]
            tot["core"] += p["core_equal_issued"]
            tot["full"] += p["full_equal_issued"]
        self.assertEqual(tot, {"rows": 149, "frozen": 149, "stored": 139, "stored_rows": 139, "files": 81, "core": 59,
                               "full": 5})
        d = prefix_result(BIND)
        self.assertEqual(d["pass1_reproduction"]["equal_frozen"], 8)
        self.assertEqual(d["pass1_reproduction"]["equal_stored"], 8)

    def test_fixpoint_of_each_prefix_uses_only_its_own_set(self):
        for run in runs():
            d = stored("prefix", run.name)
            self.assertIs(d["own_sets_only"], True, run.name)
            for o, v in d["orders"].items():
                self.assertTrue(v["own_sets_only"] and v["whole_archive_own_sets_only"], (run.name, o))
            for x in d["blocks"]:
                if x["stored_segments"] is not None:
                    self.assertTrue(x["stored_segments"]["own_sets_only"], (run.name, x["control"]))
        d = prefix_result(BIND)
        self.assertTrue(d["own_sets_only"])
        b = by_ctl(d)
        # the set given to a prefix in pass 2 is the set that prefix found in pass 1
        for ctl, row in b.items():
            self.assertEqual(row["variant1"]["pretaint"], row["old_rule"]["prefix_tainted"])
        self.assertEqual(b["R9"]["variant1"]["pretaint"], sorted(
            b["F8"]["variant1"]["pretaint"] + [c for c in b["G8"]["variant1"]["pretaint"]
                                               if c not in b["F8"]["variant1"]["pretaint"]]))

    def test_a_set_never_leaks_into_another_prefix_nor_from_the_final_evaluation(self):
        run = run_named(BIND)
        j = P.journals_of(run)
        rows1, caps1, _ = P.prefix_pass(P.MP36, j, {}, "identity")
        ctl = {x["block"]: x["control"] for x in rows1.values()}
        f8 = next(b for b, c in ctl.items() if c == "F8")
        g8 = next(b for b, c in ctl.items() if c == "G8")
        # the set of F8 given to F8 only: G8 (whose own set contains it too) keeps its old row
        rows, caps, applied = P.prefix_pass(P.MP36, j, {f8: caps1[f8]["tainted"]}, "identity")
        self.assertEqual(rows[f8]["pair_outcome_prefix"], "unknown")
        self.assertEqual(P.canon(rows[g8]), P.canon(rows1[g8]))
        self.assertEqual([(b, a) for b, a in applied if a], [(f8, caps1[f8]["tainted"])])
        # a final-evaluation set (kind service/block) never reaches a prefix recount
        P.H.reset(pretaint={"service/block": sorted({c for x in caps1.values() for c in x["tainted"] or []})})
        try:
            out = P.MP36.prefix_outcomes(json.loads(json.dumps(j)))
        finally:
            P.H.reset()
        self.assertEqual(P.canon(out["blocks"]), P.canon([rows1[x["block"]] for x in out["blocks"]]))

    def test_main_run_rows_issued_old_variant1_final(self):
        d = prefix_result(BIND)
        b = by_ctl(d)
        self.assertEqual(d["whole_archive_passes"], 2)
        self.assertEqual(d["per_prefix_fixpoint_pass"], {c: 1 if c in ("R8", "S8") else 2 for c in FAULTY + CLEAN})
        self.assertEqual({x["per_prefix_input"] for x in d["blocks"]}, {"truncated_archive"})
        self.assertEqual(d["rows_changed"]["old_to_v1"], list(FAULTY))
        self.assertEqual(d["rows_changed"]["issued_to_old"], [])
        self.assertEqual(d["rows_changed"]["v1_to_final"], [])
        for c in FAULTY + CLEAN:
            row = b[c]
            self.assertEqual(row["issued"]["pair_outcome_prefix"], "not_successful")
            self.assertEqual(row["old_rule"]["pair_outcome_prefix"], "not_successful")
            want = "unknown" if c in FAULTY else "not_successful"
            self.assertEqual(row["variant1"]["pair_outcome_prefix"], want)
            self.assertEqual(row["final73"]["pair_outcome"], want)
            self.assertEqual(row["variant1"]["status"], "confirmed")
            self.assertEqual(row["variant1"]["fixpoint_pass"], 1 if c in ("R8", "S8") else 2)
            outs = {t["label"]: t["outcome"] for t in row["variant1"]["tasks"].values()}
            self.assertEqual(outs, {"A": "unknown", "B": "unknown"} if c in FAULTY else
                             {"A": "delivered", "B": "delivered"})
            self.assertEqual(row["variant1"]["coverage_accepted"], row["issued"]["coverage_accepted"])
            valid = row["variant1"]["coverage_accepted_with_valid_clock"]
            self.assertEqual(valid == {"A": False, "B": False}, c in FAULTY)
            self.assertEqual(valid, row["final73"]["credited_v37"])
        loss = d["new_loss_of_definiteness"]
        self.assertEqual([x["control"] for x in loss["blocks"]], list(FAULTY))
        self.assertEqual(len(loss["tasks"]), 8)
        self.assertEqual(sum(v for x in b.values() for v in x["issued"]["coverage_accepted"].values()), 12)
        # the issued block files hold no task outcomes: the task differences are old rule -> variant 1
        for c in FAULTY:
            self.assertEqual(b[c]["differences"]["issued_to_old"]["fields"], [])
            self.assertEqual(len(b[c]["differences"]["old_to_v1"]["tasks"]), 8)
        # the archive of the stored segments gives the issued row and the per-prefix rows byte for byte
        s = d["stored_segments"]
        self.assertEqual((s["route"], s["captured"], s["old_full_equal_issued"], s["old_full_equal_per_prefix"],
                          s["v1_full_equal_per_prefix"], s["v1_tasks_equal_per_prefix"]),
                         ("final evaluation", 8, 8, 8, 8, 8))

    def test_new_loss_of_definiteness_only_in_the_main_run(self):
        for run in runs():
            d = stored("prefix", run.name)
            n = (len(d["new_loss_of_definiteness"]["blocks"]), len(d["new_loss_of_definiteness"]["tasks"]))
            want = (4, 8) if run.name == BIND else (1, 2) if run.kind == "copy" else (0, 0)
            self.assertEqual(n, want, run.name)
            self.assertEqual(d["category"], "copy_in_memory" if run.kind == "copy" else
                             "stored_test_copy" if "/tamper/" in run.name else "original")

    def test_truncated_archive_gives_the_same_preliminary_outcome(self):
        tot = {"rows": 0, "core_old": 0, "core_v1": 0, "tasks_old": 0, "tasks_v1": 0, "full_old": 0, "full_v1": 0,
               "issued": 0, "issued_full": 0}
        fields = {}
        for run in runs():
            t = stored("prefix", run.name)["truncated_archive"]
            for k, x in (("rows", "rows"), ("core_old", "core_equal_old"), ("core_v1", "core_equal_v1"),
                         ("tasks_old", "tasks_equal_old"), ("tasks_v1", "tasks_equal_v1"),
                         ("full_old", "full_equal_old"), ("full_v1", "full_equal_v1"),
                         ("issued", "issued_compared"), ("issued_full", "issued_full_equal")):
                tot[k] += t[x]
            for f, n in t["fields_differing"].items():
                fields[f] = fields.get(f, 0) + n
        self.assertEqual(tot, {"rows": 96, "core_old": 96, "core_v1": 96, "tasks_old": 96, "tasks_v1": 96,
                               "full_old": 6, "full_v1": 6, "issued": 81, "issued_full": 50})
        t = stored("prefix", F.S4_NAME)["truncated_archive"]
        self.assertEqual((t["rows"], t["core_equal_v1"], t["full_equal_v1"]), (8, 8, 1))
        # the whole row differs only in the lists of journals outside the prefix
        self.assertEqual(fields, {"journals_left_out": 180, "known_links": 14})
        d = prefix_result(BIND)
        self.assertEqual((d["truncated_archive"]["core_equal_old"], d["truncated_archive"]["core_equal_v1"],
                          d["truncated_archive"]["issued_full_equal"]), (8, 8, 8))

    def test_stored_segments_archive(self):
        """Both rules on the archive of the verified stored segments of blocks 1..b (what the coordinator stored at
        block_end): in the runs without tampering it gives the issued row and the per-prefix rows byte for byte; in the
        tamper/ copies of 3.4 the final journals were changed after the run and differ from it."""
        tot = {}
        for run in runs():
            d = stored("prefix", run.name)
            cat = d["category"]
            for k, v in d["stored_segments"].items():
                if isinstance(v, int) and not isinstance(v, bool):
                    tot.setdefault(cat, {}).setdefault(k, 0)
                    tot[cat][k] += v
            self.assertEqual(d["stored_segments"]["not_captured"], [], run.name)
        want_keys = ("block_files", "captured", "old_full_equal_issued", "old_full_equal_per_prefix",
                     "old_full_equal_v1", "v1_full_equal_per_prefix", "v1_tasks_equal_per_prefix",
                     "v1_pair_outcome_equal_per_prefix")
        self.assertEqual([tot["original"][k] for k in want_keys], [46, 46, 46, 46, 42, 46, 46, 46])
        self.assertEqual([tot["stored_test_copy"][k] for k in want_keys], [35, 35, 35, 4, 35, 4, 16, 27])
        self.assertEqual(stored("prefix", UNDET)["stored_segments"]["route"],
                         "direct call of check_block_files (the final evaluation refuses: JoinError)")

    def test_shared_prefix_of_the_original_and_the_copy(self):
        sp = prefix_result(F.S4_NAME)["shared_prefix_with_original"]
        self.assertEqual(sp["shared"], ["R4"])
        self.assertTrue(sp["shared_rows_identical_all_orders"])
        self.assertTrue(sp["shared_whole_archive_rows_identical_all_orders"])
        rows = {x["control"]: x for x in sp["prefixes"]}
        self.assertEqual(rows["S4"]["journals_differing"], ["coordinator.jsonl"])
        self.assertFalse(rows["S4"]["identity"]["variant1_rows_identical"])
        self.assertTrue(all(rows["R4"][o]["tasks_identical"] for o in F.ORDERS))

    def test_s4_copy_rows_under_five_orders(self):
        d = prefix_result(F.S4_NAME)
        six = ["R5", "S5", "R6", "S6", "R7", "S7"]
        self.assertEqual(d["orders"]["blocks_reversed"]["old_blocks_differing"], six)
        self.assertEqual(d["orders"]["both_reversed"]["old_blocks_differing"], six)
        want = {"R4": "not_successful", **{c: "unknown" for c in ["S4"] + six}}
        for o, v in d["orders"].items():
            with self.subTest(order=o):
                self.assertEqual(v["variant1_blocks_differing"], [])
                self.assertEqual(v["variant1_pair_outcome"], want)
        self.assertFalse(d["variant1_order_dependent"])
        self.assertEqual(d["rows_changed"]["old_to_v1"], ["S4"])
        self.assertEqual(d["rows_changed"]["v1_to_final"], ["R4"])
        self.assertEqual(d["orders"]["blocks_reversed"]["old_pair_outcome"],
                         {c: "not_successful" for c in want})

    def test_order_dependence_of_original_runs_is_list_order_only(self):
        for run in runs():
            d = stored("prefix", run.name)
            if run.kind == "copy":
                continue
            self.assertFalse(d["old_order_dependent_beyond_list_order"], run.name)
            self.assertFalse(d["variant1_order_dependent_beyond_list_order"], run.name)
            self.assertEqual(d["old_order_dependent"], run.name == BIND)
        d = prefix_result(BIND)
        self.assertEqual(d["orders"]["blocks_reversed"]["variant1_fields_differing"],
                         {c: ["failures"] for c in ("G8", "R9", "S9", "F9", "G9")})

    def test_prefix_outputs_reproduce_byte_for_byte(self):
        for name in PREFIX_SUBSET:
            with self.subTest(run=name):
                self.assertEqual(F.dumps(prefix_result(name)).encode("utf-8"), P.file_of(run_named(name)).read_bytes())
        self.assertEqual(len(list((FINAL74 / "out").glob("prefix74_*.json"))), 23)
        self.assertEqual({stored("prefix", r.name)["program"]["sha256"] for r in runs()}, {P.program_sha256()})


class Inner74(unittest.TestCase):
    def test_code_reading_overlap_needs_no_task_result(self):
        c = I.code_reading()
        self.assertTrue(c["citations_found"])
        self.assertFalse(c["overlap_needs_task_results"])
        self.assertFalse(c["two_stage_recount_needed"])
        ch = c["checks"]
        self.assertEqual(ch["fnd_tainted_read_in_file"], [2356, 2757, 2827])
        self.assertEqual(ch["overlap_adds_findings"], 4)
        self.assertFalse(ch["task_adds_findings"] or ch["norm_adds_findings"])
        self.assertFalse(ch["known_called_in_outcomes_loop_outside_overlap"])
        self.assertEqual(ch["fnd_tainted_read_where"],
                         {"2356": "output after the outcomes loop", "2757": "_task", "2827": "_norm"})
        self.assertEqual(sorted(ch["callees_of_the_loop"]), sorted(n for n, _ in I.CALLEES))
        for name, x in ch["callees_of_the_loop"].items():
            with self.subTest(callee=name):
                self.assertFalse(x["adds_findings"] or x["calls_known"] or x["reads_fnd_tainted"])
                self.assertGreater(x["lines"], 2)

    def test_overlap_first_main_run(self):
        d = inner_result(BIND)
        self.assertTrue(all(d["checks"][k] for k in ("single_tasks_then_overlap_equals_final73_old",
                                                     "variant1_tasks_then_overlap_equals_final73_final",
                                                     "variant1_outcomes_identical_under_both_inner_orders")))
        self.assertFalse(d["checks"]["variant1_identical_under_both_inner_orders"])
        s = d["single_pass"]["overlap_first_against_tasks_then_overlap"]
        self.assertEqual(sorted(s["tasks"]), sorted(f"{c}/{x}" for c in FAULTY for x in "AB"))
        self.assertEqual(sorted(s["pairs"]), sorted(FAULTY))
        self.assertEqual(sorted(s["credited_lost"]), sorted(f"coordinator-32cba6bf9e8a:{n}" for n in (92, 119, 198, 225)))
        self.assertEqual(s["prefix_rows"], sorted(FAULTY))
        self.assertEqual([f[0] for f in s["failures_gained"]], ["block_file"] * 4)
        self.assertTrue(d["overlap_first_single_against_variant1"]["outcomes_identical"])
        v = d["variant1"]["overlap_first_against_tasks_then_overlap"]
        self.assertEqual((v["tasks"], v["pairs"], v["credited_lost"], v["prefix_rows"]), ({}, {}, [], sorted(FAULTY)))
        c = d["counts"]
        self.assertEqual((c["single"]["tasks_then_overlap"]["definite"], c["single"]["overlap_first"]["definite"],
                          c["single"]["tasks_then_overlap"]["credited"], c["single"]["overlap_first"]["credited"]),
                         (16, 8, 12, 8))

    def test_overlap_first_copy_and_refusal(self):
        d = inner_result(F.S4_NAME)
        s = d["single_pass"]["overlap_first_against_tasks_then_overlap"]
        self.assertEqual(sorted(s["tasks"]), ["S4/A", "S4/B"])
        self.assertEqual(list(s["pairs"]), ["S4"])
        self.assertEqual(s["credited_lost"], ["coordinator-043f865bfe62:63"])
        c = d["counts"]
        self.assertEqual((c["single"]["overlap_first"]["definite"], c["single"]["overlap_first"]["credited"],
                          c["variant1"]["overlap_first"]["definite"], c["variant1"]["overlap_first"]["credited"]),
                         (2, 2, 0, 0))
        sup = d["supplement_traversal_orders_overlap_first"]["orders"]
        self.assertEqual({o: x["definite"] for o, x in sup.items()},
                         {"identity": 2, "blocks_reversed": 12, "sides_reversed": 2, "both_reversed": 12,
                          "blocks_rotated": 0})
        u = inner_result(UNDET)
        self.assertTrue(u["counts"]["single"]["overlap_first"]["refused"])
        self.assertTrue(u["checks"]["variant1_identical_under_both_inner_orders"])

    def test_inner_results_as_reported(self):
        for run in runs():
            d = stored("inner", run.name)
            s = d["single_pass"]["overlap_first_against_tasks_then_overlap"]
            with self.subTest(run=run.name):
                self.assertTrue(d["checks"]["single_tasks_then_overlap_equals_final73_old"])
                self.assertTrue(d["checks"]["variant1_tasks_then_overlap_equals_final73_final"])
                self.assertTrue(d["checks"]["variant1_outcomes_identical_under_both_inner_orders"])
                self.assertTrue(d["checks"]["pass1_of_each_fixpoint_equals_its_single_pass"])
                changes = run.name in (BIND, ) or run.kind == "copy"
                self.assertEqual(not s["identical"], changes)
                self.assertEqual(d["checks"]["variant1_identical_under_both_inner_orders"], not changes)
                self.assertEqual(d["supplement_traversal_orders_overlap_first"]["order_dependent"], run.kind == "copy")
        self.assertEqual(len(list((FINAL74 / "out").glob("inner74_*.json"))), 23)

    def test_inner_outputs_reproduce_byte_for_byte(self):
        for name in INNER_SUBSET:
            with self.subTest(run=name):
                self.assertEqual(F.dumps(inner_result(name)).encode("utf-8"), I.file_of(run_named(name)).read_bytes())
        self.assertEqual({stored("inner", r.name)["program"]["sha256"] for r in runs()},
                         {P.sha((FINAL74 / "inner74.py").read_bytes())})


class Hygiene74(unittest.TestCase):
    def test_no_machine_path_marks_and_no_bytecode(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        files = [p for p in FINAL74.rglob("*") if p.is_file()] + [Path(__file__)]
        self.assertGreaterEqual(len(files), 50)
        for p in files:
            text = p.read_text(encoding="utf-8")
            for m in marks:
                self.assertNotIn(m, text, p.name)
        self.assertEqual([p for p in FINAL74.rglob("__pycache__")], [])
        self.assertFalse((TESTS / "__pycache__" / "test_final74.cpython-312.pyc").exists())

    def test_final74_sections_1_to_6_unchanged(self):
        text = (FINAL74 / "FINAL74.md").read_text(encoding="utf-8")
        head = text.split("\n## 7.")[0]
        self.assertEqual(hashlib.sha256(head.encode("utf-8")).hexdigest(), FINAL74_HEAD_SHA256)


# SHA-256 of FINAL74.md as written before any run (sections 1-6; recorded in its section 7)
FINAL74_HEAD_SHA256 = "dca0c21214715cb82a10fdbffb39485e6ba893ce61c50c7df3fd7b7921f13173"


if __name__ == "__main__":
    unittest.main()
