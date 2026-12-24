"""stand/final75: the preliminary row from the received segments only, the block file of version 2 and the
deterministic order of failures (Codex message 75).

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_final75 -v

Only stored records are recounted: no processes, no network.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import copy
import hashlib
import itertools
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
FINAL73 = STAND / "final73"
FINAL74 = STAND / "final74"
FINAL75 = STAND / "final75"
for p in (STAND, FINAL73, FINAL74, FINAL75, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import evaluate_v3 as E  # noqa: E402
import evaluate_v36 as V  # noqa: E402
import final73 as F  # noqa: E402
import segments75 as S  # noqa: E402
import blockfile75 as B  # noqa: E402

BIND = "controls_v37_run/binding-3500"
STAG = "controls_v36_run/staggered-3500"
INTR = "controls_run_v34/interrupt-3500"
V34 = "controls_run_v34/controls-3500"
FAULTY = ("F8", "G8", "F9", "G9")
FROZEN = {"evaluate_v3.py": "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b",
          "evaluate_v35.py": "a03492ca817c56baf11f8f43e8ea57960b08aa860f00c795bd58c74f7f9132b1",
          "evaluate_v36.py": "28ea014ba8f1461782b21b6d0ae5439ce97badd9a77f68ba097db737e3e423b6",
          "evaluate_v37.py": "44669d696dbe2a84233f0ca81a69dea02025e379f225805221ea0fefef0bad7b",
          "reference_v37.py": "906a0c2845d649b9cd361c9c4a9b8d805efaad43f5d99f90307f788ad6089888",
          "run_controls_v37.py": "e6ff46b195163208ac041e23d499db98c25213078f22ff0d68d2c037ec8f1366",
          "final74/prefix74.py": "5319175719f5988c63571f45c7c7d62864914433eff8dd83f31933b40dae465c",
          "final74/inner74.py": "0947b11e746dde3215ddcd8963aa9a9e167341702f5db6a8d4a19fe97403e206",
          "final74/FINAL74.md": "506639a605c6364cd0d3f0b8af4a91e7c37c9071038db60cc27beabbf4c91f29"}
# SHA-256 of the list "<path>:<sha256>\n" of every file (sorted) as committed at 6e51a94
DIRS = {"final73": (27, "c83c4d28fdfe0281ad6fb55b6a61b8faa8112293849ac604fffb6e0839b32803"),
        "final74": (49, "05d7a2520dd4abf9fe6f4e62c7d4f668f7325a0e4dc2f11d6fa519a2a53e774e")}
# every file under blocks/ of every stored run (block files and segments), relative to stand/
BLOCKS = (581, "aca768aca34b3d1200bcf465bcaf3e3be13c08eb94ad7dfec1722931c0be62c1")
# FINAL75.md as written before any run of the new programs (sections 1-6)
FINAL75_HEAD_SHA256 = "e2767949a65e86d27a5022bd8b0207cf54df53dde58be03799bb546c6d033320"

RUNS, RES = [], {}


def runs():
    if not RUNS:
        RUNS.extend(F.all_runs())
    return RUNS


def run_named(name):
    return next(r for r in runs() if r.name == name)


def stored(name):
    return json.loads(S.file_of(run_named(name)).read_text(encoding="utf-8"))


def every():
    return {r.name: stored(r.name) for r in runs()}


def listing(root: Path, files) -> str:
    s = "".join(f"{p.relative_to(root).as_posix()}:{hashlib.sha256(p.read_bytes()).hexdigest()}\n" for p in files)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def by_ctl(res):
    return {b["control"]: b for b in res["blocks"]}


class Frozen75(unittest.TestCase):
    def test_frozen_programs_final73_final74_and_block_files_unchanged(self):
        for name, want in FROZEN.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((STAND / name).read_bytes()).hexdigest(), want)
        for d, (n, want) in DIRS.items():
            files = sorted(p for p in (STAND / d).rglob("*") if p.is_file())
            self.assertEqual((len(files), listing(STAND / d, files)), (n, want), d)
        files = sorted(p for p in STAND.glob("controls*/**/blocks/**/*") if p.is_file())
        self.assertEqual((len(files), listing(STAND, files)), BLOCKS)

    def test_modules_of_75_are_separate_and_counted(self):
        self.assertIsNot(S.M36, V.M)
        self.assertIs(S.M36._F74, S.H)
        self.assertFalse(hasattr(V.M, "_F74"))
        self.assertIsNot(S.H, S.P.H)
        # with no set, identity orders and tasks then overlap the hooked module gives the frozen prefix rows
        j = S.P.journals_of(run_named(BIND))
        rows, _, applied = S.prefix_pass(S.M36, j, {}, "identity", False)
        self.assertEqual(S.canon(sorted(rows.values(), key=lambda x: x["block"])),
                         S.canon(sorted(V.M.prefix_outcomes(json.loads(json.dumps(j)))["blocks"],
                                        key=lambda x: x["block"])))
        self.assertTrue(all(a == [] for _, a in applied))
        self.assertEqual(len(S.COMBOS), 10)
        self.assertEqual(S.COMBOS[0], S.REF)


class Segments75(unittest.TestCase):
    def test_labels(self):
        tot = {"original": {}, "stored_test_copy": {}, "copy_in_memory": {}}
        for name, d in every().items():
            for lab, n in d["labels"].items():
                if lab != "rows":
                    tot[d["category"]][lab] = tot[d["category"]].get(lab, 0) + n
        self.assertEqual(tot["original"], {"received_segments": 46, "received_segments_unverified": 0,
                                           "reconstruction_from_truncated_archive": 7, "no_prefix_recount": 18})
        self.assertEqual(tot["stored_test_copy"], {"received_segments": 35, "received_segments_unverified": 0,
                                                   "reconstruction_from_truncated_archive": 0, "no_prefix_recount": 35})
        self.assertEqual(tot["copy_in_memory"], {"received_segments": 0, "received_segments_unverified": 0,
                                                 "reconstruction_from_truncated_archive": 8, "no_prefix_recount": 0})
        for name, d in every().items():
            for x in d["blocks"]:
                self.assertEqual(x["label"] == "received_segments", x["file"] is not None, (name, x["control"]))
                if x["file"] is not None:
                    self.assertTrue(x["late_information"]["final_archive_cross_check"]["final_archive_block_matches"])
                if x["label"] == "reconstruction_from_truncated_archive":
                    self.assertTrue(x["input"]["source"].startswith("reconstruction"))

    def test_rows_read_no_record_outside_the_stored_segments(self):
        """blocks/ alone copied to an empty directory (no journals/): the same inputs and rows; any read of a journal
        during the recount fails the test."""
        def refuse(*a, **k):
            raise AssertionError("a journal of the run was read")
        for name, ctl in ((BIND, "G9"), (V34, "C7"), ("controls_run_v34/tamper/a", "C3"),
                          ("controls_run_v35/controls-3500", "D1")):
            with self.subTest(run=name), tempfile.TemporaryDirectory() as tmp:
                shutil.copytree(run_named(name).evdir / "blocks", Path(tmp) / "blocks")
                self.assertFalse((Path(tmp) / "journals").exists())
                files = E.read_blocks(tmp)
                row = by_ctl(stored(name))[ctl]
                with mock.patch.object(E, "load_dir", refuse), mock.patch.object(V.M, "load_dir", refuse), \
                        mock.patch.object(S.M36, "load_dir", refuse), mock.patch.object(S.M35, "load_dir", refuse), \
                        mock.patch.object(S, "raw_journals", refuse):
                    asm = S.assemble(files, row["order"])
                    fx = S.Fix(S.module_for(S.journal_format(asm["parsed"])), asm["parsed"])
                b = row["block"]
                self.assertEqual(asm["problems"], [])
                self.assertEqual(S.inputs_sha256(asm["inputs"]), row["input"]["inputs_sha256"])
                self.assertEqual(S.canon_sha(asm["parsed"]), row["input"]["archive_sha256"])
                self.assertEqual(S.canon_sha(S.sort_failures(fx.rows1[b])),
                                 row["rules"][S.RULE_34]["summary"]["canonical_sha256"])
                self.assertEqual(S.canon_sha(S.sort_failures(fx.rows[b])),
                                 row["rules"][S.RULE_V1]["summary"]["canonical_sha256"])
                doc = json.loads(files[f"blocks/block-{row['order']:03d}.json"].decode("utf-8"))
                self.assertEqual(S.canon(fx.rows1[b]), S.canon(doc["prefix"]))

    def test_rows_with_a_block_file_do_not_depend_on_the_final_coordinator_journal(self):
        """evaluate_run itself with the final coordinator journal cut before declare_block of order 6, or with the
        orders 3 and 4 swapped: every row with a block file keeps its block, control, order, label, inputs and both
        rows; the final archive only shows up in the cross-check of the late information."""
        run = run_named(BIND)
        want = {x["file"]: x for x in stored(BIND)["blocks"]}
        orig = S.P.journals_of(run)
        cut = copy.deepcopy(orig)
        co = cut["coordinator.jsonl"]
        cut["coordinator.jsonl"] = co[:next(i for i, r in enumerate(co)
                                            if r.get("event") == "declare_block" and r.get("order") == 6)]
        swapped = copy.deepcopy(orig)
        for r in swapped["coordinator.jsonl"]:
            if r.get("event") == "declare_block" and r.get("order") in (3, 4):
                r["order"] = 7 - r["order"]
        for name, journals, mismatched in (("cut", cut, {"S9", "F9", "G9"}), ("swapped", swapped, None)):
            with self.subTest(final_coordinator=name), \
                    mock.patch.object(S.P, "journals_of", lambda r, j=journals: copy.deepcopy(j)):
                res = S.evaluate_run(run)
            got = {x["file"]: x for x in res["blocks"]}
            self.assertEqual(sorted(got), sorted(want))
            for f, w in want.items():
                g = got[f]
                self.assertEqual((g["block"], g["control"], g["order"], g["label"], g["input"]["inputs_sha256"]),
                                 (w["block"], w["control"], w["order"], w["label"], w["input"]["inputs_sha256"]))
                for rule in (S.RULE_34, S.RULE_V1):
                    self.assertEqual(g["rules"][rule]["summary"]["canonical_sha256"],
                                     w["rules"][rule]["summary"]["canonical_sha256"], (name, f, rule))
            bad = {x["control"] for x in res["blocks"]
                   if not x["late_information"]["final_archive_cross_check"]["final_archive_block_matches"]}
            if mismatched is not None:
                self.assertEqual(bad, mismatched)
            else:
                self.assertEqual(len(bad), 2)

    def test_unverified_coordinator_segment_is_not_staged(self):
        """A block file whose coordinator digest does not match the received coordinator chain: assembly problem,
        the coordinator segment of that block is not staged, the issued file cannot be verified."""
        files = dict(E.read_blocks(run_named(BIND).evdir))
        doc = json.loads(files["blocks/block-003.json"].decode("utf-8"))
        good = S.assemble(files, 3)
        prev = S.assemble(files, 2)
        doc["coordinator"]["block_end_seq"] -= 1
        files["blocks/block-003.json"] = json.dumps(doc).encode("utf-8")
        asm = S.assemble(files, 3)
        self.assertTrue(any("coordinator digest differs" in p for p in asm["problems"]))
        self.assertEqual(asm["archive"]["coordinator.jsonl"], prev["archive"]["coordinator.jsonl"])
        self.assertNotEqual(asm["archive"]["coordinator.jsonl"], good["archive"]["coordinator.jsonl"])
        self.assertEqual(B.verify_issued(doc, asm)[0]["status"], "cannot_verify")

    def test_input_comparison_matches_records_by_seq(self):
        """Synthetic: the record seq 10 of the meter journal dropped from the truncated side, and the line of seq 12
        given a trailing space: exactly one record only in the segments and one differing line, keyed by seq."""
        run = run_named(V34)
        files = S.block_files(run)
        asm = S.assemble(files, 1)
        j = S.P.journals_of(run)
        mod = S.module_for(S.journal_format(j))
        _, caps, _ = S.whole_pass(mod, j, keep_cut=True)
        b = json.loads(files["blocks/block-001.json"].decode("utf-8"))["block"]
        cut, raw = copy.deepcopy(caps[b]["cut"]), S.raw_journals(run)
        base = S.compare_inputs(asm, cut, raw, files, "original")
        self.assertTrue(base["bytes_equal"])
        meter = next(n for n in cut if n.startswith("meter-"))
        cut[meter] = [r for r in cut[meter] if r.get("seq") != 10]
        lines = raw[meter].split(b"\n")
        keep = []
        for x in lines:
            s = json.loads(x).get("seq") if x.strip() else None
            if s == 10:
                continue
            keep.append(x + b" " if s == 12 else x)
        got = S.compare_inputs(asm, cut, dict(raw, **{meter: b"\n".join(keep)}), files, "original")
        self.assertFalse(got["composition_equal"])
        self.assertFalse(got["bytes_equal"])
        self.assertEqual(got["only_in_segments"], [{"journal": meter, "seq": 10, "occurrence": 1}])
        self.assertEqual(got["only_in_truncated"], [])
        self.assertEqual(got["truncated_records_without_final_line"], [])
        self.assertEqual([(x["journal"], x["seq"], x["parsed_equal"]) for x in got["lines_differing"]],
                         [(meter, 12, True)])

    def test_assembly_equals_the_base_and_lists_come_from_segments(self):
        tot = {}
        for name, d in every().items():
            t = (d["totals"].get("received") or {})
            if t:
                c = tot.setdefault(d["category"], {"files": 0, "base": 0, "problems": 0, "issued_full": 0,
                                                   "issued_sorted": 0, "core": 0, "against_74": 0})
                for k, x in (("files", "files"), ("base", "equal_to_base_assembly"), ("problems", "assembly_problems"),
                             ("issued_full", "issued_full_equal_as_computed"), ("issued_sorted", "issued_full_equal_sorted"),
                             ("core", "issued_core_equal"), ("against_74", "against_74")):
                    c[k] += t[x]
        self.assertEqual(tot["original"], {"files": 46, "base": 46, "problems": 0, "issued_full": 46, "issued_sorted": 41,
                                           "core": 46, "against_74": 46})
        self.assertEqual(tot["stored_test_copy"], {"files": 35, "base": 35, "problems": 0, "issued_full": 35,
                                                   "issued_sorted": 35, "core": 35, "against_74": 35})
        rc = sum((d["totals"].get("reconstruction") or {}).get("against_74", 0) for d in every().values())
        self.assertEqual(rc, 15)
        # the lists of the new row are those of the received segments; the row of the whole archive (late information)
        # names journals outside the prefix
        late, fin = {"original": [0, 0], "stored_test_copy": [0, 0]}, []
        for name, d in every().items():
            for x in d["blocks"]:
                li = x["late_information"]
                if li["final73_pair_outcome_differs_from_variant1"]:
                    fin.append(f"{name}:{x['control']}")
                if x["label"] != "received_segments":
                    continue
                fd = li["whole_archive_row"]["fields_differing_from_new_row"]
                late[d["category"]][0] += 1
                late[d["category"]][1] += bool(fd)
                if fd:
                    self.assertIn("journals_left_out", fd)
        self.assertEqual(late, {"original": [46, 41], "stored_test_copy": [35, 35]})
        self.assertEqual(sorted(fin), sorted(
            ["controls_run_v34/tamper/a:C3", "controls_run_v34/tamper/b:C1", "controls_run_v34/tamper/b:C3",
             "controls_run_v34/tamper/c1:C1", "controls_run_v34/tamper/c1:C3", "controls_run_v34/tamper/c2:C1",
             "controls_run_v34/tamper/c2:C3", "controls_run_v34/tamper/d:C3", "controls_run_v34/tamper/d:C5",
             f"{F.S4_NAME}:R4"]))
        b = by_ctl(stored(BIND))
        self.assertEqual([c for c, x in b.items() if not x["issued"]["full_equal_sorted_against_issued_as_written"]],
                         ["G8", "R9", "S9", "F9", "G9"])
        for c in ("G8", "R9", "S9", "F9", "G9"):
            self.assertEqual(b[c]["issued"]["fields_differing_sorted_against_issued"], ["failures"])
            self.assertTrue(b[c]["issued"]["full_equal_both_sorted"])

    def test_input_composition_and_bytes(self):
        lines = {}
        files = {"original": [0, 0, 0], "stored_test_copy": [0, 0, 0]}
        for name, d in every().items():
            for x in d["blocks"]:
                if x["label"] != "received_segments":
                    continue
                c = x["input_comparison"]
                self.assertEqual((c["only_in_segments"], c["only_in_truncated"],
                                  c["truncated_records_without_final_line"]), ([], [], []))
                f = files[d["category"]]
                f[0] += 1
                f[1] += c["composition_equal"]
                f[2] += c["bytes_equal"]
                for ln in c["lines_differing"]:
                    lines.setdefault(name, []).append((x["control"], ln["journal"].split("-")[0], ln["event"]))
                    self.assertFalse(ln["parsed_equal"])
                if not c["bytes_equal"]:
                    self.assertIn("tamper_v3.py", c["cause"])
                    self.assertEqual(d["category"], "stored_test_copy")
        self.assertEqual(files, {"original": [46, 46, 46], "stored_test_copy": [35, 35, 4]})
        n = {k.rsplit("/", 1)[1]: len(v) for k, v in lines.items()}
        self.assertEqual(n, {"a": 7, "b": 14, "c1": 7, "c2": 7, "d": 3})
        self.assertEqual({j for _, j, _ in lines["controls_run_v34/tamper/a"]}, {"meter"})
        self.assertEqual({j for _, j, _ in lines["controls_run_v34/tamper/b"]}, {"meter", "recipient"})
        self.assertEqual({j for _, j, _ in lines["controls_run_v34/tamper/c1"]}, {"recipient"})
        self.assertEqual([c for c, _, _ in lines["controls_run_v34/tamper/d"]], ["C5", "C6", "C7"])

    def test_same_beginning_different_continuations(self):
        sp = stored(F.S4_NAME)["shared_beginning_with_original"]
        self.assertEqual(sp["shared"], ["R4"])
        self.assertTrue(sp["shared_rows_identical"])
        r4 = next(x for x in sp["blocks"] if x["control"] == "R4")
        self.assertEqual(r4["labels"], ["received_segments", "reconstruction_from_truncated_archive"])
        self.assertFalse(any(x["new_rows_identical"] for x in sp["blocks"] if x["control"] in ("S4", "R5", "S7")))
        for x in stored(BIND)["different_continuations"]:
            self.assertTrue(x["identical"])
            self.assertEqual(len(x["variants"]), 3)
        for name in ("a", "b", "c1", "c2", "d"):
            same = stored(f"controls_run_v34/tamper/{name}")["same_segments_as_original"]["blocks"]
            self.assertEqual(len(same), 7)
            self.assertTrue(all(v["input_identical"] and v["new_rows_identical"] for v in same.values()))

    def test_different_continuation_recounted(self):
        """Recounted here: blocks 1..5 of the main run of 3.7 kept, later block files removed or replaced by those
        of another run: the new rows of block 5 are byte-identical."""
        x = S.continuation_check(run_named(BIND), 5, run_named(STAG))
        self.assertTrue(x["identical"])
        self.assertEqual(x["variants"]["B_no_continuation"]["files"] < x["variants"]["A_own_continuation"]["files"], True)

    def test_ten_orders(self):
        tot = {}
        for name, d in every().items():
            for rule in (S.RULE_34, S.RULE_V1):
                o = d["totals"]["orders"][rule]
                t = tot.setdefault((d["category"], rule), {"sorted": [], "unsorted": []})
                t["sorted"] += [f"{name}:{c}" for c in o["differing_after_sorting"]]
                t["unsorted"] += [f"{name}:{c}" for c in o["differing_without_sorting"]]
        self.assertEqual(tot[("original", S.RULE_34)]["sorted"], [f"{BIND}:{c}" for c in FAULTY])
        self.assertEqual(tot[("original", S.RULE_34)]["unsorted"],
                         [f"{BIND}:{c}" for c in ("F8", "G8", "R9", "S9", "F9", "G9")])
        self.assertEqual(tot[("original", S.RULE_V1)]["sorted"], [])
        self.assertEqual(tot[("original", S.RULE_V1)]["unsorted"], [f"{BIND}:{c}" for c in ("G8", "R9", "S9", "F9", "G9")])
        self.assertEqual(tot[("stored_test_copy", S.RULE_34)], {"sorted": [], "unsorted": []})
        self.assertEqual(tot[("stored_test_copy", S.RULE_V1)], {"sorted": [], "unsorted": []})
        self.assertEqual(tot[("copy_in_memory", S.RULE_V1)], {"sorted": [], "unsorted": []})
        self.assertEqual(tot[("copy_in_memory", S.RULE_34)]["sorted"],
                         [f"{F.S4_NAME}:{c}" for c in ("S4", "R5", "S5", "R6", "S6", "R7", "S7")])
        b = by_ctl(stored(BIND))
        of = {f"{o}/overlap_first" for o in F.ORDERS}
        for c in FAULTY:
            d = b[c]["orders"][S.RULE_34]
            self.assertEqual(set(d["combinations_differing_after_sorting"]), of)
            self.assertTrue(all(v == {"pair_outcome_prefix": "value"}
                                for v in d["combinations_differing_after_sorting"].values()))
            self.assertEqual(d["cause"], "difference of outcome or value")
        for c in ("G8", "R9", "S9", "F9", "G9"):
            d = b[c]["orders"][S.RULE_V1]["combinations_differing_without_sorting"]
            self.assertEqual(set(d), {f"{o}/{i}" for o in ("blocks_reversed", "both_reversed") for i in S.INNER})
            self.assertTrue(all(v == ["failures"] for v in d.values()))
        cp = by_ctl(stored(F.S4_NAME))
        self.assertEqual(set(cp["S4"]["orders"][S.RULE_34]["combinations_differing_after_sorting"]), of)
        self.assertEqual(set(cp["R5"]["orders"][S.RULE_34]["combinations_differing_after_sorting"]),
                         {f"{o}/{i}" for o in ("blocks_reversed", "both_reversed") for i in S.INNER})
        self.assertEqual(cp["R4"]["orders"][S.RULE_34]["combinations_differing_after_sorting"], {})

    def test_deterministic_failures_keep_multiplicity(self):
        a = {"kind": "coverage", "clock_id": "recipient-b", "event_id": "c:9", "detail": "x"}
        b = {"kind": "coverage", "clock_id": "recipient-a", "event_id": "c:12", "detail": "x"}
        c = {"kind": "block_file", "clock_id": None, "event_id": None, "detail": "y"}
        d = {"kind": "coverage", "clock_id": "recipient-a", "event_id": "c:12", "detail": "x", "extra": 1}
        items = [a, b, a, c, d]
        outs = set()
        for perm in itertools.permutations(items):
            row = {"failures": list(perm), "known_links": {"failures": list(perm)}}
            s = S.sort_failures(row)
            outs.add(S.canon(s))
            self.assertEqual(len(s["failures"]), 5)
            self.assertEqual(sum(x == a for x in s["failures"]), 2)
            self.assertEqual(s["failures"], s["known_links"]["failures"])
        self.assertEqual(len(outs), 1)
        s = json.loads(outs.pop())["failures"]
        self.assertEqual([x["kind"] for x in s], ["block_file", "coverage", "coverage", "coverage", "coverage"])
        self.assertEqual(s[1:3], [d, b])      # canonical JSON: {"extra":1} sorts before {}
        log = S.detection_log({"failures": items})["failures"]
        self.assertEqual([x["detected"] for x in log], [1, 2, 3, 4, 5])
        self.assertEqual({k: v for k, v in log[3].items() if k != "detected"}, c)
        # the stored main run: detection log differs from the ordered list in 5 rows, the multiset is the same
        for x in stored(BIND)["blocks"]:
            lg = x["rules"][S.RULE_34]["detection_log"].get("failures", [])
            self.assertEqual(len(lg), x["rules"][S.RULE_34]["summary"]["failures"])
        # the rows (of all 149) whose order of detection differs from the ordered list, by rule
        for rule in (S.RULE_34, S.RULE_V1):
            got = sorted(f"{name}:{x['control']}" for name, d in every().items() for x in d["blocks"]
                         if x["rules"][rule]["summary"] and not x["rules"][rule]["summary"]["detection_order_is_sorted"])
            self.assertEqual(got, sorted([f"{BIND}:{c}" for c in ("G8", "R9", "S9", "F9", "G9")]
                                         + [f"{F.S4_NAME}:{c}" for c in ("R6", "S6", "R7", "S7")]), rule)

    def test_outputs_reproduce_byte_for_byte(self):
        for name in (BIND, INTR, F.S4_NAME):
            with self.subTest(run=name):
                res = S.result_of(run_named(name), runs())
                self.assertEqual(F.dumps(res).encode("utf-8"), S.file_of(run_named(name)).read_bytes())
        self.assertEqual(len(list((FINAL75 / "out").glob("segments75_*.json"))), 23)
        self.assertEqual(S.extra_outputs(runs()), [])
        self.assertEqual({stored(r.name)["program"]["sha256"] for r in runs()}, {S.program_sha256()})


class Blockfile75(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads(B.SUMMARY.read_text(encoding="utf-8"))
        cls.files = sorted(B.V2_DIR.rglob("*.json"))

    def test_schema_rule_and_inputs_binding(self):
        self.assertEqual(len(self.files), 81)
        want = {"schema", "schema_note", "stand_version", "stand_version_source", "journal_format", "rule_id", "rule", "rule_ids", "rule_program", "run",
                "category", "block", "control", "order", "run_id", "label", "evidence_kind", "issued_evidence_kind",
                "input_label", "inputs", "inputs_sha256", "inputs_problems", "archive", "coordinator_run_id_in_inputs",
                "row", "row_sha256", "failure_order", "detection_log", "tasks_in_prefix", "issued",
                "verification_of_issued", "assessment_under_new_rule"}
        for p in self.files:
            v2 = json.loads(p.read_text(encoding="utf-8"))
            with self.subTest(file=p.relative_to(FINAL75).as_posix()):
                self.assertEqual(set(v2), want)
                self.assertEqual(v2["schema"], B.SCHEMA)
                top = v2["run"].split("/")[0]
                self.assertEqual((v2["stand_version"], v2["journal_format"]),
                                 {"controls_run_v34": ("stand-v3.4", "stand-v3.4"),
                                  "controls_run_v35": ("stand-v3.5", "stand-v3.5"),
                                  "controls_v36_run": ("stand-v3.6", "stand-v3.6"),
                                  "controls_v37_run": ("stand-v3.7", "stand-v3.6")}[top])
                self.assertEqual(v2["input_label"], "received_segments")
                self.assertIn(v2["rule_id"], S.RULE_IDS)
                self.assertIn(v2["assessment_under_new_rule"]["rule_id"], S.RULE_IDS)
                self.assertNotEqual(v2["rule_id"], v2["assessment_under_new_rule"]["rule_id"])
                self.assertEqual(v2["inputs_sha256"], S.inputs_sha256(v2["inputs"]))
                self.assertEqual(v2["row_sha256"], S.canon_sha(v2["row"]))
                self.assertEqual(v2["row"], S.sort_failures(v2["row"]))
                # the binding is reproducible from the segments alone
                run = run_named(v2["run"])
                asm = S.assemble(E.read_blocks(run.evdir), v2["order"])
                self.assertEqual(S.inputs_sha256(asm["inputs"]), v2["inputs_sha256"])
                self.assertEqual(asm["archive_summary"], v2["archive"])
                for x in v2["inputs"]:
                    if x.get("sha256"):
                        self.assertEqual(hashlib.sha256((run.evdir / x["segment"]).read_bytes()).hexdigest(), x["sha256"])
                # the issued file is the stored one, unchanged
                self.assertEqual(hashlib.sha256((STAND / v2["issued"]["path"]).read_bytes()).hexdigest(),
                                 v2["issued"]["sha256"])
                self.assertTrue(v2["verification_of_issued"]["hooked_module_pass1_equal"])

    def test_verification_of_issued_as_reported(self):
        c = self.summary["by_category"]
        self.assertEqual(c["original"]["status"], {"matches": 46})
        self.assertEqual(c["stored_test_copy"]["status"], {"matches": 35})
        self.assertEqual(c["original"]["program"], {"evaluate_v3.py": 10, "evaluate_v35.load_base": 10,
                                                    "evaluate_v36.load_base": 26})
        self.assertEqual(c["stored_test_copy"]["program"], {"evaluate_v3.py": 35})
        self.assertEqual((c["original"]["core_equal"], c["original"]["whole_equal_as_written"],
                          c["original"]["row_equal_issued_as_written"]), (46, 46, 41))
        self.assertEqual(c["original"]["variant1_changed"], [f"{BIND}:{x}" for x in FAULTY])
        self.assertEqual(c["stored_test_copy"]["variant1_changed"], [])

    def test_cannot_verify_and_differs_on_synthetic_files(self):
        run = run_named(BIND)
        files = E.read_blocks(run.evdir)
        doc = json.loads(files["blocks/block-003.json"].decode("utf-8"))
        asm = S.assemble(files, 3)
        for field, value, reason in (("version", "stand-v9.9", "unknown recount version"),
                                     ("program_sha256", "0" * 64, "is not available in this tree"),
                                     ("program", "evaluate_v9.py", "unknown recount program")):
            bad = copy.deepcopy(doc)
            bad["recount"][field] = value
            ver, row = B.verify_issued(bad, asm)
            self.assertEqual(ver["status"], "cannot_verify", field)
            self.assertIn(reason, ver["reason"])
            self.assertIsNone(row)
        bad = copy.deepcopy(doc)
        bad["format"] = "stand-v9.9-block"
        self.assertEqual(B.verify_issued(bad, asm)[0]["status"], "cannot_verify")
        rule = B.determine_rule(doc, "stand-v9.9")
        self.assertIsNone(rule["rule_id"])
        self.assertIn("unknown journal format of the coordinator", rule["reasons"][0])
        # an issued row that differs under its own determined rule: differs (never cannot_verify)
        bad = copy.deepcopy(doc)
        bad["prefix"]["pair_outcome_prefix"] = "success"
        ver, _ = B.verify_issued(bad, asm)
        self.assertEqual((ver["status"], ver["core_equal"], ver["fields_differing"]),
                         ("differs", False, ["pair_outcome_prefix"]))
        ver, _ = B.verify_issued(doc, asm)
        self.assertEqual(ver["status"], "matches")

    def test_four_disputed_blocks(self):
        d = self.summary["disputed_blocks"]
        self.assertEqual(sorted(d), sorted(FAULTY))
        for c in FAULTY:
            a, n = d[c]["agreement_with_issued_under_original_rule"], d[c]["change_under_new_rule"]
            self.assertEqual((a["status"], a["original_rule_id"], a["core_equal"], a["whole_equal_as_written"]),
                             ("matches", "prefix-3.4", True, True))
            self.assertEqual((n["rule_id"], n["fields"], n["pair_outcome"]),
                             ("prefix-variant1-74", ["pair_outcome_prefix"], ["not_successful", "unknown"]))
            self.assertTrue(n["cause"].startswith("difference of rules"))
            self.assertEqual({v["outcome"] for v in n["tasks_in_prefix"].values()}, {"unknown"})
            self.assertEqual(n["fixpoint_pass"], 2)

    def test_outputs_reproduce_byte_for_byte(self):
        texts, summary = B.compute()
        self.assertEqual(len(texts), 81)
        for f, t in texts.items():
            self.assertEqual(f.read_bytes(), t.encode("utf-8"), f.name)
        self.assertEqual(B.SUMMARY.read_bytes(), F.dumps(summary).encode("utf-8"))
        self.assertEqual(sorted(texts), self.files)


class Hygiene75(unittest.TestCase):
    def test_no_machine_path_marks_and_no_bytecode(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        files = [p for p in FINAL75.rglob("*") if p.is_file()] + [Path(__file__)]
        self.assertGreaterEqual(len(files), 108)
        for p in files:
            text = p.read_text(encoding="utf-8")
            for m in marks:
                self.assertNotIn(m, text, p.name)
        self.assertEqual([p for p in FINAL75.rglob("__pycache__")], [])
        self.assertFalse((TESTS / "__pycache__" / "test_final75.cpython-312.pyc").exists())

    def test_final75_sections_1_to_6_unchanged(self):
        text = (FINAL75 / "FINAL75.md").read_text(encoding="utf-8")
        head = text.split("\n## 7.")[0]
        self.assertEqual(hashlib.sha256(head.encode("utf-8")).hexdigest(), FINAL75_HEAD_SHA256)


if __name__ == "__main__":
    unittest.main()
