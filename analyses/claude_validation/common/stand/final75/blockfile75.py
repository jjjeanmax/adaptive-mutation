"""Block file version 2 (schema stand-block/2) and the verification of the issued block files (Codex message 75,
item 2).  The issued files (format stand-v3.4-block) are never changed; the files of version 2 are written only under
final75/blocks_v2/<run>/block-NNN.json.

    python -X utf8 -B stand/final75/blockfile75.py [--write | --check]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records are recounted (no
live run, no processes, no network).  See FINAL75.md (section 4: the schema).

Fields stand_version and journal_format.  stand_version is the stand version of the run (from the directory of the
stored run: the coordinator journal does not record it); journal_format is the journal format of the coordinator in the
received segments, which gives the program of the recount (stand 3.7 writes stand-v3.6).

Original rule of an issued file.  Determined from its own fields and the journal format of its run: format
stand-v3.4-block, recount.program evaluate_v3.py, recount.version stand-v3.4, recount.program_sha256 equal to the
SHA-256 of evaluate_v3.py in this tree: rule prefix-3.4.  The program of the recount follows from the journal format of
the coordinator in the received segments (its start record): stand-v3.4 -> evaluate_v3.py itself (the coordinator of
3.4 imports it as E); stand-v3.5 -> evaluate_v35.load_base; stand-v3.6 -> evaluate_v36.load_base (the coordinators of
3.5, 3.6 and 3.7 set RC.E = V.M).  Anything else: status cannot_verify with the reason.  With the rule determined, the
received segments (segments75.assemble: blocks/ only) are recounted by that program and compared with the issued row
(core BLOCK_CORE and whole row): matches or differs.  The assessment under prefix-variant1-74 is reported apart, its
difference from the issued decision labelled as a difference of rules.
Output: blocks_v2/<run>/block-NNN.json (81) and out/blockfile75_summary.json (--write); --check recomputes and compares
byte for byte (and finds files that should not be there).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAND = HERE.parent
for p in (STAND, STAND / "final73", STAND / "final74", HERE):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import evaluate_v3 as E  # noqa: E402
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V36  # noqa: E402
import final73 as F  # noqa: E402
import segments75 as S  # noqa: E402

V2_DIR = HERE / "blocks_v2"
OUT = HERE / "out"
SUMMARY = OUT / "blockfile75_summary.json"
SCHEMA = "stand-block/2"
SCHEMA_NOTE = ("second version of the block file; version 1 is format stand-v3.4-block written by the coordinator at "
               "block_end (never changed).  Version 2 states the schema, the stand version, the rule id (one of "
               "rule_ids), the exact inputs of the decision (every received segment with its byte range, SHA-256 and "
               "chain digests; inputs_sha256 over their canonical JSON), the row under the rule with failures ordered "
               "deterministically, the order of detection apart (detection_log), the issued file (path, SHA-256) and "
               "its verification under its original rule, and the assessment under the other rule as a difference "
               "of rules.  It is a recount of stored records, not a record of the coordinator.")
ISSUED_FORMAT = "stand-v3.4-block"
ISSUED_VERSION = "stand-v3.4"
ISSUED_PROGRAM = "evaluate_v3.py"
# journal format of the coordinator (first record of the received coordinator segment) -> (loader, module of the
# original rule); stand 3.7 writes journal format stand-v3.6 (run_controls_v37.py sets RC.E = V.M of evaluate_v36)
PROGRAMS = {"stand-v3.4": (None, E), "stand-v3.5": ("evaluate_v35.load_base", V35.M),
            "stand-v3.6": ("evaluate_v36.load_base", V36.M)}
LOADER_FILES = {"evaluate_v35.load_base": "evaluate_v35.py", "evaluate_v36.load_base": "evaluate_v36.py"}
# stand version of the run: the coordinator journal does not record it; it follows from the directory of the stored run
# (as final73.stored_runs classifies the runs: v3x, v35, v36, v37)
RUN_STAND_VERSION = {"controls_run_v34": "stand-v3.4", "controls_run_v35": "stand-v3.5",
                     "controls_v36_run": "stand-v3.6", "controls_v37_run": "stand-v3.7"}
STAND_VERSION_SOURCE = ("directory of the stored run (the coordinator journal records only its journal format; stand "
                        "3.7 writes journal format stand-v3.6 and its prefix row is the base's prefix rule through "
                        "evaluate_v36.load_base)")


def run_stand_version(run):
    return RUN_STAND_VERSION.get(run.name.split("/")[0])
DIFFERENCE_OF_RULES = ("difference of rules: the same received segments (same inputs_sha256) recounted under "
                       "prefix-variant1-74 instead of the original prefix-3.4; it says nothing about damage of the "
                       "issued file, whose recount under its original rule is given in verification_of_issued")


def program_sha256() -> str:
    return S.sha(Path(__file__).read_bytes())


def tree_sha(name: str) -> str:
    return S.sha((STAND / name).read_bytes())


def determine_rule(doc: dict, journal_format) -> dict:
    """The original rule of an issued block file from its own fields and the journal format of the coordinator of its
    run; a reason for every field that does not determine it."""
    rc = doc.get("recount") if isinstance(doc.get("recount"), dict) else {}
    reasons = []
    if doc.get("format") != ISSUED_FORMAT:
        reasons.append(f"unknown format {doc.get('format')!r}")
    if rc.get("program") != ISSUED_PROGRAM:
        reasons.append(f"unknown recount program {rc.get('program')!r}")
    if rc.get("version") != ISSUED_VERSION:
        reasons.append(f"unknown recount version {rc.get('version')!r}")
    if rc.get("program_sha256") != tree_sha(ISSUED_PROGRAM):
        reasons.append(f"the program with SHA-256 {rc.get('program_sha256')!r} is not available in this tree")
    if journal_format not in PROGRAMS:
        reasons.append(f"unknown journal format of the coordinator {journal_format!r}")
    if reasons:
        return {"rule_id": None, "reasons": reasons}
    loader, mod = PROGRAMS[journal_format]
    return {"rule_id": S.RULE_34,
            "determined_by": {"format": doc["format"], "recount": rc, "journal_format": journal_format},
            "program": ISSUED_PROGRAM, "program_sha256": rc["program_sha256"],
            "loader": loader, "loader_sha256": None if loader is None else tree_sha(LOADER_FILES[loader]),
            "module": mod}


def verify_issued(doc: dict, asm: dict) -> dict:
    """Recount of the received segments under the original rule of the issued file, against its row:
    (verification, recounted row or None)."""
    sv = S.journal_format(asm["parsed"])
    rule = determine_rule(doc, sv)
    if rule["rule_id"] is None:
        return {"status": "cannot_verify", "reason": "; ".join(rule["reasons"]), "original_rule_id": None,
                "journal_format": sv}, None
    if asm["problems"]:
        return {"status": "cannot_verify", "reason": "received segments do not verify: " + "; ".join(asm["problems"]),
                "original_rule_id": rule["rule_id"], "journal_format": sv}, None
    mod = rule["module"]
    row = next((x for x in mod.prefix_outcomes(json.loads(json.dumps(asm["parsed"])))["blocks"]
                if x["block"] == doc.get("block")), None)
    issued = doc.get("prefix")
    full = S.canon(row) == S.canon(issued)
    return {"status": "matches" if full else "differs",
            "original_rule_id": rule["rule_id"], "determined_by": rule["determined_by"],
            "program": rule["program"], "program_sha256": rule["program_sha256"], "loader": rule["loader"],
            "loader_sha256": rule["loader_sha256"], "journal_format": sv,
            "core_equal": S.core(mod, row) == S.core(mod, issued),
            "whole_equal_as_written": full,
            "whole_equal_failures_ordered": S.canon(S.sort_failures(row)) == S.canon(S.sort_failures(issued)),
            "fields_differing": S.fields_differing(row, issued),
            "recount_row_sha256": S.canon_sha(row),
            "reason": None if full else "the recount under the original rule differs from the issued row"}, row


def build(run, order: int, files: dict) -> tuple[dict, dict]:
    """The file of version 2 for block file blocks/block-<order>.json of the run, and its line of the summary."""
    rel = f"blocks/block-{order:03d}.json"
    data = files[rel]
    doc = json.loads(data.decode("utf-8"))
    asm = S.assemble(files, order)
    ver, row_orig = verify_issued(doc, asm)
    sv = S.journal_format(asm["parsed"])
    mod = S.module_for(sv)
    fx = S.fix_of(mod, asm["parsed"], *S.REF)
    rr = S.rule_rows(fx, doc["block"])
    old, v1 = rr[S.RULE_34]["row"], rr[S.RULE_V1]["row"]
    issued = doc.get("prefix")
    if row_orig is not None:
        ver["hooked_module_pass1_equal"] = S.canon(row_orig) == S.canon(old)
    v1s, iss = S.sort_failures(v1), S.sort_failures(issued)
    diff = S.fields_differing(v1s, iss)
    assess = {"rule_id": S.RULE_V1, "rule": S.RULE_IDS[S.RULE_V1], "row": v1s, "row_sha256": S.canon_sha(v1s),
              "detection_log": S.detection_log(v1), "tainted": rr[S.RULE_V1]["tainted"],
              "applied": rr[S.RULE_V1]["applied"], "fixpoint_pass": rr[S.RULE_V1]["fixpoint_pass"],
              "tasks_in_prefix": S.tasks_brief(rr[S.RULE_V1]["tasks"]),
              "difference_from_issued": {
                  "fields": diff,
                  "pair_outcome": None if (issued or {}).get("pair_outcome_prefix") == v1s.get("pair_outcome_prefix")
                  else [(issued or {}).get("pair_outcome_prefix"), v1s.get("pair_outcome_prefix")],
                  "tasks_against_prefix_3_4": S.P.task_diffs(rr[S.RULE_34]["tasks"], rr[S.RULE_V1]["tasks"],
                                                             ("outcome", "reason_code")),
                  "cause": DIFFERENCE_OF_RULES if diff else None}}
    rows = S.sort_failures(old)
    co = S.P.coordinator(asm["parsed"])
    v2 = {"schema": SCHEMA, "schema_note": SCHEMA_NOTE, "stand_version": run_stand_version(run),
          "stand_version_source": STAND_VERSION_SOURCE, "journal_format": sv,
          "rule_id": S.RULE_34, "rule": S.RULE_IDS[S.RULE_34], "rule_ids": sorted(S.RULE_IDS),
          "rule_program": {"program": ISSUED_PROGRAM, "sha256": tree_sha(ISSUED_PROGRAM),
                           "loader": PROGRAMS.get(sv, (None, None))[0],
                           "loader_sha256": None if PROGRAMS.get(sv, (None,))[0] is None
                           else tree_sha(LOADER_FILES[PROGRAMS[sv][0]]),
                           "recount_module": "evaluate_v36.load_base or evaluate_v35.load_base with final73.SUBST73, "
                                             "prefix74.S5 and prefix74.S4 (identity orders, tasks then overlap); its "
                                             "pass 1 equals the original program (hooked_module_pass1_equal)"},
          "run": run.name, "category": S.category(run), "block": doc["block"], "control": doc.get("control"),
          "order": order, "run_id": doc.get("run_id"), "label": "предварительно",
          "evidence_kind": S.EVIDENCE, "issued_evidence_kind": doc.get("evidence_kind"),
          "input_label": "received_segments" if not asm["problems"] else "received_segments_unverified",
          "inputs": asm["inputs"], "inputs_sha256": S.inputs_sha256(asm["inputs"]),
          "inputs_problems": asm["problems"], "archive": asm["archive_summary"],
          "coordinator_run_id_in_inputs": next((r.get("run_id") for r in co if r.get("event") == "run_start"), None),
          "row": rows, "row_sha256": S.canon_sha(rows), "failure_order": S.FAILURE_ORDER,
          "detection_log": S.detection_log(old),
          "tasks_in_prefix": S.tasks_brief(rr[S.RULE_34]["tasks"]),
          "issued": {"path": f"{run.name}/{rel}", "sha256": S.sha(data), "format": doc.get("format"),
                     "recount": doc.get("recount"), "row_sha256_as_written": S.canon_sha(issued),
                     "note": "the issued file is never changed"},
          "verification_of_issued": ver,
          "assessment_under_new_rule": assess}
    line = {"run": run.name, "category": S.category(run), "control": doc.get("control"), "order": order,
            "v2": f"blocks_v2/{F.out_name(run.name)[:-5]}/block-{order:03d}.json",
            "status": ver["status"], "program": ver.get("loader") or ver.get("program"),
            "core_equal": ver.get("core_equal"), "whole_equal_as_written": ver.get("whole_equal_as_written"),
            "row_equal_issued_as_written": S.canon(rows) == S.canon(issued),
            "issued_pair_outcome": (issued or {}).get("pair_outcome_prefix"),
            "variant1_pair_outcome": v1s.get("pair_outcome_prefix"),
            "variant1_fields_differing_from_issued": diff,
            "inputs_sha256": v2["inputs_sha256"], "row_sha256": v2["row_sha256"]}
    return v2, line


def v2_path(run, order: int) -> Path:
    return V2_DIR / F.out_name(run.name)[:-5] / f"block-{order:03d}.json"


DISPUTED = ("F8", "G8", "F9", "G9")
DISPUTED_RUN = "controls_v37_run/binding-3500"


def compute() -> tuple[dict, dict]:
    """{path of the file of version 2: text} and the summary."""
    texts, lines = {}, []
    v2s = {}
    for run in F.all_runs():
        files = S.block_files(run)
        for k in S.block_file_orders(files):
            v2, line = build(run, k, files)
            texts[v2_path(run, k)] = F.dumps(v2)
            lines.append(line)
            v2s[(run.name, v2["control"])] = v2
    counts = {}
    for x in lines:
        c = counts.setdefault(x["category"], {"files": 0, "status": {}, "program": {}, "core_equal": 0,
                                              "whole_equal_as_written": 0, "row_equal_issued_as_written": 0,
                                              "variant1_changed": []})
        c["files"] += 1
        c["status"][x["status"]] = c["status"].get(x["status"], 0) + 1
        c["program"][x["program"]] = c["program"].get(x["program"], 0) + 1
        c["core_equal"] += bool(x["core_equal"])
        c["whole_equal_as_written"] += bool(x["whole_equal_as_written"])
        c["row_equal_issued_as_written"] += x["row_equal_issued_as_written"]
        if x["variant1_fields_differing_from_issued"]:
            c["variant1_changed"].append(f"{x['run']}:{x['control']}")
    disputed = {}
    for ctl in DISPUTED:
        v2 = v2s[(DISPUTED_RUN, ctl)]
        ver, a = v2["verification_of_issued"], v2["assessment_under_new_rule"]
        disputed[ctl] = {
            "agreement_with_issued_under_original_rule": {k: ver.get(k) for k in (
                "status", "original_rule_id", "loader", "core_equal", "whole_equal_as_written",
                "whole_equal_failures_ordered", "fields_differing")},
            "change_under_new_rule": {"rule_id": a["rule_id"], **a["difference_from_issued"],
                                      "tainted": a["tainted"], "fixpoint_pass": a["fixpoint_pass"],
                                      "tasks_in_prefix": a["tasks_in_prefix"]}}
    summary = {"format": "blockfile75-summary", "evidence_kind": S.EVIDENCE,
               "program": {"name": "blockfile75.py", "sha256": program_sha256()},
               "segments75_sha256": S.program_sha256(), "schema": SCHEMA, "schema_note": SCHEMA_NOTE,
               "rule_ids": S.RULE_IDS, "programs_by_journal_format": {k: v[0] or ISSUED_PROGRAM for k, v in PROGRAMS.items()},
               "run_stand_version": RUN_STAND_VERSION, "stand_version_source": STAND_VERSION_SOURCE,
               "files": len(lines), "by_category": counts, "disputed_blocks": disputed,
               "files_v2": lines}
    return texts, summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    texts, summary = compute()
    stext = F.dumps(summary)
    if a.write:
        for f, t in texts.items():
            f.parent.mkdir(parents=True, exist_ok=True)
            with open(f, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(t)
        OUT.mkdir(exist_ok=True)
        with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(stext)
    if a.check:
        bad = 0
        for f, t in sorted(texts.items()):
            same = f.is_file() and f.read_bytes() == t.encode("utf-8")
            bad += not same
            if not same:
                print(f"DIFFERS: {f.relative_to(HERE).as_posix()}")
        extra = sorted(p for p in V2_DIR.rglob("*") if p.is_file() and p not in texts)
        for p in extra:
            print(f"EXTRA: {p.relative_to(HERE).as_posix()}")
        same = SUMMARY.is_file() and SUMMARY.read_bytes() == stext.encode("utf-8")
        print(f"{len(texts) - bad} of {len(texts)} files of version 2 same; extra {len(extra)}; summary "
              f"{'same' if same else 'DIFFERS'}")
        return 1 if bad or extra or not same else 0
    print(json.dumps({"files": summary["files"], "by_category": summary["by_category"],
                      "disputed": summary["disputed_blocks"]}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
