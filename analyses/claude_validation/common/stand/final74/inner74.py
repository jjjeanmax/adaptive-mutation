"""Order of evaluation inside a block (Codex message 74, item 2): the overlap check of a block (_overlap) before the
tasks of that block, against the old order (tasks, then _overlap), in one pass and under variant 1 (passes of final73
to a fixpoint).  Kept apart from the five traversal orders of final73.

    python -X utf8 -B stand/final74/inner74.py [--write | --check] [--only NAME]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records are recounted (no
live run, no processes, no network).  See FINAL74.md.

Dependence (code reading of the pinned evaluate_v3.py, checked by code_reading() against the file): _overlap takes only
values built before '# 4. outcomes' (by_block, coord, bopen, bclose, mchecks, opens, covered_rec, fnd, known,
rec_by_seq); it never reads fnd, it only adds findings; in the outcomes loop fnd.tainted is read only by _task (line
2757) and _norm (line 2827), which add no finding (line 2356 reads it too, in the output after the loop); the callees of
the loop (_norm_v34 and the closures restart_explained, bound, break_localised passed to _task) add no finding, call no
known() and read no fnd.tainted; in the outcomes loop only _overlap calls known().  So every input of _overlap is
available before the tasks of
its block and no two-stage recount is needed: one more counted substitution s4 (prefix74.S4) moves the call of
_overlap before the side loop when the hook says so (everything else unchanged).  The only dependence the move changes
runs through fnd.tainted: a mark set by _overlap of block b becomes visible to the tasks and norms of the same block.

Base: the frozen loaders with SUBST73 of final73.py and s4 (counted).  Runs: the 22 stored runs of final73 and the copy
S4.  Per run, identity traversal order: old single pass with tasks then overlap (must equal final73 'old') and with
overlap first; variant 1 (fixpoint of final73 passes) under both inner orders (tasks then overlap must equal final73
'final').  Comparison by keys only (final73.compare plus the components of each pair).  Supplement, kept apart: the
overlap-first single pass under the five traversal orders of final73.
Output: out/inner74_<run>.json (--write); --check recomputes every file and compares byte for byte.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAND = HERE.parent
for p in (STAND, STAND / "final73", HERE):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V36  # noqa: E402
import final73 as F  # noqa: E402
import prefix74 as P  # noqa: E402
from prefix74 import canon  # noqa: E402

OUT = HERE / "out"
FORMAT = "inner74-run"
INNER = ("tasks_then_overlap", "overlap_first")
INNER_RULES = {"tasks_then_overlap": "the base as frozen: both tasks of a block (and their norms), then _overlap",
               "overlap_first": "_overlap of the block before its side loop (substitution s4), everything else unchanged"}
MAX_PASSES = F.MAX_PASSES
HI = P.Hooks74()
MI36 = P.load(V36, (P.S4,), HI)
MI35 = P.load(V35, (P.S4,), HI)

# (file, line, text) of the pinned evaluate_v3.py read for the dependence; checked against the file
CITES = (
    (2237, "# 4. outcomes"),
    (2198, "covered_rec = {}"),
    (2214, "covered_rec[k] = r"),
    (2243, "t = _task(k, declared[k], opens.get(k), task_recs.get(k, []), foreign_clock.get(k, []),"),
    (2246, 't["norm"] = _norm(k, declared[k], bopen.get(k[:2]), bclose.get(k[:2]), bopen_ok.get(k[:2], False),'),
    (2254, "ov = _overlap(b, run_id, by_block[b], coord, bopen.get((run_id, b)), bclose.get((run_id, b)), mchecks,"),
    (2255, "opens, covered_rec, fnd, known, lambda c, s: rec_by_seq.get(c, {}).get(s))"),
    (2258, 'comp = [tri[res["regular"]["outcome"]],'),
    (2274, '"pair_outcome_before_integrity": _and3(comp),'),
    (2757, "integrity = clock not in fnd.tainted"),
    (2827, "integrity = (mclock not in fnd.tainted) if mclock else True"),
    (2889, "def _overlap(b, run_id, sides, coord, bo, bc, mchecks, opens, covered_rec, fnd, known=None, named=None):"),
    (2901, 'fnd.add(bo["clock_id"], "readiness", "readiness reply differs from the meter\'s block_open", _eid(ready))'),
    (2923, 'and not known(conf["recipient_clock_id"], b, "coverage", "recipient deadline_covered record", _eid(conf))):'),
    (2929, 'fnd.add(o["clock_id"] if o is not None else None, "coverage",'),
    (2950, 'fnd.add(m["clock_id"], "recomputation", "recorded in_window differs from the readings", _eid(m))'),
    (2958, 'fnd.add(bc["clock_id"], "session_end", "session end reply differs from block_close", _eid(end))'),
)


def _body(text: str, name: str) -> str:
    """The source of one top-level function of the base (from its def to the next top-level line)."""
    m = re.search(rf"^def {name}\(.*?(?=^\S)", text, re.S | re.M)
    return m.group(0)


def _nested_body(text: str, name: str) -> str:
    """The source of one function nested in another (from its def to the next line indented no deeper than the def)."""
    lines = text.split("\n")
    i = next(n for n, s in enumerate(lines) if s.lstrip().startswith(f"def {name}(") and s[:1] == " ")
    ind = len(lines[i]) - len(lines[i].lstrip())
    j = i + 1
    while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > ind):
        j += 1
    return "\n".join(lines[i:j])


# callees of the outcomes loop besides _task, _norm and _overlap: (name, nested in _evaluate)
CALLEES = (("_norm_v34", False), ("restart_explained", True), ("bound", True), ("break_localised", True))


def code_reading() -> dict:
    text = (STAND / V36.BASE_PROGRAM).read_text(encoding="utf-8")
    lines = text.split("\n")
    cites = [{"line": n, "text": t, "found": t in lines[n - 1]} for n, t in CITES]
    ov, task, norm = _body(text, "_overlap"), _body(text, "_task"), _body(text, "_norm")
    loop = text[text.index("    # 4. outcomes"):text.index("    breaks = []")]
    checks = {
        "overlap_reads_fnd_tainted": "fnd.tainted" in ov,
        "overlap_reads_fnd_items": "fnd.items" in ov,
        "overlap_adds_findings": ov.count("fnd.add("),
        "overlap_reads_task_results": any(x in ov for x in ('res[', '["outcome"]', '"norm"')),
        "task_adds_findings": "fnd.add(" in task,
        "norm_adds_findings": "fnd.add(" in norm,
        "callees_of_the_loop": {n: {"adds_findings": "fnd.add(" in s, "calls_known": "known(" in s,
                                    "reads_fnd_tainted": "fnd.tainted" in s, "lines": len(s.split("\n"))}
                                for n, s in ((n, _nested_body(text, n) if nested else _body(text, n))
                                             for n, nested in CALLEES)},
        "fnd_tainted_read_in_file": [i + 1 for i, s in enumerate(lines) if "fnd.tainted" in s],
        "known_called_in_outcomes_loop_outside_overlap": "known(" in loop.replace(
            "opens, covered_rec, fnd, known, lambda", ""),
        "overlap_arguments_assigned_in_outcomes_loop": sorted(
            a for a in ("by_block", "coord", "bopen", "bclose", "mchecks", "opens", "covered_rec", "rec_by_seq")
            if re.search(rf"^\s+{a}(\[[^\]]*\])?\s*=", loop, re.M)),
    }
    first = {nm: text[:text.index(_body(text, nm))].count("\n") + 1 for nm in ("_task", "_norm")}
    span = {nm: range(first[nm], first[nm] + _body(text, nm).count("\n")) for nm in first}
    after = text[:text.index("    breaks = []")].count("\n") + 1
    checks["fnd_tainted_read_where"] = {
        str(n): next((nm for nm, r in span.items() if n in r), "output after the outcomes loop" if n >= after else "other")
        for n in checks["fnd_tainted_read_in_file"]}
    needs = (checks["overlap_reads_fnd_tainted"] or checks["overlap_reads_fnd_items"]
             or checks["overlap_reads_task_results"] or bool(checks["overlap_arguments_assigned_in_outcomes_loop"]))
    return {"program": V36.BASE_PROGRAM, "sha256": V36.BASE_SHA256, "citations": cites,
            "citations_found": all(c["found"] for c in cites), "checks": checks,
            "overlap_needs_task_results": needs, "two_stage_recount_needed": needs,
            "answer": ("_overlap of a block needs no result of _task or _norm of that block: its arguments are built "
                       "before '# 4. outcomes', it never reads fnd and only adds findings; the reverse dependence is "
                       "through fnd.tainted (read in the outcomes loop only by _task line 2757 and _norm line 2827; "
                       "line 2356 reads it in the output after the loop; the callees _norm_v34, restart_explained, "
                       "bound and break_localised neither add findings nor call known() nor read fnd.tainted); the "
                       "pair (lines 2258-2274) "
                       "uses both and is computed after both in either order. One substitution s4 suffices; no "
                       "two-stage recount")}


# ------------------------------------------------------------------ recounts

def recount(run, order: str, pretaint: dict, overlap_first: bool):
    HI.reset(pretaint, order, overlap_first=overlap_first)
    base = MI35 if run.kind == "v35" else MI36
    try:
        res = run.evaluate(base)
        refusal = None
    except (V36.Refused, V35.Refused, base.JoinError) as exc:
        res, refusal = None, {"kind": type(exc).__name__, "text": str(exc)}
    tainted = HI.tainted()
    HI.reset()
    return res, refusal, tainted


def fixpoint(run, order: str, overlap_first: bool):
    pre, passes, first = {}, [], None
    for n in range(1, MAX_PASSES + 1):
        res, refusal, got = recount(run, order, pre, overlap_first)
        if first is None:
            first = (res, refusal)
        passes.append({"pass": n, "pretaint": F.nonempty(pre), "tainted": F.nonempty(got)})
        if refusal is not None or F.nonempty(got) == F.nonempty(pre):
            return passes, first[0], first[1], res, refusal
        pre = got
    raise RuntimeError(f"{run.name}: no fixpoint in {MAX_PASSES} passes")


def lay(run, res, refusal):
    return run.layer(res, refusal) if run.kind in ("v37", "copy") else None


def summary(run, res, refusal) -> dict:
    s = F.summary(run, res, refusal, lay(run, res, refusal))
    s["pair_components"] = {} if res is None else {
        p["block"]: {"control": p["control"], "components": p["components"], "regular": p["regular"],
                     "additional": p["additional"]} for p in res["pairs"]}
    return s


def frozen_part(s: dict) -> dict:
    return {k: v for k, v in s.items() if k != "pair_components"}


def compare(a: dict, b: dict) -> dict:
    out = F.compare(frozen_part(a), frozen_part(b))
    out["pair_components"] = F.diff_maps(a.get("pair_components", {}), b.get("pair_components", {}),
                                         ("components", "regular", "additional"))
    out["identical"] = out["identical"] and not out["pair_components"] and not out["prefix"]
    fa, fb = [canon(x) for x in a["failures"]], [canon(x) for x in b["failures"]]
    out["failures_gained"] = [json.loads(x) for x in sorted(set(fb) - set(fa))]
    out["failures_lost"] = [json.loads(x) for x in sorted(set(fa) - set(fb))]
    out["outcomes_identical"] = (not out["tasks"] and not out["blocks"] and not out["pair_components"]
                                 and out["tainted_equal"] and out["refused_equal"]
                                 and (out.get("v37_credited") or {}).get("equal", True))
    return out


def brief(c: dict) -> dict:
    """The differences of one comparison by tasks, pairs, credited records and prefix rows."""
    tasks, blocks = {}, {}
    for d in c["tasks"]:
        tasks.setdefault(f"{d.get('control')}/{d.get('label')}", []).append(d["field"])
    for d in c["blocks"] + c["pair_components"]:
        blocks.setdefault(d.get("control") or d["key"], []).append(d["field"])
    cr = c.get("v37_credited") or {}
    return {"tasks": {k: sorted(set(v)) for k, v in sorted(tasks.items())},
            "pairs": {k: sorted(set(v)) for k, v in sorted(blocks.items())},
            "credited_lost": cr.get("lost", []), "credited_gained": cr.get("gained", []),
            "prefix_rows": sorted({d.get("control") or d["key"] for d in c["prefix"]}),
            "prefix_fields": sorted({d["field"] for d in c["prefix"] if d["field"]}),
            "failures_gained": c["failures_gained"], "failures_lost": c["failures_lost"],
            "outcomes_identical": c["outcomes_identical"], "identical": c["identical"]}


def evaluate_run(run) -> dict:
    single, fixed = {}, {}
    for inner in INNER:
        res, ref, _ = recount(run, "identity", {}, inner == "overlap_first")
        single[inner] = summary(run, res, ref)
        passes, r1, rf1, rf, rff = fixpoint(run, "identity", inner == "overlap_first")
        fixed[inner] = {"passes": passes, "summary": summary(run, rf, rff),
                        "pass1_equals_single": F.dumps(summary(run, r1, rf1)) == F.dumps(single[inner])}
    f73 = P.final73_of(run)
    c_single = compare(single["tasks_then_overlap"], single["overlap_first"])
    c_fixed = compare(fixed["tasks_then_overlap"]["summary"], fixed["overlap_first"]["summary"])
    c_of_v1 = compare(single["overlap_first"], fixed["tasks_then_overlap"]["summary"])
    sup = {}
    for order in F.ORDERS:
        if order == "identity":
            s = single["overlap_first"]
        else:
            res, ref, _ = recount(run, order, {}, True)
            s = summary(run, res, ref)
        c = compare(single["overlap_first"], s)
        sup[order] = {"rule": F.ORDER_RULES[order], **F.counts(frozen_part(s)),
                      "identical_to_identity": c["identical"],
                      "tasks_differing": sorted({d["key"] for d in c["tasks"]}),
                      "blocks_differing": sorted({d["key"] for d in c["blocks"] + c["pair_components"]})}
    return {
        "format": FORMAT, "evidence_kind": F.EVIDENCE,
        "program": {"name": "inner74.py", "sha256": P.sha(Path(__file__).read_bytes())},
        "prefix74_program_sha256": P.program_sha256(), "final73_program_sha256": F.program_sha256(),
        "base": {"program": V36.BASE_PROGRAM, "sha256": V36.BASE_SHA256,
                 "loader": "evaluate_v35.load_base" if run.kind == "v35" else "evaluate_v36.load_base",
                 "substitutions_frozen": [{"from": a, "to": b, "count": c} for a, b, c in
                                          (V35 if run.kind == "v35" else V36).SUBSTITUTIONS],
                 "substitutions_final73": [{"from": a, "to": b, "count": c} for a, b, c in F.SUBST73],
                 "substitution_s4": {"from": P.S4[0], "to": P.S4[1], "count": P.S4[2]}},
        "frozen_programs_sha256": F.frozen_sha256(),
        "run": run.name, "run_kind": run.kind, "category": P.category(run),
        "construction": F.S4_CONSTRUCTION if run.kind == "copy" else None,
        "inner_orders": INNER_RULES,
        "code_reading": code_reading(),
        "checks": {
            "single_tasks_then_overlap_equals_final73_old": f73 is not None and F.dumps(
                frozen_part(single["tasks_then_overlap"])) == F.dumps(f73["old"]),
            "variant1_tasks_then_overlap_equals_final73_final": f73 is not None and F.dumps(
                frozen_part(fixed["tasks_then_overlap"]["summary"])) == F.dumps(f73["final"]),
            "variant1_identical_under_both_inner_orders": c_fixed["identical"] and F.dumps(
                fixed["tasks_then_overlap"]["summary"]) == F.dumps(fixed["overlap_first"]["summary"]),
            "variant1_outcomes_identical_under_both_inner_orders": c_fixed["outcomes_identical"],
            "pass1_of_each_fixpoint_equals_its_single_pass": all(x["pass1_equals_single"] for x in fixed.values()),
        },
        "counts": {"single": {k: F.counts(frozen_part(v)) for k, v in single.items()},
                   "variant1": {k: {**F.counts(frozen_part(v["summary"])), "passes": len(v["passes"])}
                                for k, v in fixed.items()}},
        "single_pass": {"overlap_first_against_tasks_then_overlap": brief(c_single), "detail": c_single},
        "variant1": {"overlap_first_against_tasks_then_overlap": brief(c_fixed),
                     "passes": {k: v["passes"] for k, v in fixed.items()}},
        "overlap_first_single_against_variant1": brief(c_of_v1),
        "supplement_traversal_orders_overlap_first": {
            "note": "kept apart from the comparison of the inner orders: the overlap-first single pass under the five "
                    "traversal orders of final73, against the overlap-first single pass in the identity order",
            "orders": sup,
            "order_dependent": not all(v["identical_to_identity"] for v in sup.values())},
    }


def file_of(run) -> Path:
    return OUT / ("inner74_" + (F.S4_NAME if run.kind == "copy" else F.out_name(run.name)[:-5]) + ".json")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="name of one run (relative directory, or copy_S4_staggered)")
    a = ap.parse_args(argv)
    bad = 0
    for run in F.all_runs():
        if a.only and run.name != a.only:
            continue
        res = evaluate_run(run)
        text = F.dumps(res)
        f = file_of(run)
        if a.write:
            OUT.mkdir(exist_ok=True)
            with open(f, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        elif a.check:
            same = f.is_file() and f.read_bytes() == text.encode("utf-8")
            bad += not same
            print(f"{'same' if same else 'DIFFERS'}: {f.name}")
            continue
        b = res["single_pass"]["overlap_first_against_tasks_then_overlap"]
        print(f"{run.name}: checks {res['checks']}; counts {res['counts']}; single diff tasks {list(b['tasks'])} pairs "
              f"{list(b['pairs'])} credited lost {b['credited_lost']} prefix {b['prefix_rows']}; v1 identical "
              f"{res['variant1']['overlap_first_against_tasks_then_overlap']['identical']}; supplement order-dependent "
              f"{res['supplement_traversal_orders_overlap_first']['order_dependent']}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
