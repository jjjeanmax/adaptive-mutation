"""Variant 1 applied to every prefix separately (Codex message 74, item 1): the preliminary decision of block b recounted
on the confirmed prefix of b with its own fixpoint of journals without integrity, never with a set of another prefix
or of the final evaluation.

    python -X utf8 -B stand/final74/prefix74.py [--write | --check] [--only NAME]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records are recounted (no
live run, no processes, no network).  See FINAL74.md.

Base.  As in final73.py: the base of 3.4 loaded by the frozen loaders (evaluate_v36.load_base; evaluate_v35.load_base for
the run of 3.5) with the three substitutions SUBST73 of final73.py (imported read-only) and one more counted substitution
of this program:
* s5: in prefix_outcomes the call of _evaluate for the row of block b goes through the hook prefix_call(b, cut, thunk),
  which runs the same call unchanged, keeps a copy of the cut and the result, and tells the hook after_findings (s1)
  which prefix is recounted.  In a prefix call the hook adds to fnd.tainted the set given for that block only.
prefix_outcomes is called directly on the loaded journals (as evaluate_journals does, on a JSON copy), never through
the final evaluation: the pre-taint of a prefix never reaches the final evaluation nor the check of the block files.

Per run and block b: (i) the issued decision: the row 'prefix' of blocks/block-NNN.json written by the coordinator at
block_end; (ii) the row under the old rule (pass 1, no pre-taint): must equal byte for byte the row of prefix_outcomes of
the frozen module and of the stored evaluation.json; (iii) the row under variant 1 for that prefix: pass j+1 pre-taints
the set found by pass j of the same prefix, until the set read equals the set given; (iv) the final evaluation of
final73 (final73/out).  Differences (ii)-(i): archive (final journals against stored segments); (iii)-(ii): rule;
(iv)-(iii): later information.  Rows (ii) and (iii) are those of the archive truncated at the cut the base builds for
the prefix of b (coordinator up to block_end(b), other journals up to their credited boundary), recounted alone with
its own fixpoint (correction of 24.12.2026, FINAL74.md sec. 10): only records delivered to that decision are read.  The
rows of the whole archive (whose lists journals_left_out and links_not_checked_without_boundary name journals of the
whole archive) are kept apart as the reproduction of the base's prefix row (pass 1) and compared with them.  Stored
segments: for every block file, the archive of the verified stored segments of blocks 1..b (the archive the base's
check_block_files recounts, captured from it) recounted by both rules, against the issued decision and the per-prefix
rows.  Shared prefix (b): the original second run of 3.6 against the copy S4 of final73.  Orders: the five orders of
final73 (s2, s3 act in every call of _evaluate), per-prefix rows and apart whole-archive rows.
Output: out/prefix74_<run>.json (--write); --check recomputes every file and compares byte for byte.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAND = HERE.parent
for p in (STAND, STAND / "final73"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V36  # noqa: E402
import evaluate_v37 as L37  # noqa: E402
import final73 as F  # noqa: E402

OUT = HERE / "out"
FORMAT = "prefix74-run"
EVIDENCE = F.EVIDENCE
LABEL = F.LABEL
SIDES = F.SIDES
DEFINITE = F.DEFINITE
PAIR_DEFINITE = ("success", "not_successful")
MAX_PASSES = 10
ORDERS = F.ORDERS
S5_FROM = ('            pres = _evaluate(cut, service_checks=True, registration="block", available=known, missing=missing,\n'
           '                             record_missing_clocks=frozenset((whole | lost) - svc))\n')
S5_TO = ('            pres = _F74.prefix_call(b, cut, lambda: _evaluate(cut, service_checks=True, registration="block",\n'
         '                                                              available=known, missing=missing,\n'
         '                                                              record_missing_clocks=frozenset((whole | lost) - svc)))\n')
S5 = (S5_FROM, S5_TO, 1)
_CALL = ("_overlap(b, run_id, by_block[b], coord, bopen.get((run_id, b)), bclose.get((run_id, b)), mchecks,\n"
         "                      opens, covered_rec, fnd, known, lambda c, s: rec_by_seq.get(c, {}).get(s))\n")
_SIDE_LOOP = (
    "        for side in _F73.side_order(SIDES):\n"
    "            k = by_block[b][side]\n"
    "            t = _task(k, declared[k], opens.get(k), task_recs.get(k, []), foreign_clock.get(k, []),\n"
    "                      rclocks, clocks, digests, successors, restart_explained, fnd, open_ok[k], bound,\n"
    "                      break_localised)\n"
    '            t["norm"] = _norm(k, declared[k], bopen.get(k[:2]), bclose.get(k[:2]), bopen_ok.get(k[:2], False),\n'
    "                              window.get(k, []), outside.get(k, []), clocks, fnd, w_slots)\n"
    "            if v34:\n"
    '                _norm_v34(t["norm"], b in v34_out["changed"], v34_out["missing_reasons"])\n'
    '            t = {"control": blocks[b]["control"], "side": side, "key": dict(zip(KEY, k)),\n'
    '                 "parts_declared": declared[k]["parts"], "request_ids_declared": declared[k]["request_ids"], **t}\n'
    "            tasks.append(t)\n"
    "            res[side] = t\n")
# s4 (inner74.py): the _overlap call of the block before its side loop when the hook says so; else at its old place
S4 = (_SIDE_LOOP + "        ov = " + _CALL,
      "        if _F74.overlap_first:\n            ov = " + _CALL.replace("\n    ", "\n        ") + _SIDE_LOOP
      + "        if not _F74.overlap_first:\n            ov = " + _CALL.replace("\n    ", "\n        "), 1)
RULE = ("variant 1 for every prefix (Codex message 74): the row of block b is recounted by prefix_outcomes of the base on "
        "the confirmed prefix of b (same cut, same available restriction); pass 1 has no pre-taint (the old rule); pass "
        "j+1 adds to fnd.tainted of that prefix the set of journals without integrity found by pass j of the same "
        "prefix, until the set read equals the set given; never a set of another prefix or of the final evaluation; a "
        "task on a recipient clock of that set is unknown (journal_integrity), a norm of a meter clock of that set is "
        "never held; the issued decision (block file written at block_end) is reported as recorded")


# ------------------------------------------------------------------ hooks and loading

class Hooks74(F.Hooks):
    """The state the substitutions of final73 (s1-s3) and of this work (s4, s5) read: module globals _F73 and _F74."""

    def reset(self, pretaint=None, order="identity", prefix_pretaint=None, overlap_first=False, keep_cut=False):
        super().reset(pretaint, order)
        self.prefix_pretaint = {b: frozenset(v) for b, v in (prefix_pretaint or {}).items()}
        self.overlap_first = overlap_first
        self.keep_cut = keep_cut
        self.current = None
        self.prefix = {}          # block -> {"cut", "result", "fnd", "refused"}
        self.applied = []         # (block, sorted set added) in call order

    def after_findings(self, fnd, service_checks, registration, available):
        if available is None:                     # a final evaluation: exactly as final73 (never in prefix74)
            return super().after_findings(fnd, service_checks, registration, available)
        if self.current is None:                  # a prefix recount not announced by s5: never pre-tainted
            return
        cap = self.prefix[self.current]
        if "fnd" in cap:
            raise RuntimeError(f"two evaluations of the prefix of block {self.current}")
        pre = self.prefix_pretaint.get(self.current, frozenset())
        fnd.tainted |= pre
        self.applied.append((self.current, sorted(pre)))
        cap["fnd"] = fnd

    def prefix_call(self, b, cut, thunk):
        if b in self.prefix:
            raise RuntimeError(f"two prefix recounts of block {b} in one call of prefix_outcomes")
        cap = self.prefix[b] = {"cut": json.loads(json.dumps(cut)) if self.keep_cut else None}
        self.current = b
        try:
            res = thunk()
        except Exception as exc:                  # JoinError: kept, re-raised (the base reports join_refused)
            cap["refused"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self.current = None
        cap["result"] = res
        return res


H = Hooks74()


def load(prog, extra, hooks):
    """The base loaded by prog.load_base itself with SUBST73 and the extra substitutions after the frozen ones (each
    counted by the loader); the loader's tuple is restored afterwards."""
    with F.patched(prog, SUBSTITUTIONS=tuple(prog.SUBSTITUTIONS) + F.SUBST73 + tuple(extra)):
        mod = prog.load_base()
    mod._F73 = hooks
    mod._F74 = hooks
    return mod


MP36 = load(V36, (S5,), H)
MP35 = load(V35, (S5,), H)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon(x) -> str:
    return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canon_sha(x) -> str:
    return sha(canon(x).encode("utf-8"))


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


# ------------------------------------------------------------------ one call of prefix_outcomes, the fixpoint

def module_of(run):
    return MP35 if run.kind == "v35" else MP36


def frozen_of(run):
    return V35.M if run.kind == "v35" else V36.M


def journals_of(run) -> dict:
    """The parsed journals as the assembly of the run reads them (the loader's own load_dir), or the copy."""
    if run.kind == "copy":
        return run.journals()
    return module_of(run).load_dir(run.evdir)[0]


def task_summary(t) -> dict:
    cond = t.get("conditions") or {}
    return {"control": t["control"], "label": LABEL[t["side"]], "side": t["side"], "outcome": t["outcome"],
            "reason_code": t.get("reason_code"), "conditions": cond, "failed_conditions": t.get("failed_conditions"),
            "recipient_clock_id": t.get("recipient_clock_id"),
            "recipient_clock_valid": all(cond.get(c) for c in L37.VALID_CLOCK),
            "planned_norm": t["norm"]["planned"]["state"] if "norm" in t else None}


def prefix_pass(mod, journals: dict, pre: dict, order: str, keep_cut=False):
    """One call of prefix_outcomes with the given per-block sets: (rows by block, capture by block)."""
    H.reset(order=order, prefix_pretaint=pre, keep_cut=keep_cut)
    try:
        out = mod.prefix_outcomes(json.loads(json.dumps(journals)))
        caps = {}
        for b, cap in H.prefix.items():
            res = cap.get("result")
            caps[b] = {"tainted": sorted(cap["fnd"].tainted) if "fnd" in cap else None,
                       "applied": sorted(H.prefix_pretaint.get(b, ())),
                       "refused": cap.get("refused"),
                       "cut": cap["cut"],
                       "tasks": None if res is None else {F.tkey(t): task_summary(t) for t in res["tasks"]
                                                          if t["key"]["block"] == b},
                       "journals_without_integrity": None if res is None
                       else res["integrity"]["journals_without_integrity"]}
        applied = list(H.applied)
    finally:
        H.reset()
    return {x["block"]: x for x in out["blocks"]}, caps, applied


class Fix:
    """Passes of every prefix of one archive under one order (pass 1 = the old rule)."""

    def __init__(self, mod, journals, order="identity", keep_cut=False):
        pre, self.passes = {}, []
        for n in range(1, MAX_PASSES + 1):
            rows, caps, applied = prefix_pass(mod, journals, pre, order, keep_cut=keep_cut and n == 1)
            got = {b: c["tainted"] for b, c in caps.items() if c["tainted"] is not None}
            self.passes.append({"pass": n, "given": {b: sorted(v) for b, v in pre.items()}, "found": got,
                                "applied": applied})
            if n == 1:
                self.rows1, self.caps1 = rows, caps
            if all(got[b] == sorted(pre.get(b, ())) for b in got):
                self.rows, self.caps = rows, caps
                break
            pre = {b: v for b, v in got.items()}
        else:
            raise RuntimeError(f"no fixpoint of the prefixes in {MAX_PASSES} passes")
        self.fixpoint_pass = {}
        for b in self.caps:
            if self.caps[b]["tainted"] is None:
                continue
            self.fixpoint_pass[b] = next(p["pass"] for p in self.passes
                                         if p["found"].get(b) == p["given"].get(b, []))

    def own_sets_only(self) -> bool:
        """Every set added in pass j+1 to the prefix of b is the set found by pass j of the prefix of b."""
        for j in range(1, len(self.passes)):
            prev, cur = self.passes[j - 1], self.passes[j]
            for b, added in cur["applied"]:
                if added != prev["found"].get(b, []):
                    return False
        return all(added == [] for _, added in self.passes[0]["applied"])


# ------------------------------------------------------------------ summaries

def row_summary(row) -> dict:
    if row is None:
        return None
    return {"status": row.get("status"), "pair_outcome_prefix": row.get("pair_outcome_prefix"),
            "reason_codes": row.get("reason_codes"), "failure_kinds": row.get("failure_kinds"),
            "integrity_accepted": row.get("integrity_accepted"), "canonical_sha256": canon_sha(row)}


LIST_FIELDS = ("failures", "links_not_checked_without_boundary")


def order_free(row):
    """The row with the lists whose order follows the order of evaluation (findings, links not checked) sorted by their
    canonical JSON; everything else unchanged."""
    if row is None:
        return None
    out = dict(row)
    for f in LIST_FIELDS:
        if isinstance(out.get(f), list):
            out[f] = sorted(out[f], key=canon)
    if isinstance(out.get("known_links"), dict):
        out["known_links"] = order_free(out["known_links"])
    return out


def core(mod, row) -> dict:
    return {k: (row or {}).get(k) for k in mod.BLOCK_CORE}


def fields_differing(a, b) -> list:
    a, b = a or {}, b or {}
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


def coverage_accepted(row, block, decl, ccs) -> dict | None:
    """The rule of evaluate_v37.prefix_rows (lines 450-457): a row 'confirmed', one coverage_confirmed of the task, and
    its event id not among the coverage failures of the row."""
    if row is None:
        return None
    fail = {f.get("event_id") for f in row.get("failures") or [] if f.get("kind") == "coverage"}
    out = {}
    for side in SIDES:
        task = decl.get((block, side))
        if task is None:
            continue
        mine = [c for c in ccs if c.get("block") == block and c.get("task") == task]
        out[LABEL[side]] = (row.get("status") == "confirmed" and len(mine) == 1
                            and f"{mine[0].get('clock_id')}:{mine[0].get('seq')}" not in fail)
    return out


def with_valid_clock(acc, tasks) -> dict | None:
    if acc is None:
        return None
    valid = {t["label"]: t["recipient_clock_valid"] for t in (tasks or {}).values()}
    return {lab: bool(ok and valid.get(lab)) for lab, ok in acc.items()}


def coordinator(journals):
    name = next((n for n, recs in sorted(journals.items())
                 if isinstance(recs, list) and recs and isinstance(recs[0], dict) and recs[0].get("role") == "coordinator"),
                None)
    return [r for r in journals.get(name, []) if isinstance(r, dict)]


def task_diffs(a: dict | None, b: dict | None, fields=("outcome", "reason_code", "conditions", "failed_conditions")):
    out = []
    a, b = a or {}, b or {}
    for k in sorted(set(a) | set(b)):
        x, y = a.get(k), b.get(k)
        if x is None or y is None:
            out.append({"key": k, "field": None, "before": x is not None, "after": y is not None})
            continue
        for f in fields:
            if x.get(f) != y.get(f):
                out.append({"key": k, "control": x["control"], "label": x["label"], "field": f,
                            "before": x.get(f), "after": y.get(f)})
    return out


def final73_of(run) -> dict | None:
    f = F.file_of(run)
    return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else None


def block_docs(run) -> dict:
    if run.kind == "copy" or not (run.evdir / "blocks").is_dir():
        return {}
    return {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((run.evdir / "blocks").glob("block-*.json"))}


def category(run) -> str:
    if run.kind == "copy":
        return "copy_in_memory"
    return "stored_test_copy" if "/tamper/" in run.name else "original"


# ------------------------------------------------------------------ one run

CACHE = {}


def fixes(run, journals):
    """Fixpoints of every prefix of the whole archive under the five orders (cuts of pass 1 kept), cached per process.
    The whole-archive row of a block reproduces the base's prefix row; it is not the per-prefix decision (see
    per_prefix): it lists journals of the whole archive outside the prefix."""
    if run.name not in CACHE:
        mod = module_of(run)
        CACHE[run.name] = {o: Fix(mod, journals, o, keep_cut=True) for o in ORDERS}
    return CACHE[run.name]


def per_prefix(run, fx):
    """The per-prefix decision: for every block b with a prefix recount, the archive truncated at the cut the base
    builds for b (identity order) recounted alone, both rules, own fixpoint, under each of the five orders.  Only
    records delivered to that decision are read; no list depends on the continuation of the archive."""
    key = run.name + "|per_prefix"
    if key not in CACHE:
        mod = module_of(run)
        cuts = {b: c["cut"] for b, c in fx["identity"].caps1.items() if c["cut"] is not None}
        CACHE[key] = {o: {b: Fix(mod, cut, o) for b, cut in cuts.items()} for o in ORDERS}
    return CACHE[key]


class Row:
    """Rows of block b in one order: the per-prefix rows when the base recounts the prefix of b, else the whole-archive
    row (no prefix recount: no preliminary outcome, the same under both rules)."""

    def __init__(self, b, whole, pp):
        tf = pp.get(b)
        self.source = "truncated_archive" if tf is not None else "whole_archive_no_prefix_recount"
        src = tf if tf is not None else whole
        self.old, self.v1 = src.rows1.get(b), src.rows.get(b)
        self.c1, self.cf = src.caps1.get(b), src.caps.get(b)
        self.fixpoint_pass = src.fixpoint_pass.get(b)
        self.own = src.own_sets_only()
        self.passes = len(src.passes)


# ------------------------------------------------------------------ the archive of the stored segments

HC = Hooks74()
MC36 = load(V36, (), HC)
MC35 = load(V35, (), HC)


def segment_archives(run) -> dict:
    """The archive of the verified stored segments of blocks 1..b, for every block file: exactly the archive the base's
    check_block_files recounts (captured from its call prefix_outcomes(parsed, only=b) in a final evaluation by a
    separate module loaded with SUBST73 only): {"route", "archives": {block: archive}}; no archive for a run without
    blocks/ (and for the copy)."""
    if run.kind == "copy" or not (run.evdir / "blocks").is_dir():
        return {"route": None, "archives": {}}
    key = run.name + "|segments"
    if key not in CACHE:
        mc = MC35 if run.kind == "v35" else MC36
        got, orig = {}, mc.prefix_outcomes

        def capture(journals, only=None):
            if only is not None:
                got[only] = json.loads(json.dumps(journals))
            return orig(journals, only=only)

        mc.prefix_outcomes = capture
        HC.reset()
        route = "final evaluation"
        try:
            try:
                run.evaluate(mc)
            except (V36.Refused, V35.Refused, mc.JoinError) as exc:
                # the final evaluation refuses before the check of the block files: the same check_block_files is
                # called directly on the loaded journals and the files under blocks/ (only its capture is used)
                route = f"direct call of check_block_files (the final evaluation refuses: {type(exc).__name__})"
                got.clear()
                j, _, raw, _ = mc.load_dir(run.evdir, with_raw=True)
                rid = next((r.get("run_id") for r in coordinator(j) if r.get("event") == "run_start"), None)
                res = {"run_id": rid, "placement": None, "evidence_kind": None,
                       "prefix": orig(json.loads(json.dumps(j)))}
                mc.check_block_files(mc.read_blocks(run.evdir), j, raw, res)
        finally:
            mc.prefix_outcomes = orig
            HC.reset()
        CACHE[key] = {"route": route, "archives": got}
    return CACHE[key]


def against(a, b, mod, ta=None, tb=None, tasks=False) -> dict:
    out = {"full_equal": canon(a) == canon(b), "core_equal": core(mod, a) == core(mod, b),
           "fields_differing": fields_differing(a, b)}
    if tasks:
        out["tasks_equal"] = canon(ta) == canon(tb)
    return out


def evaluate_run(run) -> dict:
    mod, frozen = module_of(run), frozen_of(run)
    journals = journals_of(run)
    fx = fixes(run, journals)
    whole = fx["identity"]
    pp = per_prefix(run, fx)
    segs = segment_archives(run)
    co = coordinator(journals)
    ctl = {r["block"]: r.get("control") for r in co if r.get("event") == "declare_block"}
    order_of = {r["block"]: r.get("order", 0) for r in co if r.get("event") == "declare_block"}
    decl = {(r.get("block"), r.get("side")): r.get("task") for r in co if r.get("event") == "declare"}
    ccs = [r for r in co if r.get("event") == "coverage_confirmed"]
    frozen_rows = {x["block"]: x for x in frozen.prefix_outcomes(json.loads(json.dumps(journals)))["blocks"]}
    stored_rows = None
    if run.kind != "copy" and (run.evdir / "evaluation.json").is_file():
        ev = json.loads((run.evdir / "evaluation.json").read_text(encoding="utf-8"))
        stored_rows = {x["block"]: x for x in ev["prefix"]["blocks"]}
    docs = block_docs(run)
    f73 = final73_of(run)
    fin = None if f73 is None else f73["final"]
    blocks = sorted(whole.rows1, key=lambda b: order_of.get(b, 0))
    rows = {o: {b: Row(b, fx[o], pp[o]) for b in blocks} for o in ORDERS}
    ident = rows["identity"]
    rows_out, loss_blocks, loss_tasks = [], [], []
    rep = {"rows": len(blocks), "equal_frozen": 0, "equal_stored": 0, "stored_rows": 0,
           "block_files": 0, "core_equal_issued": 0, "full_equal_issued": 0}
    trunc = {"rows": 0, "full_equal_old": 0, "full_equal_v1": 0, "core_equal_old": 0, "core_equal_v1": 0,
             "tasks_equal_old": 0, "tasks_equal_v1": 0, "issued_compared": 0, "issued_full_equal": 0,
             "issued_core_equal": 0, "fields_differing": {}}
    seg = {"route": segs["route"], "block_files": 0, "captured": 0, "old_full_equal_issued": 0, "old_core_equal_issued": 0,
           "old_full_equal_per_prefix": 0, "old_full_equal_v1": 0, "v1_full_equal_per_prefix": 0, "v1_core_equal_per_prefix": 0,
           "v1_tasks_equal_per_prefix": 0, "v1_pair_outcome_equal_per_prefix": 0, "not_captured": []}
    changed = {"issued_to_old": [], "old_to_v1": [], "v1_to_final": [], "v1_to_final_without_preliminary_outcome": []}
    for b in blocks:
        x0 = ident[b]
        old, v1, c1, cf = x0.old, x0.v1, x0.c1, x0.cf
        w_old, w_v1 = whole.rows1[b], whole.rows[b]
        wc1, wcf = whole.caps1.get(b), whole.caps.get(b)
        rel = f"block-{order_of.get(b, 0):03d}.json"
        doc = docs.get(rel)
        issued = (doc or {}).get("prefix") if doc is not None else None
        r = {"block": b, "control": ctl.get(b), "order": order_of.get(b),
             "file": f"blocks/{rel}" if doc is not None else None, "per_prefix_input": x0.source}
        # reproduction of pass 1 (the whole archive, against the frozen base)
        rep["equal_frozen"] += canon(w_old) == canon(frozen_rows.get(b))
        repro = {"input": "whole archive (reproduction of the base's prefix row)",
                 "equal_frozen_prefix_outcomes": canon(w_old) == canon(frozen_rows.get(b))}
        if stored_rows is not None:
            rep["stored_rows"] += 1
            repro["equal_stored_evaluation_json"] = canon(w_old) == canon(stored_rows.get(b))
            rep["equal_stored"] += repro["equal_stored_evaluation_json"]
        if issued is not None:
            rep["block_files"] += 1
            repro["core_equal_issued"] = core(mod, w_old) == core(mod, issued)
            repro["full_equal_issued"] = canon(w_old) == canon(issued)
            repro["fields_differing_from_issued"] = fields_differing(w_old, issued)
            repro["core_fields_differing_from_issued"] = fields_differing(core(mod, w_old), core(mod, issued))
            rep["core_equal_issued"] += repro["core_equal_issued"]
            rep["full_equal_issued"] += repro["full_equal_issued"]
        r["pass1_reproduction"] = repro
        # the four decisions, kept apart: (i) issued, (ii) old rule and (iii) variant 1 on the prefix alone, (iv) final
        t_old = None if c1 is None else c1["tasks"]
        t_v1 = None if cf is None else cf["tasks"]
        acc_issued = coverage_accepted(issued, b, decl, ccs)
        acc_old, acc_v1 = coverage_accepted(old, b, decl, ccs), coverage_accepted(v1, b, decl, ccs)
        r["issued"] = None if issued is None else {**row_summary(issued), "coverage_accepted": acc_issued}
        r["old_rule"] = {**row_summary(old), "prefix_tainted": None if c1 is None else c1["tainted"],
                         "tasks": t_old, "coverage_accepted": acc_old,
                         "coverage_accepted_with_valid_clock": with_valid_clock(acc_old, t_old)}
        r["variant1"] = {**row_summary(v1), "pretaint": None if cf is None else cf["applied"],
                         "tainted": None if cf is None else cf["tainted"],
                         "fixpoint_pass": x0.fixpoint_pass, "tasks": t_v1, "coverage_accepted": acc_v1,
                         "coverage_accepted_with_valid_clock": with_valid_clock(acc_v1, t_v1)}
        r["whole_archive"] = {
            "note": "the rows of the whole archive: the base's prefix row (pass 1) and its fixpoint; their lists of "
                    "journals outside the prefix are built from the whole archive, so they are no preliminary decision",
            "old_rule": {**row_summary(w_old), "prefix_tainted": None if wc1 is None else wc1["tainted"]},
            "variant1": {**row_summary(w_v1), "tainted": None if wcf is None else wcf["tainted"],
                         "fixpoint_pass": whole.fixpoint_pass.get(b)}}
        if fin is None:
            r["final73"] = None
        elif fin.get("refused"):
            r["final73"] = {"refused": True, "text": (fin.get("refusal") or {}).get("text")}
        else:
            fb = fin["blocks"].get(b) or {}
            ft = {k: {kk: t.get(kk) for kk in ("control", "label", "outcome", "reason_code", "conditions",
                                                 "failed_conditions")}
                  for k, t in fin["tasks"].items() if k.split("|")[1] == b}
            credited = None
            if fin.get("v37") is not None:
                credited = {lab: fin["v37"]["tasks"].get(f"{ctl.get(b)}/{lab}", {}).get("credited") for lab in ("A", "B")}
            r["final73"] = {"pair_outcome": fb.get("pair_outcome"), "tasks": ft, "credited_v37": credited}
        # differences, by keys
        d = {}
        if issued is not None:
            d["issued_to_old"] = {"cause": "archive: the final journals (cut at the prefix) against the stored "
                                           "segments, same rule",
                                  "fields": fields_differing(old, issued),
                                  "core_fields": fields_differing(core(mod, old), core(mod, issued)),
                                  "pair_outcome": None if issued.get("pair_outcome_prefix") == old.get("pair_outcome_prefix")
                                  else [issued.get("pair_outcome_prefix"), old.get("pair_outcome_prefix")],
                                  "coverage_accepted": None if acc_issued == acc_old else [acc_issued, acc_old],
                                  "tasks": "the block file holds no task outcomes"}
            if d["issued_to_old"]["core_fields"]:
                changed["issued_to_old"].append(ctl.get(b))
        d["old_to_v1"] = {"cause": "rule: the same records of the prefix",
                          "fields": fields_differing(old, v1),
                          "pair_outcome": None if old.get("pair_outcome_prefix") == v1.get("pair_outcome_prefix")
                          else [old.get("pair_outcome_prefix"), v1.get("pair_outcome_prefix")],
                          "tasks": task_diffs(t_old, t_v1),
                          "coverage_accepted": None if acc_old == acc_v1 else [acc_old, acc_v1],
                          "coverage_accepted_with_valid_clock": None if with_valid_clock(acc_old, t_old) == with_valid_clock(acc_v1, t_v1)
                          else [with_valid_clock(acc_old, t_old), with_valid_clock(acc_v1, t_v1)]}
        if d["old_to_v1"]["fields"] or d["old_to_v1"]["tasks"]:
            changed["old_to_v1"].append(ctl.get(b))
        if r["final73"] is not None and not r["final73"].get("refused"):
            fp = r["final73"]["pair_outcome"]
            confirmed = v1.get("status") == "confirmed"
            d["v1_to_final"] = {"cause": "later information: records after block_end of this block, same rule"
                                if confirmed else f"no preliminary outcome: the row of the prefix is {v1.get('status')}",
                                "pair_outcome": None if fp == v1.get("pair_outcome_prefix")
                                else [v1.get("pair_outcome_prefix"), fp],
                                "tasks": task_diffs(t_v1, r["final73"]["tasks"], ("outcome", "reason_code"))
                                if t_v1 is not None else None}
            if d["v1_to_final"]["pair_outcome"] or d["v1_to_final"]["tasks"]:
                changed["v1_to_final" if confirmed else "v1_to_final_without_preliminary_outcome"].append(ctl.get(b))
        r["differences"] = d
        # new loss of definiteness (preliminary outcome of the block itself, rows 'confirmed')
        if old.get("status") == "confirmed" and old.get("pair_outcome_prefix") in PAIR_DEFINITE \
                and v1.get("pair_outcome_prefix") not in PAIR_DEFINITE:
            loss_blocks.append({"block": b, "control": ctl.get(b), "old": old.get("pair_outcome_prefix"),
                                "variant1": v1.get("pair_outcome_prefix")})
        if old.get("status") == "confirmed":
            for k, t in sorted((t_old or {}).items()):
                u = (t_v1 or {}).get(k) or {}
                if t["outcome"] in DEFINITE and u.get("outcome") not in DEFINITE:
                    loss_tasks.append({"key": k, "control": t["control"], "label": t["label"], "old": t["outcome"],
                                       "variant1": u.get("outcome"), "reason_code": u.get("reason_code")})
        # the per-prefix rows (truncated archive) against the whole-archive rows, and against the issued decision
        if x0.source == "truncated_archive":
            x = {"journals": sorted(wc1["cut"]),
                 "cut_identical_under_five_orders": all(canon((fx[o].caps1.get(b) or {}).get("cut")) == canon(wc1["cut"])
                                                        for o in ORDERS),
                 "old": against(old, w_old, mod, t_old, None if wc1 is None else wc1["tasks"], tasks=True),
                 "variant1": {**against(v1, w_v1, mod, t_v1, None if wcf is None else wcf["tasks"], tasks=True),
                              "fixpoint_pass_whole_archive": whole.fixpoint_pass.get(b)}}
            trunc["rows"] += 1
            for rule in ("old", "variant1"):
                tag = "old" if rule == "old" else "v1"
                trunc[f"full_equal_{tag}"] += x[rule]["full_equal"]
                trunc[f"core_equal_{tag}"] += x[rule]["core_equal"]
                trunc[f"tasks_equal_{tag}"] += x[rule]["tasks_equal"]
                for f in x[rule]["fields_differing"]:
                    trunc["fields_differing"][f] = trunc["fields_differing"].get(f, 0) + 1
            if issued is not None:
                x["old_against_issued"] = against(old, issued, mod)
                trunc["issued_compared"] += 1
                trunc["issued_full_equal"] += x["old_against_issued"]["full_equal"]
                trunc["issued_core_equal"] += x["old_against_issued"]["core_equal"]
            r["truncated_archive"] = x
        else:
            r["truncated_archive"] = None
        # the archive of the stored segments of blocks 1..b (what the coordinator stored at block_end)
        if issued is not None:
            seg["block_files"] += 1
            parsed = segs["archives"].get(b)
            if parsed is None:
                seg["not_captured"].append(ctl.get(b))
                r["stored_segments"] = None
            else:
                seg["captured"] += 1
                sf = Fix(mod, parsed, "identity")
                s_old, s_v1 = sf.rows1.get(b), sf.rows.get(b)
                s_t1, s_tv = (sf.caps1.get(b) or {}).get("tasks"), (sf.caps.get(b) or {}).get("tasks")
                y = {"journals": sorted(parsed),
                     "old_rule": {**row_summary(s_old), "prefix_tainted": (sf.caps1.get(b) or {}).get("tainted")},
                     "variant1": {**row_summary(s_v1), "tainted": (sf.caps.get(b) or {}).get("tainted"),
                                  "fixpoint_pass": sf.fixpoint_pass.get(b),
                                  "tasks_outcomes": None if s_tv is None else
                                  {t["label"]: t["outcome"] for t in s_tv.values()}},
                     "own_sets_only": sf.own_sets_only(),
                     "old_against_variant1": against(s_old, s_v1, mod, s_t1, s_tv, tasks=True),
                     "old_against_issued": against(s_old, issued, mod),
                     "old_against_per_prefix": against(s_old, old, mod, s_t1, t_old, tasks=True),
                     "variant1_against_per_prefix": against(s_v1, v1, mod, s_tv, t_v1, tasks=True)}
                seg["old_full_equal_issued"] += y["old_against_issued"]["full_equal"]
                seg["old_core_equal_issued"] += y["old_against_issued"]["core_equal"]
                seg["old_full_equal_per_prefix"] += y["old_against_per_prefix"]["full_equal"]
                seg["old_full_equal_v1"] += y["old_against_variant1"]["full_equal"] and y["old_against_variant1"]["tasks_equal"]
                seg["v1_full_equal_per_prefix"] += y["variant1_against_per_prefix"]["full_equal"]
                seg["v1_core_equal_per_prefix"] += y["variant1_against_per_prefix"]["core_equal"]
                seg["v1_tasks_equal_per_prefix"] += y["variant1_against_per_prefix"]["tasks_equal"]
                seg["v1_pair_outcome_equal_per_prefix"] += (
                    (s_v1 or {}).get("pair_outcome_prefix") == v1.get("pair_outcome_prefix"))
                r["stored_segments"] = y
        else:
            r["stored_segments"] = None
        rows_out.append(r)
    # orders: per-prefix rows of both rules against the identity order, by block; whole-archive rows apart
    inv = {}
    for o in ORDERS:
        f = rows[o]

        def differing(attr, rowsof=f, base=ident, norm=lambda z: z):
            return [ctl.get(b) for b in blocks
                    if canon(norm(getattr(rowsof[b], attr))) != canon(norm(getattr(base[b], attr)))]

        def tasks_of(x, which):
            return (getattr(x, which) or {}).get("tasks")

        inv[o] = {"rule": F.ORDER_RULES[o],
                  "old_blocks_differing": differing("old"),
                  "variant1_blocks_differing": differing("v1"),
                  "old_fields_differing": {ctl.get(b): fields_differing(f[b].old, ident[b].old) for b in blocks
                                           if canon(f[b].old) != canon(ident[b].old)},
                  "variant1_fields_differing": {ctl.get(b): fields_differing(f[b].v1, ident[b].v1) for b in blocks
                                                if canon(f[b].v1) != canon(ident[b].v1)},
                  "old_blocks_differing_beyond_list_order": differing("old", norm=order_free),
                  "variant1_blocks_differing_beyond_list_order": differing("v1", norm=order_free),
                  "old_tasks_differing": [ctl.get(b) for b in blocks
                                          if canon(tasks_of(f[b], "c1")) != canon(tasks_of(ident[b], "c1"))],
                  "variant1_tasks_differing": [ctl.get(b) for b in blocks
                                               if canon(tasks_of(f[b], "cf")) != canon(tasks_of(ident[b], "cf"))],
                  "old_pair_outcome": {ctl.get(b): f[b].old.get("pair_outcome_prefix") for b in blocks},
                  "variant1_pair_outcome": {ctl.get(b): f[b].v1.get("pair_outcome_prefix") for b in blocks},
                  "variant1_passes_max": max([f[b].passes for b in blocks] or [0]),
                  "own_sets_only": all(f[b].own for b in blocks),
                  "whole_archive_old_blocks_differing": [ctl.get(b) for b in blocks
                                                         if canon(fx[o].rows1.get(b)) != canon(whole.rows1.get(b))],
                  "whole_archive_variant1_blocks_differing": [ctl.get(b) for b in blocks
                                                              if canon(fx[o].rows.get(b)) != canon(whole.rows.get(b))],
                  "whole_archive_own_sets_only": fx[o].own_sets_only()}
    out = {
        "format": FORMAT, "evidence_kind": EVIDENCE, "rule": RULE,
        "program": {"name": "prefix74.py", "sha256": program_sha256()},
        "final73_program_sha256": F.program_sha256(),
        "base": {"program": V36.BASE_PROGRAM, "sha256": V36.BASE_SHA256,
                 "loader": "evaluate_v35.load_base" if run.kind == "v35" else "evaluate_v36.load_base",
                 "substitutions_frozen": [{"from": a, "to": b, "count": c} for a, b, c in
                                          (V35 if run.kind == "v35" else V36).SUBSTITUTIONS],
                 "substitutions_final73": [{"from": a, "to": b, "count": c} for a, b, c in F.SUBST73],
                 "substitutions_prefix74": [{"from": a, "to": b, "count": c} for a, b, c in (S5,)]},
        "frozen_programs_sha256": F.frozen_sha256(),
        "run": run.name, "run_kind": run.kind, "category": category(run),
        "construction": F.S4_CONSTRUCTION if run.kind == "copy" else None,
        "per_prefix_input": ("the per-prefix rows (old_rule, variant1, orders, losses, differences) are those of the "
                             "archive truncated at the cut the base builds for the block (coordinator up to its "
                             "block_end, other journals up to their credited boundary), recounted alone with its own "
                             "fixpoint; rows without a prefix recount are those of the whole archive"),
        "whole_archive_passes": len(whole.passes),
        "whole_archive_pass_sets": [{"pass": p["pass"], "given": {ctl.get(b, b): v for b, v in p["given"].items()},
                                     "found": {ctl.get(b, b): v for b, v in p["found"].items()}} for p in whole.passes],
        "per_prefix_fixpoint_pass": {ctl.get(b): ident[b].fixpoint_pass for b in blocks
                                     if ident[b].source == "truncated_archive"},
        "own_sets_only": all(x.own for x in ident.values()) and whole.own_sets_only(),
        "pass1_reproduction": rep, "truncated_archive": trunc, "stored_segments": seg,
        "blocks": rows_out,
        "rows_changed": {k: v for k, v in changed.items()},
        "new_loss_of_definiteness": {"category": category(run), "blocks": loss_blocks, "tasks": loss_tasks},
        "orders": inv,
        "old_order_dependent": any(v["old_blocks_differing"] for v in inv.values()),
        "variant1_order_dependent": any(v["variant1_blocks_differing"] for v in inv.values()),
        "old_order_dependent_beyond_list_order": any(v["old_blocks_differing_beyond_list_order"] for v in inv.values()),
        "variant1_order_dependent_beyond_list_order": any(v["variant1_blocks_differing_beyond_list_order"]
                                                          for v in inv.values()),
    }
    return out


def shared_prefix(orig, copy_run) -> dict:
    """The original second run of 3.6 and the copy S4: prefixes whose cut is the same (canonical JSON) and their rows
    (per-prefix rows, and apart the rows of the whole archives)."""
    ja, jb = journals_of(orig), journals_of(copy_run)
    fa, fb = fixes(orig, ja), fixes(copy_run, jb)
    pa, pb = per_prefix(orig, fa), per_prefix(copy_run, fb)
    co = coordinator(ja)
    ctl = {r["block"]: r.get("control") for r in co if r.get("event") == "declare_block"}
    order_of = {r["block"]: r.get("order", 0) for r in co if r.get("event") == "declare_block"}
    out = []
    for b in sorted(fa["identity"].rows1, key=lambda x: order_of.get(x, 0)):
        ca, cb = (fa["identity"].caps1.get(b) or {}).get("cut"), (fb["identity"].caps1.get(b) or {}).get("cut")
        same = ca is not None and cb is not None and canon(ca) == canon(cb)
        diff_j = sorted(n for n in set(ca or {}) | set(cb or {}) if canon((ca or {}).get(n)) != canon((cb or {}).get(n)))
        x = {"block": b, "control": ctl.get(b), "cut_identical": same, "journals_differing": diff_j}
        for o in ORDERS:
            ra, rb = Row(b, fa[o], pa[o]), Row(b, fb[o], pb[o])
            x[o] = {"old_rows_identical": canon(ra.old) == canon(rb.old),
                    "variant1_rows_identical": canon(ra.v1) == canon(rb.v1),
                    "tasks_identical": canon(ra.c1 and ra.c1["tasks"]) == canon(rb.c1 and rb.c1["tasks"])
                    and canon(ra.cf and ra.cf["tasks"]) == canon(rb.cf and rb.cf["tasks"]),
                    "whole_archive_old_rows_identical": canon(fa[o].rows1.get(b)) == canon(fb[o].rows1.get(b)),
                    "whole_archive_variant1_rows_identical": canon(fa[o].rows.get(b)) == canon(fb[o].rows.get(b))}
        out.append(x)
    shared = [x["control"] for x in out if x["cut_identical"]]
    return {"original": orig.name, "copy": copy_run.name, "prefixes": out, "shared": shared,
            "shared_rows_identical_all_orders": all(x[o]["old_rows_identical"] and x[o]["variant1_rows_identical"]
                                                     and x[o]["tasks_identical"]
                                                     for x in out if x["cut_identical"] for o in ORDERS),
            "shared_whole_archive_rows_identical_all_orders": all(
                x[o]["whole_archive_old_rows_identical"] and x[o]["whole_archive_variant1_rows_identical"]
                for x in out if x["cut_identical"] for o in ORDERS)}


def all_runs():
    return F.all_runs()


def file_of(run) -> Path:
    return OUT / ("prefix74_" + (F.S4_NAME if run.kind == "copy" else F.out_name(run.name)[:-5]) + ".json")


def result_of(run, runs) -> dict:
    res = evaluate_run(run)
    if run.kind == "copy":
        orig = next(r for r in runs if r.name == F.S4_SOURCE)
        res["shared_prefix_with_original"] = shared_prefix(orig, run)
        res["note_copy"] = ("results of the copy in memory; they are never results of the original run "
                            f"{F.S4_SOURCE}")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="name of one run (relative directory, or copy_S4_staggered)")
    a = ap.parse_args(argv)
    runs = all_runs()
    bad = 0
    for run in runs:
        if a.only and run.name != a.only:
            continue
        res = result_of(run, runs)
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
        p, t, s = res["pass1_reproduction"], res["truncated_archive"], res["stored_segments"]
        print(f"{run.name}: rows {p['rows']}, frozen {p['equal_frozen']}, stored {p['equal_stored']}/{p['stored_rows']}, "
              f"issued core {p['core_equal_issued']}/{p['block_files']} full {p['full_equal_issued']}; passes "
              f"{sorted(set(res['per_prefix_fixpoint_pass'].values()))}; segments {s}; changed {res['rows_changed']}; loss {len(res['new_loss_of_definiteness']['blocks'])} "
              f"blocks {len(res['new_loss_of_definiteness']['tasks'])} tasks; trunc full {t['full_equal_old']}/"
              f"{t['full_equal_v1']} core {t['core_equal_old']}/{t['core_equal_v1']} of {t['rows']}; issued full {t['issued_full_equal']}/{t['issued_compared']}; order-dep old "
              f"{res['old_order_dependent']} v1 {res['variant1_order_dependent']} beyond list order old "
              f"{res['old_order_dependent_beyond_list_order']} v1 {res['variant1_order_dependent_beyond_list_order']}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
