"""Final recount under the rule of 3.4, variant 1 (Codex message 73): a final loss of journal_integrity excludes both
definite outcomes (delivered, not_delivered) for every task on that recipient clock, whatever the order of evaluation.
The pre-taint covers every clock of the final set, meter clocks included: a norm measured by a meter whose journal
lost integrity by the end is never 'held' (an exceedance stays 'violated'; _norm of the base).  No covered stored run
has a meter taint from _overlap (readiness, recomputation in _overlap, session_end); the meter taints of the tamper
copies come from checks before the outcomes loop.

    python -X utf8 -B stand/final73/final73.py [--write | --check] [--only NAME]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records are recounted (no
live run, no processes, no network).  See FINAL73.md.

Base.  The base of 3.4 is loaded by the frozen loaders themselves: evaluate_v36.load_base (pinned SHA-256 of
evaluate_v3.py, the ten substitutions of 3.6, counted) and, for the run of 3.5, evaluate_v35.load_base.  For the call
only, the loader's tuple of substitutions is extended in memory by the three substitutions SUBST73 of this program
(each must occur exactly once, otherwise the loader refuses); the tuple is restored afterwards.  No file changes.
* s1: right after `fnd = Findings()` in _evaluate, the hook after_findings adds a given set of clocks to fnd.tainted
  and keeps fnd, only in the final evaluation (a call without `available`); the recount of the prefix (the preliminary
  decision) is never pre-tainted.  The set is given per kind of call: service/block (strict), service/archive
  (archive rule), no_service/block (recount without the service checks).
* s2: the block loop of '# 4. outcomes' visits the blocks in the order of the hook (identity by default); the other
  loop over sorted(blocks...) is untouched (the context includes the next line `res = {}`).
* s3: the side loop of the same section visits the sides in the order of the hook (SIDES by default).
The assembly of the output is that of the frozen programs: evaluate_v36.evaluate_dir / evaluate_journals_v36 and
evaluate_v35.evaluate_dir are called with their module global M replaced by the module loaded here for the call only.

Passes.  Pass 1: empty sets, identity orders; it must reproduce the stored evaluation.json byte for byte (3.7: also
admission.json through evaluate_v37.layer).  Pass k+1 pre-taints the final fnd.tainted of pass k (per kind of call;
checked against integrity.journals_without_integrity of the output); passes repeat until the set read equals the set
given (fixpoint).  Old (pass 1) and final are compared only by keys: task = five keys, block = block id, failure =
(kind, clock_id, event_id, detail), ownership row = event id.  Invariance: old (one pass) and final (fixpoint from the
empty set) under ORDERS.

Output: one JSON per run in out/ (--write); --check recomputes every file and compares byte for byte (exit 1 on a
difference).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from contextlib import contextmanager
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
STAND = HERE.parent
if str(STAND) not in sys.path:
    sys.path.insert(0, str(STAND))
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V36  # noqa: E402
import evaluate_v37 as L37  # noqa: E402

OUT = HERE / "out"
FORMAT = "final73-run"
EVIDENCE = ("проверка программ на одном компьютере через 127.0.0.1, не опыт; пересчёт сохранённых записей без живого "
            "прогона")
KEY = V36.KEY
SIDES = V36.SIDES
LABEL = V36.LABEL
DEFINITE = ("delivered", "not_delivered")
MAX_PASSES = 10
SUBST73 = (
    ("    fnd = Findings()\n",
     "    fnd = Findings()\n    _F73.after_findings(fnd, service_checks, registration, available)\n", 1),
    ('    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):\n        res = {}\n',
     '    for b in _F73.block_order(sorted(blocks, key=lambda x: blocks[x]["order"])):\n        res = {}\n', 1),
    ("        for side in SIDES:\n            k = by_block[b][side]\n            t = _task(",
     "        for side in _F73.side_order(SIDES):\n            k = by_block[b][side]\n            t = _task(", 1),
)
ORDERS = ("identity", "blocks_reversed", "sides_reversed", "both_reversed", "blocks_rotated")
ORDER_RULES = {
    "identity": "blocks by declared order, sides (regular, additional)",
    "blocks_reversed": "blocks in reverse declared order",
    "sides_reversed": "sides (additional, regular)",
    "both_reversed": "blocks in reverse declared order and sides (additional, regular)",
    "blocks_rotated": "fixed rotation: blocks in declared order from the second, the first block last",
}
RULE = ("variant 1 (Codex message 73; evaluate_v3.py docstring lines 34-36): every task on a recipient clock whose "
        "journal lost journal_integrity at the end of the recount is neither delivered nor not_delivered; the final "
        "set of journals without integrity is collected first (fixpoint of passes), then every outcome is decided on "
        "it; likewise a norm measured by a meter whose journal lost journal_integrity at the end is never held (an "
        "exceedance stays violated); the preliminary recount of the prefix and the block files stay as recorded "
        "(decided at block_end); the admission trace of 3.7 in the final evaluation uses the final clock validity and "
        "is not a per-moment record, the trace of pass 1 is reported next to it")


# ------------------------------------------------------------------ hooks and loading

class Hooks:
    """The state the three substitutions read (module global _F73 of the loaded base)."""

    def __init__(self):
        self.reset()

    def reset(self, pretaint=None, order="identity"):
        self.pretaint = {k: frozenset(v) for k, v in (pretaint or {}).items()}
        self.order = order
        self.captured = []

    def after_findings(self, fnd, service_checks, registration, available):
        if available is not None:          # recount of a prefix: the preliminary decision, never pre-tainted
            return
        kind = f"{'service' if service_checks else 'no_service'}/{registration}"
        fnd.tainted |= self.pretaint.get(kind, frozenset())
        self.captured.append((kind, fnd))

    def block_order(self, ordered):
        ordered = list(ordered)
        if self.order in ("blocks_reversed", "both_reversed"):
            return ordered[::-1]
        if self.order == "blocks_rotated":
            return ordered[1:] + ordered[:1]
        return ordered

    def side_order(self, sides):
        return tuple(sides)[::-1] if self.order in ("sides_reversed", "both_reversed") else tuple(sides)

    def tainted(self) -> dict:
        out = {}
        for kind, fnd in self.captured:
            if kind in out:
                raise RuntimeError(f"two final evaluations of kind {kind} in one recount")
            out[kind] = sorted(fnd.tainted)
        return out


H = Hooks()


@contextmanager
def patched(mod, **attrs):
    saved = {k: getattr(mod, k) for k in attrs}
    try:
        for k, v in attrs.items():
            setattr(mod, k, v)
        yield mod
    finally:
        for k, v in saved.items():
            setattr(mod, k, v)


def load(prog):
    """The base loaded by prog.load_base itself, with SUBST73 after the frozen substitutions (counted there)."""
    with patched(prog, SUBSTITUTIONS=tuple(prog.SUBSTITUTIONS) + SUBST73):
        mod = prog.load_base()
    mod._F73 = H
    return mod


M36 = load(V36)
M35 = load(V35)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


# ------------------------------------------------------------------ runs

def stored_runs() -> list:
    """(name, relative dir, kind) of every stored run the base of 3.4 reads; kind v3x, v35, v36, v37."""
    out = []
    for p in sorted(STAND.glob("controls_run_v3*/**/evaluation.json")):
        rel = p.parent.relative_to(STAND).as_posix()
        out.append((rel, "v35" if rel.startswith("controls_run_v35") else "v3x"))
    for p in sorted(STAND.glob("controls_v36_run/*/evaluation.json")):
        out.append((p.parent.relative_to(STAND).as_posix(), "v36"))
    for p in sorted(STAND.glob("controls_v37_run/*/admission.json")):
        out.append((p.parent.relative_to(STAND).as_posix(), "v37"))
    return out


def out_name(rel: str) -> str:
    return rel.replace("/", "__") + ".json"


def reseal(co):
    """After a change of a coordinator record: the seal boundary and run_end again (as the helpers reseal and
    seal_coordinator of the tests of 3.5 and 3.4)."""
    assert co[-2]["event"] == "seal"
    del co[-2]
    end = co[-1]
    for k in ("seal_from_bytes", "seal_to_bytes", "seal_chain_sha256"):
        end.pop(k, None)
    end["seq"] -= 1
    seal = dict(end, event="seal", perf_ns=end["perf_ns"] - 1, mono_ns=end["mono_ns"] - 1,
                wall_utc_ns=end["wall_utc_ns"] - 1)
    del seal["completed"]
    co.insert(len(co) - 1, seal)
    end["seq"] += 1
    a, b, _, chain = V36.M.chain_points(co)[seal["seq"]]
    end.update(seal_from_bytes=a, seal_to_bytes=b, seal_chain_sha256=chain)


S4_SOURCE = "controls_v36_run/staggered-3500"
S4_NAME = "copy_S4_staggered"
S4_CONSTRUCTION = ("records of controls_v36_run/staggered-3500 in memory (construction of the test BaseTaint37): the "
                   "coverage_confirmed of task A of block S4 names the deadline_covered of task B of S4 (covered_seq, "
                   "covering_seq, since_open_mono_ns of B), the coordinator seal recomputed; one recipient for all "
                   "eight blocks")


def s4_copy() -> dict:
    j = V36.M.load_dir(STAND / S4_SOURCE)[0]
    co = j["coordinator.jsonl"]
    blk = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
    decl = {(r["block"], r["side"]): r for r in co if r["event"] == "declare"}
    b = blk["S4"]
    rc = next(recs for name, recs in j.items() if name.startswith("recipient"))
    d = next(r for r in rc if r["event"] == "deadline_covered" and r["task"] == decl[(b, "additional")]["task"])
    c = next(r for r in co if r["event"] == "coverage_confirmed" and r["task"] == decl[(b, "regular")]["task"])
    c.update(covered_seq=d["seq"], covering_seq=d["covering_seq"], since_open_mono_ns=d["since_open_mono_ns"])
    reseal(co)
    return j


class Run:
    """One run: how to evaluate it with a base module, and what the frozen programs stored or give."""

    def __init__(self, name, kind, evdir=None, journals=None):
        self.name, self.kind, self.evdir, self._journals = name, kind, evdir, journals

    def journals(self) -> dict:
        if self._journals is not None:
            return copy.deepcopy(self._journals)
        return V36.M.load_dir(self.evdir)[0]

    def evaluate(self, base):
        """The output of the frozen assembly with the given base module (base None: the frozen module itself)."""
        if self.kind == "v3x":
            return (base or V36.M).evaluate_dir(self.evdir)
        if self.kind == "v35":
            with patched(V35, M=base or V35.M):
                return V35.evaluate_dir(self.evdir)
        with patched(V36, M=base or V36.M):
            if self.kind == "copy":
                return V36.evaluate_journals_v36(self.journals())
            return V36.evaluate_dir(self.evdir)

    def dumps(self, res) -> bytes:
        return (M35 if self.kind == "v35" else M36).dumps(res).encode("utf-8")

    def layer(self, ev, refusal):
        if self.kind == "v37":
            return L37.layer(self.journals(), ev, refusal, L37.read_block_docs(self.evdir), V36.M._rel(self.evdir))
        if self.kind == "copy":
            return L37.layer(self.journals(), ev, refusal)
        return None


def recount(run: Run, order: str, pretaint: dict):
    """One pass: (output or None, refusal or None, tainted sets per kind of call)."""
    H.reset(pretaint, order)
    base = M35 if run.kind == "v35" else M36
    try:
        res = run.evaluate(base)
        refusal = None
    except (V36.Refused, V35.Refused, base.JoinError) as exc:
        res, refusal = None, {"kind": type(exc).__name__, "text": str(exc)}
    tainted = H.tainted()
    H.reset()
    return res, refusal, tainted


def nonempty(d: dict) -> dict:
    return {k: list(v) for k, v in sorted(d.items()) if v}


def fixpoint(run: Run, order: str):
    """Passes from the empty set until the set read equals the set given: (passes, first output, its refusal, last
    output, its refusal); the first pass is the old single-pass recount."""
    pre, passes, first = {}, [], None
    for n in range(1, MAX_PASSES + 1):
        res, refusal, got = recount(run, order, pre)
        if first is None:
            first = (res, refusal)
        row = {"pass": n, "pretaint": nonempty(pre), "tainted": nonempty(got)}
        if res is not None:
            row["strict_equals_journals_without_integrity"] = (
                got.get("service/block") == res["integrity"]["journals_without_integrity"])
        passes.append(row)
        if refusal is not None or nonempty(got) == nonempty(pre):
            return passes, first[0], first[1], res, refusal
        pre = got
    raise RuntimeError(f"{run.name}: no fixpoint in {MAX_PASSES} passes")


# ------------------------------------------------------------------ summaries by key

def tkey(t) -> str:
    return "|".join(str(t["key"][k]) for k in KEY)


def summary(run: Run, res, refusal, lay=None) -> dict:
    if res is None:
        return {"refused": True, "refusal": refusal, "tasks": {}, "blocks": {}, "failures": [], "tainted": [],
                "prefix": {}, "v37": None if lay is None else v37_summary(lay)}
    tasks = {}
    states = {}
    for t in (res.get("v36") or {}).get("tasks", []):
        states[(t["block"], t["side"])] = t["state"]
    for t in res["tasks"]:
        x = {"control": t["control"], "label": LABEL[t["side"]], "side": t["side"],
             "outcome": t["outcome"], "reason_code": t.get("reason_code"),
             "conditions": t.get("conditions"), "failed_conditions": t.get("failed_conditions"),
             "recipient_clock_id": t.get("recipient_clock_id"),
             "planned_norm": t["norm"]["planned"]["state"], "background_norm": t["norm"]["background"]["state"]}
        st = states.get((t["key"]["block"], t["side"]))
        if st is not None:
            x["goal"], x["reconciliation"] = st["goal"], st["reconciliation"]
        tasks[tkey(t)] = x
    blocks = {}
    v36b = {b["block"]: b for b in (res.get("v36") or {}).get("blocks", [])}
    for p in res["pairs"]:
        blocks[p["block"]] = {"control": p["control"], "pair_outcome": p["pair_outcome"],
                              "pair_outcome_before_integrity": p["pair_outcome_before_integrity"],
                              "planned_norm": p["planned_norm_block"], "background_norm": p["background_norm_block"],
                              "overlap": p["overlap"]["state"],
                              "pair_outcome_archive_rule": p.get("pair_outcome_archive_rule"),
                              "pair_outcome_without_service_checks": p.get("pair_outcome_without_service_checks")}
    prefix = {}
    for x in (res.get("prefix") or {}).get("blocks", []):
        prefix[x["block"]] = {"control": x.get("control"), "status": x.get("status"),
                              "pair_outcome_prefix": x.get("pair_outcome_prefix"),
                              "integrity_accepted": x.get("integrity_accepted"),
                              "failure_kinds": x.get("failure_kinds")}
    for p in res["pairs"]:
        if "block_file_status" in p:
            prefix.setdefault(p["block"], {})["block_file_status"] = p["block_file_status"]
            prefix[p["block"]]["pair_outcome_block_file"] = p.get("pair_outcome_block_file")
    out = {"refused": False, "tasks": tasks, "blocks": blocks,
           "failures": sorted([f["kind"], f.get("clock_id"), f.get("event_id"), f.get("detail")]
                              for f in res["integrity"]["failures"]),
           "integrity_accepted": res["integrity"]["accepted"],
           "tainted": res["integrity"]["journals_without_integrity"], "prefix": prefix}
    if "v36" in res:
        cs = res["v36"]["comparison"]["summary"]
        out["v36"] = {"comparison": {"fields_identical": cs["fields_identical"], "fields_compared": cs["fields_compared"],
                                     "tasks_fully_identical": cs["tasks_fully_identical"],
                                     "task_comparisons": cs["task_comparisons"]},
                      "comparison_rows": {f"{r['control']}/{r['label']}": r["differing"]
                                          for r in res["v36"]["comparison"]["rows"]},
                      "failures": sorted([f["kind"], f.get("event_id")] for f in res["v36"]["failures"]),
                      "integrity_v36": res["integrity_v36"]}
    if lay is not None:
        out["v37"] = v37_summary(lay)
    return out


def v37_summary(lay) -> dict:
    s = lay["summary"]
    comp = lay["comparison"]
    out = {"credited": {r["event_id"]: r["credited_to"] for r in lay["ownership"] if r["credited_to"] is not None},
           "ownership": {r["event_id"]: {"control": r["control"], "task_label": r["task_label"],
                                         "classification": r["classification"], "credited_label": r["credited_label"],
                                         "credit_reason": r["credit_reason"]} for r in lay["ownership"]},
           "credited_count": s["credited"], "coverage_confirmed": s["coverage_confirmed"], "transfers": s["transfers"],
           "erroneous_admissions_v37": s["erroneous_admissions_v37"], "retractions_v37": s["retractions_v37"],
           "rule_1_agreement": s["rule_1_agreement"], "refused": s["refused"], "exit": lay["exit"],
           "tasks": {f"{t['control']}/{t['label']}": {"credited": t["credited"],
                                                      "recipient_clock_valid": t["recipient_clock_valid"],
                                                      "reconciliation_v36": t["reconciliation_v36"]}
                     for t in lay["tasks"]}}
    if comp is not None:
        cs = comp["summary"]
        out["comparison"] = {"fields_identical": cs["fields_identical"], "fields_compared": cs["fields_compared"],
                             "independent_fields": cs["independent_fields"],
                             "independent_outcomes_identical_tasks": cs["independent_outcomes_identical_tasks"],
                             "tasks_without_difference": cs["tasks_without_difference"],
                             "rows": {f"{r['control']}/{r['label']}": {
                                 "differing": r["differing"],
                                 "independent_differing": r["fields"]["independent_outcomes"]["differing"]}
                                 for r in comp["rows"]}}
    if lay["admission"] is not None:
        out["negative_controls"] = {
            x["control"]: {rule: {"erroneous_pairs": x["rules"][rule]["erroneous_pairs"],
                                  "erroneous_tasks": x["rules"][rule]["erroneous_tasks"],
                                  "transfers": x["rules"][rule]["transfers"]} for rule in ("N1", "N2", "N3")}
            for x in lay["admission"] if "rules" in x}
        out["admission_trace"] = {
            x["control"]: {lab: {"admitted_at_block_end": x["rules"]["v37"]["tasks"][lab]["admitted_at_block_end"],
                                 "credited": None if x["credited"][lab] is None else {
                                     k: x["credited"][lab][k] for k in ("event_id", "admitting_moment",
                                                                        "admission_since_block_start_ns",
                                                                        "time_in_force_ns")}}
                           for lab in ("A", "B")}
            for x in lay["admission"] if "rules" in x}
    out["prefix_block_files"] = None if lay["prefix_block_files"] is None else {
        x["control"]: {"status": x["status"], "pair_outcome_prefix": x.get("pair_outcome_prefix"),
                       "coverage_accepted": x["coverage_accepted"]} for x in lay["prefix_block_files"]}
    return out


def diff_maps(old: dict, new: dict, fields=None) -> list:
    """Per key and field: the differences of two maps of dicts (keys of either side)."""
    out = []
    for k in sorted(set(old) | set(new)):
        a, b = old.get(k), new.get(k)
        if a is None or b is None:
            out.append({"key": k, "field": None, "old": a, "final": b})
            continue
        for f in fields or sorted(set(a) | set(b)):
            if a.get(f) != b.get(f):
                out.append({"key": k, "control": a.get("control"), "label": a.get("label"), "field": f,
                            "old": a.get(f), "final": b.get(f)})
    return out


TASK_FIELDS = ("outcome", "reason_code", "conditions", "failed_conditions", "goal", "reconciliation",
               "planned_norm", "background_norm")
BLOCK_FIELDS = ("pair_outcome", "pair_outcome_before_integrity", "planned_norm", "background_norm", "overlap",
                "pair_outcome_archive_rule", "pair_outcome_without_service_checks")


def compare(old: dict, new: dict) -> dict:
    """Old against final (or an order against identity), by keys only."""
    out = {"tasks": diff_maps(old["tasks"], new["tasks"], TASK_FIELDS),
           "blocks": diff_maps(old["blocks"], new["blocks"], BLOCK_FIELDS),
           "failures_equal": old["failures"] == new["failures"],
           "tainted_equal": old["tainted"] == new["tainted"],
           "refused_equal": old["refused"] == new["refused"]
           and (old.get("refusal") or {}).get("text") == (new.get("refusal") or {}).get("text")}
    if "v36" in old or "v36" in new:
        out["v36_comparison_rows"] = diff_maps({k: {"differing": v} for k, v in (old.get("v36") or {}).get(
            "comparison_rows", {}).items()}, {k: {"differing": v} for k, v in (new.get("v36") or {}).get(
            "comparison_rows", {}).items()})
    if old.get("v37") is not None or new.get("v37") is not None:
        a, b = old.get("v37") or {}, new.get("v37") or {}
        out["v37_credited"] = {"old": a.get("credited"), "final": b.get("credited"),
                               "lost": sorted(set(a.get("credited") or {}) - set(b.get("credited") or {})),
                               "gained": sorted(set(b.get("credited") or {}) - set(a.get("credited") or {})),
                               "equal": a.get("credited") == b.get("credited")}
    out["prefix"] = diff_maps(old["prefix"], new["prefix"])
    out["identical"] = (not out["tasks"] and not out["blocks"] and out["failures_equal"] and out["tainted_equal"]
                        and out["refused_equal"] and not out.get("v36_comparison_rows")
                        and (out.get("v37_credited") or {}).get("equal", True))
    return out


def counts(s: dict) -> dict:
    if s["refused"]:
        return {"refused": True}
    out = {"tasks": len(s["tasks"]), "definite": sum(t["outcome"] in DEFINITE for t in s["tasks"].values()),
           "unknown": sum(t["outcome"] == "unknown" for t in s["tasks"].values())}
    out["unknown_by_reason"] = {}
    for t in s["tasks"].values():
        if t["outcome"] == "unknown":
            out["unknown_by_reason"][t["reason_code"]] = out["unknown_by_reason"].get(t["reason_code"], 0) + 1
    if s.get("v37") is not None:
        out["credited"] = s["v37"]["credited_count"]
    return out


# ------------------------------------------------------------------ one run

def refusal_rows(run: Run, refusal) -> dict:
    """A read refusal: its own category for every declared task (never 'unknown')."""
    co = run.journals().get("coordinator.jsonl") or []
    ctl = {r.get("block"): r.get("control") for r in co if isinstance(r, dict) and r.get("event") == "declare_block"}
    rows = sorted(({"control": ctl.get(r.get("block")), "label": LABEL.get(r.get("side")),
                    "key": "|".join(str(r.get(k)) for k in KEY), "category": "read_refusal"}
                   for r in co if isinstance(r, dict) and r.get("event") == "declare"),
                  key=lambda x: (str(x["control"]), str(x["label"])))
    return {"category": "read_refusal", "kind": refusal["kind"], "text": refusal["text"],
            "tasks": rows, "tasks_with_outcome": 0, "tasks_unknown": 0, "tasks_read_refusal": len(rows),
            "note": "the base refused the whole run before any outcome; no task is delivered, not_delivered or "
                    "unknown: the category is read_refusal, counted apart from undetermined outcomes"}


def pass1_check(run: Run, res, refusal, lay) -> dict:
    out = {}
    if run.kind == "copy":
        ref_res, ref_ref = None, None
        try:
            ref_res = run.evaluate(None)
        except (V36.Refused, V36.M.JoinError) as exc:
            ref_ref = str(exc)
        a = run.dumps(res) if res is not None else None
        b = run.dumps(ref_res) if ref_res is not None else None
        out["evaluation"] = {"against": "evaluate_v36.evaluate_journals_v36 of the same copy (frozen module)",
                             "equal": a == b and refusal is None and ref_ref is None,
                             "sha256": sha(a) if a else None, "frozen_sha256": sha(b) if b else None}
        ref_lay = L37.layer(run.journals(), ref_res, None)
        la, lb = L37.dumps(lay).encode("utf-8"), L37.dumps(ref_lay).encode("utf-8")
        out["admission"] = {"against": "evaluate_v37.layer on the frozen output of the same copy",
                            "equal": la == lb, "sha256": sha(la), "frozen_sha256": sha(lb)}
        return out
    if res is not None:
        stored = (run.evdir / "evaluation.json").read_bytes()
        mine = run.dumps(res)
        out["evaluation"] = {"against": "stored evaluation.json", "equal": mine == stored, "sha256": sha(mine),
                             "stored_sha256": sha(stored)}
    else:
        f = run.evdir / "refusal_v36.txt"
        stored = f.read_text(encoding="utf-8").strip() if f.is_file() else None
        out["evaluation"] = {"against": "stored refusal_v36.txt (no evaluation.json)",
                             "equal": stored == f"REFUSED: {refusal['text']}", "refusal_text": refusal["text"]}
    if lay is not None:
        stored = (run.evdir / "admission.json").read_bytes()
        mine = L37.dumps(lay).encode("utf-8")
        out["admission"] = {"against": "stored admission.json", "equal": mine == stored, "sha256": sha(mine),
                            "stored_sha256": sha(stored)}
    return out


TRACE_RULE = ("evaluate_v37.layer judges every moment with the validity of the recipient clocks taken from the output "
              "it is given.  Pass 1 (for 3.7 the stored admission.json): validity from the outcomes of the single pass "
              "of the base, where the tasks of a block are computed before _overlap of that block marks the journal; "
              "the final evaluation: validity of the end state, so its trace is not a "
              "per-moment record and contains information of later records.  Admissions of pass 1 that the final "
              "evaluation does not keep are retracted only in the final evaluation.")


def admission_traces(old: dict, final: dict):
    """The 3.7 admission trace of pass 1 next to the final one, by block control and task label."""
    a, b = (old.get("v37") or {}).get("admission_trace"), (final.get("v37") or {}).get("admission_trace")
    if a is None and b is None:
        return None
    a, b = a or {}, b or {}
    retracted = []
    for ctl in sorted(set(a) | set(b)):
        for lab in ("A", "B"):
            x = (a.get(ctl) or {}).get(lab) or {}
            y = (b.get(ctl) or {}).get(lab) or {}
            if x.get("credited") is not None and y.get("credited") is None:
                retracted.append({"control": ctl, "label": lab, "event_id": x["credited"]["event_id"],
                                  "admitting_moment": x["credited"]["admitting_moment"],
                                  "time_in_force_ns_pass1": x["credited"]["time_in_force_ns"]})
    return {"rule": TRACE_RULE, "pass1": a, "final": b, "retracted_in_final_only": retracted}


def evaluate_run(run: Run) -> dict:
    # pass 1 and the fixpoint under the identity order
    passes, res_1, ref_1, res_f, ref_f = fixpoint(run, "identity")
    lay_1 = run.layer(res_1, ref_1) if run.kind in ("v37", "copy") else None
    lay_f = run.layer(res_f, ref_f) if run.kind in ("v37", "copy") else None
    old, final = summary(run, res_1, ref_1, lay_1), summary(run, res_f, ref_f, lay_f)
    changes = compare(old, final)
    gained = [k for k, t in final["tasks"].items()
              if t["outcome"] in DEFINITE and old["tasks"].get(k, {}).get("outcome") != t["outcome"]]
    oc, fc = (old.get("v37") or {}).get("credited") or {}, (final.get("v37") or {}).get("credited") or {}
    checks = {"pass1_reproduces": None,
              "no_new_definite_outcome": not gained, "tasks_gaining_definite": gained,
              "credited_final_subset_of_old": all(oc.get(e) == t for e, t in fc.items()),
              "fixpoint_strict_equals_journals_without_integrity": all(
                  p.get("strict_equals_journals_without_integrity", True) for p in passes),
              "preliminary_unchanged": not changes["prefix"] and (
                  (old.get("v37") or {}).get("prefix_block_files") == (final.get("v37") or {}).get("prefix_block_files"))}
    p1 = pass1_check(run, res_1, ref_1, lay_1)
    checks["pass1_reproduces"] = all(x["equal"] for x in p1.values())
    # invariance: old (one pass) and final (fixpoint) under every order, by keys against the identity order
    inv = {}
    for order in ORDERS:
        if order == "identity":
            o_s, f_s, f_passes = old, final, len(passes)
        else:
            ps, r, rf, r2, rf2 = fixpoint(run, order)
            o_s = summary(run, r, rf, run.layer(r, rf) if run.kind in ("v37", "copy") else None)
            f_s, f_passes = summary(run, r2, rf2, run.layer(r2, rf2) if run.kind in ("v37", "copy") else None), len(ps)
        co, cf = compare(old, o_s), compare(final, f_s)
        inv[order] = {"rule": ORDER_RULES[order],
                      "old": {**counts(o_s), "identical_to_identity": co["identical"],
                              "tasks_differing": sorted({d["key"] for d in co["tasks"]}),
                              "blocks_differing": sorted({d["key"] for d in co["blocks"]}),
                              "prefix_identical_to_identity": not co["prefix"],
                              "prefix_blocks_differing": sorted({d["key"] for d in co["prefix"]})},
                      "final": {**counts(f_s), "passes": f_passes, "identical_to_identity": cf["identical"],
                                "tasks_differing": sorted({d["key"] for d in cf["tasks"]}),
                                "blocks_differing": sorted({d["key"] for d in cf["blocks"]}),
                                "prefix_identical_to_identity": not cf["prefix"],
                                "prefix_blocks_differing": sorted({d["key"] for d in cf["prefix"]})}}
    out = {
        "format": FORMAT, "evidence_kind": EVIDENCE, "rule": RULE,
        "program": {"name": "final73.py", "sha256": program_sha256()},
        "base": {"program": V36.BASE_PROGRAM, "sha256": V36.BASE_SHA256,
                 "loader": "evaluate_v35.load_base" if run.kind == "v35" else "evaluate_v36.load_base",
                 "substitutions_frozen": [{"from": a, "to": b, "count": c} for a, b, c in
                                          (V35 if run.kind == "v35" else V36).SUBSTITUTIONS],
                 "substitutions_final73": [{"from": a, "to": b, "count": c} for a, b, c in SUBST73]},
        "frozen_programs_sha256": frozen_sha256(),
        "run": run.name, "run_kind": run.kind,
        "construction": S4_CONSTRUCTION if run.kind == "copy" else None,
        "pass1": p1, "passes": passes, "fixpoint_pass": len(passes),
        "refusal": None if ref_f is None else refusal_rows(run, ref_f),
        "counts": {"old": counts(old), "final": counts(final)},
        "old": old, "final": final, "changes": changes, "checks": checks,
        "preliminary": {"rule": "decided at block_end by the coordinator's recount of the prefix; reported as "
                                "recorded, never recounted under the final rule",
                        "prefix": old["prefix"],
                        "block_files_v37": (old.get("v37") or {}).get("prefix_block_files"),
                        "admission_trace_v37": admission_traces(old, final)},
        "invariance": inv,
        "old_order_dependent": not all(v["old"]["identical_to_identity"] for v in inv.values()),
        "final_order_invariant": all(v["final"]["identical_to_identity"] for v in inv.values()),
        "prefix_order_dependent_old": not all(v["old"]["prefix_identical_to_identity"] for v in inv.values()),
        "prefix_order_dependent_final": not all(v["final"]["prefix_identical_to_identity"] for v in inv.values()),
    }
    return out


FROZEN = ("evaluate_v3.py", "evaluate_v35.py", "evaluate_v36.py", "evaluate_v37.py", "reference_v37.py",
          "run_controls_v37.py")


def frozen_sha256() -> dict:
    return {n: sha((STAND / n).read_bytes()) for n in FROZEN}


def all_runs() -> list:
    runs = [Run(rel, kind, evdir=STAND / rel) for rel, kind in stored_runs()]
    runs.append(Run(S4_NAME, "copy", journals=s4_copy()))
    return runs


def dumps(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, sort_keys=True, indent=1) + "\n"


def file_of(run: Run) -> Path:
    return OUT / (S4_NAME + ".json" if run.kind == "copy" else out_name(run.name))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--only", help="name of one run (relative directory, or copy_S4_staggered)")
    a = ap.parse_args(argv)
    bad = 0
    for run in all_runs():
        if a.only and run.name != a.only:
            continue
        res = evaluate_run(run)
        text = dumps(res)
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
        c = res["counts"]
        print(f"{run.name}: pass1 {res['checks']['pass1_reproduces']}, passes {res['fixpoint_pass']}, "
              f"old {c['old']}, final {c['final']}, old order-dependent {res['old_order_dependent']}, "
              f"final invariant {res['final_order_invariant']}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
