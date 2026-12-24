"""The preliminary row of a block from the received segments only (Codex message 75, items 1 and 3): the input of the
decision of block b is the set of verified stored segments of blocks 1..b named by the block files, assembled from the
contents of blocks/ alone (no journal of the run is read); every list of the row (journals_left_out, known_links,
links_not_checked_without_boundary, ...) is built from those segments only.  Failures of the new row are ordered
deterministically (multiplicity kept); the order of detection is kept apart in a log.

    python -X utf8 -B stand/final75/segments75.py [--write | --check] [--only NAME]      (from analyses/claude_validation/common)

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт; only stored records are recounted (no
live run, no processes, no network).  See FINAL75.md.

Base.  As in final73.py and prefix74.py: the base of 3.4 loaded by the frozen loaders (evaluate_v36.load_base;
evaluate_v35.load_base for journals of 3.5) with the three substitutions final73.SUBST73 and the two substitutions of 74
(prefix74.S5: the call of _evaluate of the row of block b through the prefix hook; prefix74.S4: _overlap of a block
before its side loop when the hook says so), each counted by the loader.  final73 and prefix74 are imported read-only.

Labels.  received_segments: a block with a block file, input = the verified stored segments of blocks 1..b; the rows
with a block file are enumerated from the block files under blocks/ (order from the file name; block, control and the
module of the recount from the block file and its received segments), the final archive is only cross-checked
(late_information.final_archive_cross_check); received_segments_unverified: a block file whose segments do not verify
(assembly problems), the row computed from what verified, never presented as a verified preliminary row;
reconstruction_from_truncated_archive: a block with a prefix recount but no block file (runs of 3.3, the copy S4), input
= the final archive truncated at the cut the base builds for b; no_prefix_recount: no cut exists (3.1, 3.2:
format_without_boundaries; a block not closed), the row of the whole archive.
Rules.  prefix-3.4 (pass 1, the base's prefix rule) and prefix-variant1-74 (own fixpoint of each prefix, prefix74.RULE).
Orders.  The five traversal orders of final73 x two inner orders (tasks then overlap; overlap first): 10 combinations,
rows compared by block with failures ordered; remaining differences classified (unordered list or outcome).
Input comparison (block files only): composition and bytes of the segment archive against the truncated final archive;
records matched by journal and seq (multiplicity in file order), missing or extra records reported apart.
Late information (final audit only, labelled): the row of the whole archive and the final evaluation of final73, read
from the stored outputs of prefix74 with their SHA-256.
Output: out/segments75_<run>.json (--write); --check recomputes every file and compares byte for byte (and lists
out/segments75_*.json files that should not be there).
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
for p in (STAND, STAND / "final73", STAND / "final74"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
import evaluate_v3 as E  # noqa: E402
import evaluate_v35 as V35  # noqa: E402
import evaluate_v36 as V36  # noqa: E402
import stand_common_v3 as sc  # noqa: E402
import final73 as F  # noqa: E402
import prefix74 as P  # noqa: E402

OUT = HERE / "out"
FORMAT = "segments75-run"
EVIDENCE = F.EVIDENCE
ORDERS = F.ORDERS
INNER = ("tasks_then_overlap", "overlap_first")
COMBOS = tuple((o, i) for i in INNER for o in ORDERS)
REF = ("identity", "tasks_then_overlap")
LABELS = ("received_segments", "received_segments_unverified", "reconstruction_from_truncated_archive",
          "no_prefix_recount")
WITH_FILE = ("received_segments", "received_segments_unverified")
RULE_34 = "prefix-3.4"
RULE_V1 = "prefix-variant1-74"
RULE_IDS = {
    RULE_34: ("the base's prefix rule of 3.4: prefix_outcomes of evaluate_v3.py (PREFIX_RULE and, for journals of the "
              "3.4 family, PREFIX_RULE_V34), one pass, the tasks of a block before _overlap of that block"),
    RULE_V1: P.RULE,
}
FAIL_KEYS = ("kind", "clock_id", "event_id", "detail")
FAILURE_ORDER = ("failures (and known_links.failures) ordered by the canonical JSON of kind, clock_id, event_id, detail, "
                 "then of the dict of any other field; stable sort, duplicates kept; the order of detection (identity "
                 "traversal, tasks then overlap) is kept in detection_log")
MAX_PASSES = 10
DIGEST = ("from_bytes", "to_bytes", "previous_chain_sha256", "chain_sha256")
CONF_FIELDS = {"cut_ack": ("node_clock_id", "cut_seq"), "client_cut": ("client_clock_id", "last_seq"),
               "restart_ack": ("previous_clock_id", "close_seq")}

H = P.Hooks74()
M36 = P.load(V36, (P.S5, P.S4), H)
M35 = P.load(V35, (P.S5, P.S4), H)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


canon = P.canon
canon_sha = P.canon_sha


def program_sha256() -> str:
    return sha(Path(__file__).read_bytes())


# ------------------------------------------------------------------ deterministic failures

def failure_key(f) -> tuple:
    rest = {k: v for k, v in f.items() if k not in FAIL_KEYS} if isinstance(f, dict) else {"_": f}
    return tuple(canon(f.get(k) if isinstance(f, dict) else None) for k in FAIL_KEYS) + (canon(rest),)


def sort_failures(row):
    """The row with failures (and known_links.failures) in the deterministic order; nothing else changes."""
    if row is None:
        return None
    out = dict(row)
    if isinstance(out.get("failures"), list):
        out["failures"] = sorted(out["failures"], key=failure_key)
    if isinstance(out.get("known_links"), dict) and isinstance(out["known_links"].get("failures"), list):
        out["known_links"] = dict(out["known_links"], failures=sorted(out["known_links"]["failures"], key=failure_key))
    return out


def detection_log(row) -> dict:
    """The failures of the row in the order the base found them, numbered."""
    out = {}
    if row is None:
        return out
    if isinstance(row.get("failures"), list):
        out["failures"] = [{"detected": i, **f} for i, f in enumerate(row["failures"], 1)]
    if isinstance(row.get("known_links"), dict) and isinstance(row["known_links"].get("failures"), list):
        out["known_links.failures"] = [{"detected": i, **f} for i, f in enumerate(row["known_links"]["failures"], 1)]
    return out


# ------------------------------------------------------------------ assembly of the received segments

def _lines(data: bytes) -> list:
    """The non-empty lines of a journal in the order parse_journal_bytes reads them (one record each)."""
    return [x.encode("utf-8") for x in data.decode("utf-8").split("\n") if x.strip()]


def _seq_range(recs) -> dict:
    seqs = [r["seq"] for r in recs if isinstance(r, dict) and type(r.get("seq")) is int]
    return {"records": len(recs), "seq_first": min(seqs) if seqs else None, "seq_last": max(seqs) if seqs else None}


def assemble(files: dict, order: int) -> dict:
    """The verified stored segments of blocks 1..order from the contents of blocks/ alone (path -> bytes): the same
    assembly as check_block_files of the base (segment, bridge, continuation, chain digest), with the confirmations
    checked against the coordinator records received in the segments themselves (no journal of the run is read).
    Returns {"archive": journal -> bytes, "parsed": journal -> records, "inputs": [...], "problems": [...]}."""
    acc, tail, inputs, problems = {}, {}, [], []
    for k in range(1, order + 1):
        rel = f"blocks/block-{k:03d}.json"
        data = files.get(rel)
        if data is None:
            problems.append(f"{rel}: block file not received")
            break
        try:
            doc = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            problems.append(f"{rel}: not a JSON object")
            break
        seg_dir = f"blocks/block-{k:03d}/"
        staged, staged_tail = {}, {}

        def take(src, journal, role, what, conf_eid=None, rel=rel, seg_dir=seg_dir, staged=staged,
                 staged_tail=staged_tail, doc=doc):
            path = seg_dir + f"{journal}.segment"
            entry = {"block_file": rel, "journal": journal, "role": role, "clock_id": src.get("clock_id"),
                     "kind": "segment", "segment": src.get("segment"), "confirmation_event_id": conf_eid,
                     **{d: src.get(d) for d in DIGEST}}
            inputs.append(entry)
            seg = files.get(path) if src.get("segment") == path else None
            if seg is None:
                entry["verified"] = False
                problems.append(f"{what}: segment not received at {path}")
                return
            a, z = int(src["from_bytes"]), int(src["to_bytes"])
            prev, chain = str(src["previous_chain_sha256"]), str(src["chain_sha256"])
            entry.update(sha256=sha(seg), bytes=len(seg))
            ok = len(seg) == z - a and sc.chain_step(prev, seg) == chain
            p_to, p_chain = staged_tail.get(journal) or tail.get(journal) or (0, sc.ZERO_CHAIN)
            out = b""
            br = src.get("bridge")
            if br is not None:
                bpath = seg_dir + f"{journal}.bridge.segment"
                bseg = files.get(bpath) if isinstance(br, dict) and br.get("segment") == bpath else None
                bentry = {"block_file": rel, "journal": journal, "role": role, "clock_id": src.get("clock_id"),
                          "kind": "bridge", "segment": bpath, "confirmation_event_id": conf_eid,
                          **{d: (br or {}).get(d) for d in DIGEST}}
                inputs.insert(len(inputs) - 1, bentry)
                bok = (bseg is not None and (br["from_bytes"], br["previous_chain_sha256"]) == (p_to, p_chain)
                       and (br["to_bytes"], br["chain_sha256"]) == (a, prev) and len(bseg) == a - p_to
                       and E.chain_over(p_chain, bseg, role) == prev)
                bentry["verified"] = bool(bok)
                if bseg is not None:
                    bentry.update(sha256=sha(bseg), bytes=len(bseg))
                    brecs = E.parse_journal_bytes(bseg)
                    bentry.update(_seq_range(brecs))
                if not bok:
                    problems.append(f"{what}: bridge does not chain the previous stored segment to this one")
                    entry["verified"] = False
                    return
                out, p_to, p_chain = bseg, a, prev
            ok = ok and (prev, a) == (p_chain, p_to)
            entry["verified"] = bool(ok)
            entry.update(_seq_range(E.parse_journal_bytes(seg)))
            if not ok:
                problems.append(f"{what}: segment does not give its chain digest or does not continue its journal")
                return
            staged[journal] = staged.get(journal, b"") + out + seg
            staged_tail[journal] = (z, chain)

        co = doc.get("coordinator") or {}
        take(co, "coordinator.jsonl", "coordinator", "coordinator")
        # the coordinator records received up to block_end of this block (earlier blocks and this segment)
        crecs = [r for r in E.parse_journal_bytes(acc.get("coordinator.jsonl", b"") + staged.get("coordinator.jsonl", b""))
                 if isinstance(r, dict) and type(r.get("seq")) is int]
        pt = E.chain_points(crecs).get(co.get("block_end_seq"))
        if pt is None or (pt[0], pt[1], pt[2], pt[3]) != tuple(co.get(d) for d in DIGEST):
            problems.append(f"{rel}: coordinator digest differs from the chain of the received coordinator segments")
            inputs[-1]["verified"] = False
            # the coordinator segment of this block is not staged; confirmations only from earlier verified segments
            staged.pop("coordinator.jsonl", None)
            staged_tail.pop("coordinator.jsonl", None)
            crecs = [r for r in E.parse_journal_bytes(acc.get("coordinator.jsonl", b""))
                     if isinstance(r, dict) and type(r.get("seq")) is int]
        by_eid = {E._eid(r): r for r in crecs}
        for src in doc.get("sources") or []:
            eid = src.get("confirmation_event_id")
            what = f"{src.get('role')} {src.get('clock_id')}"
            conf = by_eid.get(eid)
            ev = (conf or {}).get("event")
            fld = CONF_FIELDS.get(ev)
            good = (conf is not None and fld is not None and ev == src.get("confirmed_by")
                    and conf.get("block") == doc.get("block")
                    and (conf.get(fld[0]), conf.get(fld[1])) == (src.get("clock_id"), src.get("boundary_seq"))
                    and all(conf.get(d) == src.get(d) for d in DIGEST))
            if src.get("segment_status") != "stored":
                inputs.append({"block_file": rel, "journal": src.get("journal"), "role": src.get("role"),
                               "clock_id": src.get("clock_id"), "kind": "not_stored",
                               "segment_status": src.get("segment_status"), "confirmation_event_id": eid,
                               "verified": False})
                continue
            if not good:
                problems.append(f"{what}: differs from the received confirmation record {eid}")
                inputs.append({"block_file": rel, "journal": src.get("journal"), "role": src.get("role"),
                               "clock_id": src.get("clock_id"), "kind": "segment", "segment": src.get("segment"),
                               "confirmation_event_id": eid, "verified": False})
                continue
            take(src, src["journal"], src["role"], what, eid)
        for j, x in staged.items():
            acc[j] = acc.get(j, b"") + x
            tail[j] = staged_tail[j]
    parsed = {n: E.parse_journal_bytes(x) for n, x in sorted(acc.items())}
    return {"archive": acc, "parsed": parsed, "inputs": inputs, "problems": problems,
            "archive_summary": {n: {"bytes": len(x), "sha256": sha(x)} for n, x in sorted(acc.items())}}


def inputs_sha256(inputs) -> str:
    return canon_sha(inputs)


def block_file_orders(files: dict) -> list:
    """The orders of the block files received under blocks/ (from their file names blocks/block-NNN.json)."""
    return sorted(int(p[len("blocks/block-"):-len(".json")]) for p in files
                  if p.count("/") == 1 and p.startswith("blocks/block-") and p.endswith(".json"))


def journal_format(parsed) -> str | None:
    co = parsed.get("coordinator.jsonl") or []
    return (E._first_at(co, 1) or {}).get("journal_format")


# ------------------------------------------------------------------ rows, both rules, one combination

def module_for(fmt):
    return M35 if fmt == "stand-v3.5" else M36


def prefix_pass(mod, journals, pre, order, overlap_first, keep_cut=False):
    """One call of prefix_outcomes with the per-block sets, the traversal and the inner order (hooks s1-s5)."""
    H.reset(order=order, prefix_pretaint=pre, overlap_first=overlap_first, keep_cut=keep_cut)
    try:
        out = mod.prefix_outcomes(json.loads(json.dumps(journals)))
        caps = {}
        for b, cap in H.prefix.items():
            res = cap.get("result")
            caps[b] = {"tainted": sorted(cap["fnd"].tainted) if "fnd" in cap else None,
                       "applied": sorted(H.prefix_pretaint.get(b, ())), "cut": cap["cut"],
                       "tasks": None if res is None else {F.tkey(t): P.task_summary(t) for t in res["tasks"]
                                                          if t["key"]["block"] == b}}
        applied = list(H.applied)
    finally:
        H.reset()
    return {x["block"]: x for x in out["blocks"]}, caps, applied


class Fix:
    """Pass 1 (prefix-3.4) and the fixpoint of every prefix (prefix-variant1-74) of one archive, one combination."""

    def __init__(self, mod, journals, order="identity", inner="tasks_then_overlap"):
        pre, self.passes = {}, []
        for n in range(1, MAX_PASSES + 1):
            rows, caps, applied = prefix_pass(mod, journals, pre, order, inner == "overlap_first")
            got = {b: c["tainted"] for b, c in caps.items() if c["tainted"] is not None}
            self.passes.append({"given": {b: sorted(v) for b, v in pre.items()}, "found": got, "applied": applied})
            if n == 1:
                self.rows1, self.caps1 = rows, caps
            if all(got[b] == sorted(pre.get(b, ())) for b in got):
                self.rows, self.caps = rows, caps
                break
            pre = dict(got)
        else:
            raise RuntimeError(f"no fixpoint of the prefixes in {MAX_PASSES} passes")
        self.fixpoint_pass = {b: next(i + 1 for i, p in enumerate(self.passes)
                                      if p["found"].get(b) == p["given"].get(b, []))
                              for b in self.caps if self.caps[b]["tainted"] is not None}

    def own_sets_only(self) -> bool:
        for j in range(1, len(self.passes)):
            for b, added in self.passes[j]["applied"]:
                if added != self.passes[j - 1]["found"].get(b, []):
                    return False
        return all(a == [] for _, a in self.passes[0]["applied"])


CACHE = {}


def fix_of(mod, archive, order, inner):
    """Fix of one archive (by the SHA-256 of its canonical JSON and the module) and combination, cached per process."""
    key = (id(mod), canon_sha(archive), order, inner)
    if key not in CACHE:
        CACHE[key] = Fix(mod, archive, order, inner)
    return CACHE[key]


def whole_pass(mod, journals, order="identity", inner="tasks_then_overlap", keep_cut=False):
    key = ("whole", id(mod), canon_sha(journals), order, inner, keep_cut)
    if key not in CACHE:
        CACHE[key] = prefix_pass(mod, journals, {}, order, inner == "overlap_first", keep_cut=keep_cut)
    return CACHE[key]


def rule_rows(fx, b) -> dict:
    """The rows of block b under both rules (as computed, failures in detection order), with their prefix data."""
    c1, cf = fx.caps1.get(b) or {}, fx.caps.get(b) or {}
    return {RULE_34: {"row": fx.rows1.get(b), "tainted": c1.get("tainted"), "tasks": c1.get("tasks")},
            RULE_V1: {"row": fx.rows.get(b), "tainted": cf.get("tainted"), "applied": cf.get("applied"),
                      "fixpoint_pass": fx.fixpoint_pass.get(b), "tasks": cf.get("tasks")}}


# ------------------------------------------------------------------ comparisons

def fields_differing(a, b) -> list:
    return P.fields_differing(a, b)


def classify(a, b) -> dict:
    """Fields in which two rows differ, each classed: an unordered list (equal when that list is ordered by its
    canonical JSON) or a difference of value/outcome."""
    out = {}
    for f in fields_differing(a, b):
        x, y = (a or {}).get(f), (b or {}).get(f)
        if isinstance(x, list) and isinstance(y, list) and sorted(map(canon, x)) == sorted(map(canon, y)):
            out[f] = "unordered_list"
        elif isinstance(x, dict) and isinstance(y, dict) and all(
                v == "unordered_list" for v in classify(x, y).values()):
            out[f] = "unordered_list"
        else:
            out[f] = "value"
    return out


def summary(row) -> dict | None:
    if row is None:
        return None
    s = sort_failures(row)
    fl = row.get("failures") if isinstance(row.get("failures"), list) else (row.get("known_links") or {}).get("failures")
    return {"status": row.get("status"), "pair_outcome_prefix": row.get("pair_outcome_prefix"),
            "reason_codes": row.get("reason_codes"), "failure_kinds": row.get("failure_kinds"),
            "integrity_accepted": row.get("integrity_accepted"), "failures": None if fl is None else len(fl),
            "detection_order_is_sorted": canon(s) == canon(row),
            "canonical_sha256": canon_sha(s), "detection_order_sha256": canon_sha(row)}


def tasks_brief(tasks) -> dict | None:
    if tasks is None:
        return None
    return {f"{t['control']}/{t['label']}": {"outcome": t["outcome"], "reason_code": t.get("reason_code")}
            for t in tasks.values()}


def core(mod, row) -> dict:
    return P.core(mod, row)


# ------------------------------------------------------------------ input comparison (block files only)

def raw_journals(run) -> dict:
    """The final journals' bytes as load_dir reads them (a torn tail removed)."""
    return E.load_dir(run.evdir, with_raw=True)[2]


def _record_key(rec, ordinal: int) -> tuple:
    """The key of a record within its journal: its seq; a record without an integer seq by its ordinal among such."""
    s = rec.get("seq") if isinstance(rec, dict) else None
    return (0, s) if type(s) is int else (1, ordinal)


def _keyed(recs, lines) -> dict:
    """{key: [(record, line bytes, line number), ...]} with multiplicity in file order (one line per record, as
    parse_journal_bytes reads them)."""
    out, ns = {}, 0
    for i, (rec, line) in enumerate(zip(recs, lines), 1):
        if not (isinstance(rec, dict) and type(rec.get("seq")) is int):
            ns += 1
        out.setdefault(_record_key(rec, ns), []).append((rec, line, i))
    return out


def _key_out(key):
    return key[1] if key[0] == 0 else f"no_seq:{key[1]}"


def compare_inputs(asm, cut, raw, files, category) -> dict:
    """Composition and bytes of the segment archive against the archive truncated at the base's cut of b.  Records are
    matched by journal and seq (multiplicity in file order), never by position; the line of a truncated record is the
    line of the final journal with the same key."""
    seg_names, cut_names = set(asm["parsed"]), set(cut or {})
    comp, lines, ranges, only_seg, only_cut, not_found = {}, [], [], [], [], []
    for n in sorted(seg_names | cut_names):
        a = asm["parsed"].get(n)
        t = (cut or {}).get(n)
        ca = None if a is None else {"clock_id": E._journal_clock(a), "role": (E._first_at(a, 1) or {}).get("role"),
                                     **_seq_range(a)}
        ct = None if t is None else {"clock_id": E._journal_clock(t), "role": (E._first_at(t, 1) or {}).get("role"),
                                     **_seq_range(t)}
        comp[n] = {"segments": ca, "truncated": ct, "equal": ca == ct}
        if a is None or t is None:
            continue
        la = _lines(asm["archive"][n])
        if len(la) != len(a):
            raise RuntimeError(f"{n}: lines and records of the segment archive differ in number")
        ka = _keyed(a, la)
        rl = _lines(raw.get(n, b""))
        kf = _keyed(E.parse_journal_bytes(raw.get(n, b"")), rl)
        # the truncated records with the lines of the final journal of the same key and occurrence
        kt, ns = {}, 0
        for rec in t:
            if not (isinstance(rec, dict) and type(rec.get("seq")) is int):
                ns += 1
            key = _record_key(rec, ns)
            occ = len(kt.get(key, []))
            fl = kf.get(key, [])
            if occ < len(fl) and canon(fl[occ][0]) == canon(rec):
                kt.setdefault(key, []).append((rec, fl[occ][1], fl[occ][2]))
            else:
                kt.setdefault(key, []).append((rec, None, None))
                not_found.append({"journal": n, "seq": _key_out(key)})
        for key in sorted(set(ka) | set(kt), key=lambda k: (min(x[2] for x in ka[k]) if k in ka else 1 << 60, k)):
            xs, ys = ka.get(key, []), kt.get(key, [])
            for j in range(max(len(xs), len(ys))):
                x = xs[j] if j < len(xs) else None
                y = ys[j] if j < len(ys) else None
                if x is None:
                    only_cut.append({"journal": n, "seq": _key_out(key), "occurrence": j + 1})
                    continue
                if y is None:
                    only_seg.append({"journal": n, "seq": _key_out(key), "occurrence": j + 1})
                    continue
                if x[1] == y[1]:
                    continue
                rec = x[0]
                lines.append({"journal": n, "seq": _key_out(key), "occurrence": j + 1,
                              "event": rec.get("event") if isinstance(rec, dict) else None,
                              "segment_line": x[2], "truncated_line": y[2],
                              "segment_line_sha256": sha(x[1]),
                              "truncated_line_sha256": None if y[1] is None else sha(y[1]),
                              "parsed_equal": canon(x[0]) == canon(y[0])})
    # every received segment against the same byte range of the final journal
    for x in asm["inputs"]:
        if x.get("kind") not in ("segment", "bridge") or not x.get("verified"):
            continue
        seg = files.get(x["segment"])
        a, z = int(x["from_bytes"]), int(x["to_bytes"])
        fin = raw.get(x["journal"], b"")[a:z]
        ranges.append({"segment": x["segment"], "gives_recorded_digest": True,
                       "final_range_equal": fin == seg,
                       "final_range_gives_recorded_digest": sc.chain_step(x["previous_chain_sha256"], fin)
                       == x["chain_sha256"] if x["kind"] == "segment" else None})
    differing_ranges = [r["segment"] for r in ranges if not r["final_range_equal"]]
    cause = None
    if lines or differing_ranges or only_seg or only_cut:
        cause = ("the final journal differs from the received segment: the segment gives the chain digest recorded "
                 "in the block file, the same byte range of the final journal does not"
                 + ("; test copy: journals changed after the run by tamper_v3.py" if category == "stored_test_copy"
                    else ""))
    return {"journals_segments": sorted(seg_names), "journals_truncated": sorted(cut_names),
            "matched_by": "journal and seq (multiplicity in file order), never by position",
            "composition_equal": all(v["equal"] for v in comp.values()), "composition": comp,
            "composition_differing": sorted(n for n, v in comp.items() if not v["equal"]),
            "bytes_equal": not (lines or only_seg or only_cut or not_found),
            "lines_compared": sum(len(_lines(asm["archive"][n])) for n in seg_names & cut_names),
            "lines_differing": lines, "only_in_segments": only_seg, "only_in_truncated": only_cut,
            "truncated_records_without_final_line": not_found, "segments_checked": len(ranges),
            "segments_differing_from_final_range": differing_ranges, "cause": cause}


# ------------------------------------------------------------------ late information (final audit only)

def late_info(run) -> dict:
    f = P.file_of(run)
    data = f.read_bytes()
    d = json.loads(data.decode("utf-8"))
    return {"source": f"final74/out/{f.name}", "source_sha256": sha(data),
            "blocks": {x["block"]: x for x in d["blocks"]}}


# ------------------------------------------------------------------ one run

def category(run) -> str:
    return P.category(run)


def block_files(run) -> dict:
    if run.kind == "copy" or not (run.evdir / "blocks").is_dir():
        return {}
    return E.read_blocks(run.evdir)


def combos_of(mod, archive, b, whole_journals=None):
    """The rows of block b under both rules for the 10 combinations: {combo: {rule: row}} (whole_journals: a row
    without prefix recount, from the whole archive, single pass)."""
    out = {}
    for o, i in COMBOS:
        if whole_journals is not None:
            rows, _, _ = whole_pass(mod, whole_journals, o, i)
            out[(o, i)] = {RULE_34: rows.get(b), RULE_V1: rows.get(b)}
        else:
            fx = fix_of(mod, archive, o, i)
            out[(o, i)] = {RULE_34: fx.rows1.get(b), RULE_V1: fx.rows.get(b)}
    return out


def order_report(rows_by_combo) -> dict:
    out = {}
    for rule in (RULE_34, RULE_V1):
        ref = rows_by_combo[REF][rule]
        sorted_diff, raw_diff = {}, {}
        for c in COMBOS:
            if c == REF:
                continue
            r = rows_by_combo[c][rule]
            name = f"{c[0]}/{c[1]}"
            if canon(r) != canon(ref):
                raw_diff[name] = fields_differing(r, ref)
            if canon(sort_failures(r)) != canon(sort_failures(ref)):
                sorted_diff[name] = classify(sort_failures(r), sort_failures(ref))
        kinds = sorted({k for v in sorted_diff.values() for k in v.values()})
        out[rule] = {"combinations_differing_after_sorting": sorted_diff,
                     "combinations_differing_without_sorting": raw_diff,
                     "cause": None if not sorted_diff else
                     ("difference of outcome or value" if "value" in kinds else "another unordered list")}
    return out


def evaluate_run(run) -> dict:
    """Rows with a block file are enumerated from the block files received under blocks/ (order from the file name;
    block, control and the module of the recount from the block file and its received segments).  The final archive
    gives only the rows of blocks without a block file, the comparison of inputs and the late information."""
    cat = category(run)
    journals = P.journals_of(run)
    fmt = journal_format(journals)
    mod = module_for(fmt)
    rows_w, caps_w, _ = whole_pass(mod, journals, keep_cut=True)
    co = P.coordinator(journals)
    ctl = {r["block"]: r.get("control") for r in co if r.get("event") == "declare_block"}
    order_of = {r["block"]: r.get("order", 0) for r in co if r.get("event") == "declare_block"}
    files = block_files(run)
    raw = raw_journals(run) if files else {}
    captured = P.segment_archives(run)["archives"] if files else {}
    late = late_info(run)
    fin = (F.file_of(run))
    out_rows = []
    tot = {"rows": 0, **{lab: 0 for lab in LABELS}}
    items = []                       # (order, 0 with a block file / 1 without, block, control, block file or None)
    for k in block_file_orders(files):
        rel = f"blocks/block-{k:03d}.json"
        try:
            doc = json.loads(files[rel].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            doc = None
        doc = doc if isinstance(doc, dict) else {}
        items.append((k, 0, doc.get("block"), doc.get("control"), doc))
    with_file = {x[2] for x in items}
    items += [(order_of.get(b, 0), 1, b, ctl.get(b), None) for b in rows_w if b not in with_file]
    for k, _, b, control, doc in sorted(items, key=lambda x: (x[0], x[1], str(x[2]))):
        rel = f"blocks/block-{k:03d}.json"
        r = {"block": b, "control": control, "order": k}
        cap = caps_w.get(b) or {}
        issued = None
        rmod = mod
        if doc is not None:
            asm = assemble(files, k)
            archive = asm["parsed"]
            rmod = module_for(journal_format(archive))
            label = "received_segments" if not asm["problems"] and b is not None else "received_segments_unverified"
            issued = doc.get("prefix")
            r["file"] = rel
            r["input"] = {"source": "the verified stored segments of blocks 1..b named by the block files (blocks/ "
                                    "only, no journal read); block, control and order from the block file",
                          "journal_format": journal_format(archive), "journals": sorted(archive),
                          "inputs": len(asm["inputs"]), "inputs_sha256": inputs_sha256(asm["inputs"]),
                          "archive": asm["archive_summary"], "archive_sha256": canon_sha(archive),
                          "assembly_problems": asm["problems"] + ([] if b is not None else
                                                                  [f"{rel}: no block id in the block file"]),
                          "equal_to_base_assembly": canon(archive) == canon(captured.get(b))}
            r["input_comparison"] = compare_inputs(asm, cap.get("cut"), raw, files, cat)
        elif cap.get("cut") is not None:
            label = "reconstruction_from_truncated_archive"
            archive = cap["cut"]
            r["file"] = None
            r["input"] = {"source": "reconstruction: the final archive truncated at the cut the base builds for b "
                                    "(no stored segment of this block)",
                          "journal_format": journal_format(archive), "journals": sorted(archive),
                          "archive_sha256": canon_sha(archive)}
        else:
            label = "no_prefix_recount"
            archive = None
            r["file"] = None
            r["input"] = {"source": "no prefix recount (no cut): the row of the whole archive",
                          "reason_codes": (rows_w.get(b) or {}).get("reason_codes")}
        r["label"] = label
        tot["rows"] += 1
        tot[label] += 1
        if archive is not None:
            fx = fix_of(rmod, archive, *REF)
            rr = rule_rows(fx, b)
            combos = combos_of(rmod, archive, b)
        else:
            rr = {RULE_34: {"row": rows_w.get(b)}, RULE_V1: {"row": rows_w.get(b)}}
            combos = combos_of(mod, None, b, whole_journals=journals)
        rules = {}
        for rule in (RULE_34, RULE_V1):
            x = rr[rule]
            rules[rule] = {"summary": summary(x["row"]), "detection_log": detection_log(x["row"]),
                           "tainted": x.get("tainted"), "tasks": tasks_brief(x.get("tasks"))}
            if rule == RULE_V1:
                rules[rule].update(applied=x.get("applied"), fixpoint_pass=x.get("fixpoint_pass"))
        old, v1 = rr[RULE_34]["row"], rr[RULE_V1]["row"]
        rules["difference_of_rules"] = {"fields": fields_differing(sort_failures(old), sort_failures(v1)),
                                        "pair_outcome": None if (old or {}).get("pair_outcome_prefix") ==
                                        (v1 or {}).get("pair_outcome_prefix") else
                                        [(old or {}).get("pair_outcome_prefix"), (v1 or {}).get("pair_outcome_prefix")],
                                        "tasks": P.task_diffs(rr[RULE_34].get("tasks"), rr[RULE_V1].get("tasks"))}
        r["rules"] = rules
        r["orders"] = order_report(combos)
        # cross-checks against 74 (same input, same rule: the canonical SHA-256 of the row as computed)
        lb = late["blocks"].get(b) or {}
        if doc is not None:
            ss = lb.get("stored_segments") or {}
            r["against_74"] = {"source": "stored_segments of prefix74",
                               "prefix_3_4_equal": (ss.get("old_rule") or {}).get("canonical_sha256") == canon_sha(old),
                               "variant1_equal": (ss.get("variant1") or {}).get("canonical_sha256") == canon_sha(v1)}
            r["issued"] = {"core_equal": core(rmod, old) == core(rmod, issued),
                           "full_equal_as_computed": canon(old) == canon(issued),
                           "full_equal_sorted_against_issued_as_written": canon(sort_failures(old)) == canon(issued),
                           "full_equal_both_sorted": canon(sort_failures(old)) == canon(sort_failures(issued)),
                           "fields_differing_sorted_against_issued": fields_differing(sort_failures(old), issued),
                           "variant1_fields_differing_from_issued": fields_differing(sort_failures(v1),
                                                                                     sort_failures(issued))}
        elif label == "reconstruction_from_truncated_archive":
            r["against_74"] = {"source": "per-prefix rows (truncated archive) of prefix74",
                               "prefix_3_4_equal": (lb.get("old_rule") or {}).get("canonical_sha256") == canon_sha(old),
                               "variant1_equal": (lb.get("variant1") or {}).get("canonical_sha256") == canon_sha(v1)}
        # late information, final audit only
        w = rows_w.get(b)
        r["late_information"] = {
            "note": "information of the later reconciliation, for the final audit only; never an input of the "
                    "preliminary row",
            "whole_archive_row": {"prefix_3_4": summary(w),
                                  "fields_differing_from_new_row": fields_differing(sort_failures(w), sort_failures(old)),
                                  "variant1_from_74": (lb.get("whole_archive") or {}).get("variant1")},
            "final73": lb.get("final73"),
            "final73_pair_outcome_differs_from_variant1": None if not lb.get("final73") or lb["final73"].get("refused")
            or (v1 or {}).get("status") != "confirmed"
            else lb["final73"].get("pair_outcome") != (v1 or {}).get("pair_outcome_prefix"),
            "final73_note": None if (v1 or {}).get("status") == "confirmed" else
            f"no preliminary outcome: the new row is {(v1 or {}).get('status')}; not compared with the final outcome"}
        if doc is not None:
            r["late_information"]["final_archive_cross_check"] = {
                "note": "the block, control and order of the block file against the declare_block record of the final "
                        "coordinator journal; a cross-check only, never the key of the row",
                "block_in_final_archive": b in rows_w, "order_in_final_archive": order_of.get(b),
                "control_in_final_archive": ctl.get(b),
                "final_archive_block_matches": b in rows_w and order_of.get(b) == k and ctl.get(b) == control}
        out_rows.append(r)
    res = {
        "format": FORMAT, "evidence_kind": EVIDENCE,
        "program": {"name": "segments75.py", "sha256": program_sha256()},
        "imports_read_only": {"final73.py": F.program_sha256(), "prefix74.py": P.program_sha256()},
        "base": {"program": V36.BASE_PROGRAM, "sha256": V36.BASE_SHA256,
                 "loader": "evaluate_v35.load_base" if mod is M35 else "evaluate_v36.load_base",
                 "substitutions_final73": len(F.SUBST73), "substitutions_74": ["prefix74.S5", "prefix74.S4"]},
        "frozen_programs_sha256": F.frozen_sha256(),
        "rule_ids": RULE_IDS, "failure_order": FAILURE_ORDER,
        "combinations": [f"{o}/{i}" for o, i in COMBOS], "reference_combination": f"{REF[0]}/{REF[1]}",
        "run": run.name, "run_kind": run.kind, "category": cat, "journal_format": fmt,
        "construction": F.S4_CONSTRUCTION if run.kind == "copy" else None,
        "late_information_source": {"prefix74": late["source"], "sha256": late["source_sha256"],
                                    "final73": f"final73/out/{fin.name}"},
        "labels": tot, "blocks": out_rows,
    }
    res["totals"] = totals(out_rows)
    return res


def totals(rows) -> dict:
    t = {"rows": len(rows), "by_label": {}, "orders": {}}
    for r in rows:
        t["by_label"][r["label"]] = t["by_label"].get(r["label"], 0) + 1
        for rule in (RULE_34, RULE_V1):
            o = r["orders"][rule]
            x = t["orders"].setdefault(rule, {"differing_after_sorting": [], "differing_without_sorting": []})
            if o["combinations_differing_after_sorting"]:
                x["differing_after_sorting"].append(r["control"])
            if o["combinations_differing_without_sorting"]:
                x["differing_without_sorting"].append(r["control"])
    rec = [r for r in rows if r["label"] in WITH_FILE]
    if rec:
        t["received"] = {
            "files": len(rec),
            "unverified": sum(r["label"] == "received_segments_unverified" for r in rec),
            "final_archive_block_matches": sum(r["late_information"]["final_archive_cross_check"]
                                               ["final_archive_block_matches"] for r in rec),
            "only_in_segments": sum(len(r["input_comparison"]["only_in_segments"]) for r in rec),
            "only_in_truncated": sum(len(r["input_comparison"]["only_in_truncated"]) for r in rec),
            "equal_to_base_assembly": sum(r["input"]["equal_to_base_assembly"] for r in rec),
            "assembly_problems": sum(len(r["input"]["assembly_problems"]) for r in rec),
            "composition_equal": sum(r["input_comparison"]["composition_equal"] for r in rec),
            "bytes_equal": sum(r["input_comparison"]["bytes_equal"] for r in rec),
            "lines_differing": sum(len(r["input_comparison"]["lines_differing"]) for r in rec),
            "segments_checked": sum(r["input_comparison"]["segments_checked"] for r in rec),
            "segments_differing_from_final_range": sum(len(r["input_comparison"]["segments_differing_from_final_range"])
                                                       for r in rec),
            "issued_core_equal": sum(r["issued"]["core_equal"] for r in rec),
            "issued_full_equal_as_computed": sum(r["issued"]["full_equal_as_computed"] for r in rec),
            "issued_full_equal_sorted": sum(r["issued"]["full_equal_sorted_against_issued_as_written"] for r in rec),
            "variant1_changes": [r["control"] for r in rec if r["rules"]["difference_of_rules"]["fields"]],
            "against_74": sum(r["against_74"]["prefix_3_4_equal"] and r["against_74"]["variant1_equal"] for r in rec)}
    rc = [r for r in rows if r["label"] == "reconstruction_from_truncated_archive"]
    if rc:
        t["reconstruction"] = {"rows": len(rc), "against_74": sum(r["against_74"]["prefix_3_4_equal"]
                                                                   and r["against_74"]["variant1_equal"] for r in rc)}
    return t


# ------------------------------------------------------------------ same beginning, different continuations

def shared_beginning(orig_res, copy_res) -> dict:
    """The original second run of 3.6 (rows from the received segments) and the copy S4 (reconstruction rows): blocks
    whose input archives are identical (canonical JSON) must give byte-identical new rows under both rules and all
    10 combinations."""
    a = {x["control"]: x for x in orig_res["blocks"]}
    b = {x["control"]: x for x in copy_res["blocks"]}
    out = []
    for c in sorted(set(a) & set(b), key=lambda x: a[x]["order"]):
        same_in = a[c]["input"].get("archive_sha256") == b[c]["input"].get("archive_sha256")
        rows_eq = all(a[c]["rules"][rule]["summary"]["canonical_sha256"] == b[c]["rules"][rule]["summary"]["canonical_sha256"]
                      for rule in (RULE_34, RULE_V1))
        out.append({"control": c, "labels": [a[c]["label"], b[c]["label"]], "input_identical": same_in,
                    "new_rows_identical": rows_eq,
                    "orders_identical": canon(a[c]["orders"]) == canon(b[c]["orders"])})
    return {"original": orig_res["run"], "copy": copy_res["run"], "blocks": out,
            "shared": [x["control"] for x in out if x["input_identical"]],
            "shared_rows_identical": all(x["new_rows_identical"] and x["orders_identical"]
                                         for x in out if x["input_identical"])}


def continuation_check(run, b_order: int, other) -> dict:
    """Synthetic: the files of blocks/ of blocks 1..b kept; afterwards (A) the run's own later files, (B) none,
    (C) the later files of another run at the same paths.  The new rows of block b must be byte-identical."""
    files = block_files(run)
    keep = {p: x for p, x in files.items() if int(p[len("blocks/block-"):len("blocks/block-") + 3]) <= b_order}
    later_other = {p: x for p, x in block_files(other).items()
                   if int(p[len("blocks/block-"):len("blocks/block-") + 3]) > b_order}
    variants = {"A_own_continuation": files, "B_no_continuation": keep, "C_other_run_continuation": {**keep, **later_other}}
    rows = {}
    for name, fs in variants.items():
        asm = assemble(fs, b_order)
        mod = module_for(journal_format(asm["parsed"]))
        fx = Fix(mod, asm["parsed"])          # not cached: each variant recounted
        bk = json.loads(fs[f"blocks/block-{b_order:03d}.json"].decode("utf-8"))["block"]
        rows[name] = {"inputs_sha256": inputs_sha256(asm["inputs"]),
                      "prefix_3_4_sha256": canon_sha(sort_failures(fx.rows1[bk])),
                      "variant1_sha256": canon_sha(sort_failures(fx.rows[bk])),
                      "files": len(fs)}
    vals = list(rows.values())
    return {"run": run.name, "block_order": b_order, "other_run": other.name, "variants": rows,
            "identical": all((v["inputs_sha256"], v["prefix_3_4_sha256"], v["variant1_sha256"]) ==
                             (vals[0]["inputs_sha256"], vals[0]["prefix_3_4_sha256"], vals[0]["variant1_sha256"])
                             for v in vals)}


# ------------------------------------------------------------------ main

def all_runs():
    return F.all_runs()


def file_of(run) -> Path:
    return OUT / ("segments75_" + (F.S4_NAME if run.kind == "copy" else F.out_name(run.name)[:-5]) + ".json")


RESULTS = {}


def result_of(run, runs) -> dict:
    if run.name in RESULTS:
        return RESULTS[run.name]
    res = evaluate_run(run)
    if run.kind == "copy":
        orig = next(r for r in runs if r.name == F.S4_SOURCE)
        res["shared_beginning_with_original"] = shared_beginning(result_of(orig, runs), res)
        res["note_copy"] = f"results of the copy in memory; they are never results of the original run {F.S4_SOURCE}"
    if run.name == "controls_v37_run/binding-3500":
        other = next(r for r in runs if r.name == "controls_v36_run/staggered-3500")
        res["different_continuations"] = [continuation_check(run, k, other) for k in (4, 7)]
    if "/tamper/" in run.name and run.name.startswith("controls_run_v34/"):
        orig = next(r for r in runs if r.name == "controls_run_v34/controls-3500")
        o = {x["control"]: x for x in result_of(orig, runs)["blocks"]}
        res["same_segments_as_original"] = {
            "original": orig.name,
            "note": "the blocks/ of the copy is a byte copy of the original run's; the final journals of the copy "
                    "were changed after the run; copy results, never results of the original run",
            "blocks": {x["control"]: {"input_identical": x["input"].get("inputs_sha256") ==
                                      o[x["control"]]["input"].get("inputs_sha256"),
                                      "new_rows_identical": all(
                                          x["rules"][rule]["summary"]["canonical_sha256"] ==
                                          o[x["control"]]["rules"][rule]["summary"]["canonical_sha256"]
                                          for rule in (RULE_34, RULE_V1))}
                       for x in res["blocks"] if x["label"] == "received_segments"}}
    RESULTS[run.name] = res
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
        print(f"{run.name}: {res['labels']}; totals {json.dumps(res['totals'], ensure_ascii=False)}")
    if a.check and not a.only:
        extra = extra_outputs(runs)
        for p in extra:
            print(f"EXTRA: {p.name}")
        bad += len(extra)
    return 1 if bad else 0


def extra_outputs(runs) -> list:
    """Files out/segments75_*.json that no run produces."""
    want = {file_of(r) for r in runs}
    return sorted(p for p in OUT.glob("segments75_*.json") if p not in want)


if __name__ == "__main__":
    raise SystemExit(main())
