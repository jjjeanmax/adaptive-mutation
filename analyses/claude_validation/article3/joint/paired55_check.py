"""Prediction 1 of NEXT_COMPARISON.md on the frozen plan paired55-v1 of Codex (article 3; message 22).

Evidence kinds.  Calling the frozen decision functions of Codex on the PLANNED inputs of paired55-v1
is a calculation model ("расчётная модель на плановых входах"): nothing is executed on the stand,
no admission reading, delay or outcome exists, and none is computed.  Hash comparisons and the
reading of his plan files are document and code reading ("чтение документа", "чтение кода").  The
block key (kind, history order, kept parameter, case, end of approval) and the side of a point are
plan labels: they are recomputed here from the published generator constants only to group the
points; every number that depends on them is marked "plan label, not available to a controller".

Inputs (all read-only; the checkout of main is found through common/paths.py, CV_MAIN_ROOT):
- ``analyses/article_chain_20261221/joint55/`` of Codex: PLAN.md, README.md, inputs55.py,
  manifest.json, rules.json, proposals.json, check55.py;
- the 56 frozen source files listed in ``article3/NEXT_COMPARISON.md`` (table of section 2);
- the lead's frozen tooling ``article3/joint/phase_direct.py`` (``make_copy``, ``run_driver``,
  ``DRIVER``, ``divergence_points``, ``frozen_rules``) and its stored ``phase_direct.json``;
- the verbatim copies of five plan files in ``article3/joint55/`` (must equal the checkout).

What is computed.
1. sha256 of the raw and of the LF-normalised bytes of the 56 frozen files at the checkout, against
   the table of NEXT_COMPARISON.md, against rules.json of Codex and against ``frozen_rules`` of
   phase_direct.json; the import closure of the nine frozen roots is traced again in the private
   copy of this checkout and must be exactly the 56 files.
2. sha256 of the plan files; manifest.json against the recorded sums of message 22 (inputs
   cd38996c..., protocol with LF 2fad0f7e...) and against the files themselves.
3. A private copy of the code of Codex (phase_direct.make_copy plus the joint55 folder).  In it,
   ``python -B -S inputs55.py`` (his own manifest check) and ``python -B -S check55.py`` (his
   recount) run unchanged; then a small generator driver runs ``inputs55.generate()`` in a separate
   ``python -B -S`` interpreter and serialises the list exactly as his manifest does (one JSON line
   per point, sorted keys, no spaces, LF); the sha256 of that file must equal the recorded sum.
   No module of Codex is ever imported into this process.
4. Own format check of every point against the input of ``divergence_points`` (series, op, who,
   calls = next/prepare/reserve rows, tick) and against the fields that the frozen ``view`` reads;
   points that would need an invented field are counted (``not_convertible``).  No conversion is
   needed on this plan; the fields that recorded rows have and the plan rows lack are listed.
5. ``phase_direct.divergence_points`` on the 960 points with the 56 frozen LF sums as guard; the
   same driver spec is run once more through ``phase_direct.run_driver`` to keep the per-point
   tokens, and the per-level counts must equal the report of divergence_points.
6. An auxiliary driver (AUX_DRIVER, separate ``python -B -S`` interpreter) records for every point
   the common input check (reservation/monitor.check_inputs), the approval49 service binding gate,
   the classifier codes, the state, and the answers of approval49.observer.estimate for the four
   modes (validity, action, size of the phase set, evidence reason).
7. Per information level (L0 = phase/observable, L1 = ledger_phase/ledger_direct of the approval49
   interface): points, same action, both valid with different actions, one abstains or raises,
   exceptions, invalid inputs (rejected by the common input check), holds of both methods, actions of
   each method, blocks with different actions; the changes between levels for each method; the
   numbers of README.md and proposals.json of Codex; the verdict on prediction 1.

Usage (from this folder; CV_MAIN_ROOT = a checkout of main 812fd9f):
    python -X utf8 -B paired55_check.py              # print a summary
    python -X utf8 -B paired55_check.py --write      # also store paired55_check.json next to this file
    python -X utf8 -B paired55_check.py --check      # recompute and compare with paired55_check.json
    python -X utf8 -B paired55_check.py --copy DIR   # reuse (or create) a private copy in DIR; the
                                                     # serialised inputs stay in DIR/paired55_inputs.jsonl
Exit status: 0 if every check holds (and, with --check, the stored JSON equals the recount),
1 if a recount disagrees or a check fails, 2 if the checkout or the plan is absent.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
for p in (str(CV), str(HERE.parent), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)
if __package__:                        # imported as joint.paired55_check
    from . import phase_direct as PD   # noqa: E402
else:                                  # run as a script from this folder
    import phase_direct as PD          # noqa: E402
from common import paths  # noqa: E402

OUTPUT = HERE / "paired55_check.json"
MAIN_REVISION = "812fd9f"
MAIN_COMMIT = "812fd9f02157ed4b9f4f5d21ef64c2a3c90b025a"
PLAN_ID = "paired55-v1"
PLAN_SEED = "20261223-55"
CHAIN = Path("analyses") / "article_chain_20261221"
PLAN_REL = CHAIN / "joint55"
PLAN_FILES = ("PLAN.md", "README.md", "inputs55.py", "manifest.json", "rules.json", "proposals.json", "check55.py")
COPIED = ("PLAN.md", "inputs55.py", "manifest.json", "rules.json", "proposals.json")
COPY_DIR = HERE.parent / "joint55"              # verbatim copies in the lead's branch
NEXT = HERE.parent / "NEXT_COMPARISON.md"
NEXT_SHA256 = "72b143f381ff55c364f4c98b0ffdb579704f2976d39591a258ee11b9a3158aae"   # message 02 / 18
RECORDED = {"input_sha256": "cd38996cc9d323614499730e7d15a2ccc1c59876d2c3a9212d23502aa5f0d3eb",
            "protocol_sha256_lf": "2fad0f7eb5c154e63d9ebd4a006e3673d0d4a42feef9ae59a4c07c9bd0a5322e"}
TOOLING = (Path("analyses/claude_validation/article3/joint/phase_direct.py"),
           Path("analyses/claude_validation/article3/joint/phase_direct.json"),
           Path("analyses/claude_validation/article3/NEXT_COMPARISON.md"))
LEVELS = (("L0", "phase", "observable"), ("L1", "ledger_phase", "ledger_direct"))
POLICIES = PD.POLICIES                         # ('phase', 'observable', 'ledger_phase', 'ledger_direct')
TOKEN_NAME = {"0": "a0 (valid answer)", "S": "aS", "E": "aE", "n": "a0 (invalid answer)",
              "x": "exception", "?": "unknown"}
PLAN_LABEL = "plan label, not available to a controller"
EVIDENCE = "расчётная модель на плановых входах; исполнения нет, исхода нет"

# Generator constants of inputs55.py (code reading), used ONLY to recompute plan labels.
KINDS = ("items", "access", "find", "channel", "retain")
ORDERS = ("es", "se")
KEEPS = ("e", "s")
CASES = ("steady", "flip", "both", "gap", "missing", "shadow", "wrong", "conflict")
ENDS = ("close", "cancel", "confirm")

# Fields of a recorded calls.jsonl row of approval49 that the plan rows do not carry, and the code
# reading that shows that the frozen view does not read them.
ABSENT_FIELDS = {
    "calls[*].inputs": "request inputs of the coordinator; not read by ledger48/observer.view -> "
                       "contrast26/run.view -> reservation/monitor.view (monitor.py:9-18 copies sent, "
                       "arrived, peer, ticket and reply only)",
    "calls[0].reply.answer.job": "hidden plan of the recorded series; monitor.view keeps only "
                                 "answer['grant'] (monitor.py:10,17), contrast26/run.view reads policy and "
                                 "seed (run.py:22-24), monitor.view reads distorted (monitor.py:15)",
}
# Code reading: which modes the two information levels of message 22 mean (file, line, text).
LEVEL_ANCHORS = [
    (PLAN_REL / "check55.py", 23, "from approval49.observer import estimate", "his recount calls the approval49 interface"),
    (PLAN_REL / "check55.py", 27, "pairs = [('phase','observable'), ('ledger_phase','ledger_direct')]",
     "the two compared pairs = the two information levels"),
    (PLAN_REL / "check55.py", 48, "ans = estimate(who,(policy,seed,records,packet),tick)", "one call per mode"),
    (PD.LOOP / "approval49/observer.py", 59, "extended = policy in ('ledger_phase','ledger_direct')",
     "L1 = the approval history is read"),
    (PD.LOOP / "approval49/observer.py", 60, "method = 'phase' if policy in ('phase','ledger_phase') else 'observable'",
     "phase method or direct rule inside a level"),
    (PD.LOOP / "approval49/observer.py", 72, "effective = None if history is None else destination(",
     "L1: the approval history decides the position"),
    (PD.LOOP / "approval49/observer.py", 77, "elif short is None or (grant is not None and grant != short):",
     "L0: assignment against the ledger shortage, disagreement -> None"),
    (PD.LOOP / "approval49/observer.py", 83, "ans = base.estimate(who,(method,seed,[amended,*records[1:]],None),tick)",
     "both levels: then the same fork of contrast26"),
    (PD.LOOP / "contrast26/run.py", 30, "if policy == 'phase':", "the fork: phase method"),
    (PD.LOOP / "contrast26/run.py", 45, "selected = operation_control.direct(records, tick)", "the fork: direct rule"),
]

VIEW_FIELDS = {
    "row": ("sent", "arrived", "peer", "ticket", "reply"),
    "reply": ("answer", "identity", "kind", "ticket"),
    "next": ("policy", "seed", "distorted", "grant"),
}

# Auxiliary driver: common input check, service binding gate, classifier and full answers.
AUX_DRIVER = r'''
"""Auxiliary driver of paired55_check.py.  Runs ONLY as python -B -S from a private copy of closed_loop."""
import json, sys

spec_path, out_path = sys.argv[1], sys.argv[2]
with open(spec_path, encoding='utf-8') as f:
    spec = json.load(f)

from ledger48 import observer as L48
from approval49 import observer as A49
from reservation import monitor as MON
import estimate as EST

POLICIES = ('phase', 'observable', 'ledger_phase', 'ledger_direct')


def name(exc):
    return 'raise:' + type(exc).__name__


out = {}
for item in spec['inputs']:
    who, tick = item['who'], item['tick']
    r = {}
    try:
        policy0, seed, records, packet = L48.view(*item['calls'])
    except Exception as exc:
        r['view'] = name(exc)
        out[item['op']] = r
        continue
    r['view'] = 'ok'
    r['seed_is_int'] = type(seed) is int
    r['packet_keys'] = sorted(packet) if isinstance(packet, dict) else repr(type(packet).__name__)
    try:
        state, keep, facts, service = MON.check_inputs(who, records, tick)
        r.update(check_inputs='pass', state=state, keep=keep, facts=facts)
    except Exception as exc:
        r['check_inputs'] = name(exc)
        service = None
    if r['check_inputs'] == 'pass':
        try:
            A49.service_binding(who['operation'], service)
            r['binding'] = 'pass'
        except Exception as exc:
            r['binding'] = name(exc)
        try:
            r['codes'] = sorted(EST.classify(who['operation'], service))
        except Exception as exc:
            r['codes'] = name(exc)
    answers = {}
    for policy in POLICIES:
        _, seed, records, packet = L48.view(*item['calls'])
        try:
            ans = A49.estimate(who, (policy, seed, records, packet), tick)
        except Exception as exc:
            answers[policy] = dict(exception=type(exc).__name__)
            continue
        answers[policy] = dict(valid=ans.get('valid'), selected=ans.get('selected'),
                               phases=len(ans.get('phases') or []), evidence=ans.get('evidence'),
                               reason=ans.get('reason'))
    r['answers'] = answers
    out[item['op']] = r
with open(out_path, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(out, f, sort_keys=True)
'''

# Generator driver: inputs55.generate() serialised exactly as inputs55.manifest() hashes it.
GEN_DRIVER = r'''
"""Generator driver of paired55_check.py.  Runs ONLY as python -B -S from a private copy of joint55."""
import json, sys
import inputs55

rows = inputs55.generate()
with open(sys.argv[1], 'wb') as f:
    for p in rows:
        f.write(json.dumps(p, separators=(',', ':'), sort_keys=True).encode() + b'\n')
'''


class CheckFailed(Exception):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def clean_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}


# ------------------------------------------------------------------ locations
def main_root() -> Path | None:
    return PD.main_root()


def plan_dir() -> Path | None:
    p = paths.chain_item("joint55")
    return p if p is not None and (p / "inputs55.py").is_file() else None


# ------------------------------------------------------------------ frozen files
ROW = re.compile(r"^\| `([^`]+)` \| [^|]+ \| `([0-9a-f]{64})` \|$")


def frozen_table(path: Path = NEXT) -> dict:
    """{repository-relative path: sha256} from the table of section 2 of NEXT_COMPARISON.md."""
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = ROW.match(line.strip())
        if m:
            if m.group(1) in out:
                raise CheckFailed("file listed twice in NEXT_COMPARISON.md: " + m.group(1))
            out[m.group(1)] = m.group(2)
    return out


def compare_frozen(root: Path, table: dict) -> dict:
    """Raw and LF sha256 of each listed file of the checkout against the table."""
    rows, missing, raw_bad, lf_bad = {}, [], [], []
    for p, h in sorted(table.items()):
        f = root / p
        if not f.is_file():
            missing.append(p)
            continue
        raw = f.read_bytes()
        rows[p] = dict(sha256_raw=sha256(raw), sha256_lf=sha256(lf(raw)), crlf=b"\r\n" in raw)
        if rows[p]["sha256_raw"] != h:
            raw_bad.append(p)
        if rows[p]["sha256_lf"] != h:
            lf_bad.append(p)
    return dict(n=len(table), missing=missing, raw_differs=raw_bad, lf_differs=lf_bad,
                equal_raw=len(table) - len(missing) - len(raw_bad),
                equal_lf=len(table) - len(missing) - len(lf_bad), files=rows)


# ------------------------------------------------------------------ plan files
def plan_files_report(pdir: Path) -> dict:
    files = {}
    for name in PLAN_FILES:
        raw = (pdir / name).read_bytes()
        files[name] = dict(sha256_raw=sha256(raw), sha256_lf=sha256(lf(raw)), bytes=len(raw), crlf=b"\r\n" in raw)
    manifest = json.loads((pdir / "manifest.json").read_bytes())
    checks = {
        "manifest.input_sha256 equals the sum recorded in message 22": manifest.get("input_sha256") == RECORDED["input_sha256"],
        "manifest.protocol_sha256 equals the sum recorded in message 22": manifest.get("protocol_sha256") == RECORDED["protocol_sha256_lf"],
        "PLAN.md with LF has the recorded protocol sum": files["PLAN.md"]["sha256_lf"] == RECORDED["protocol_sha256_lf"],
        "manifest.generator_sha256 equals inputs55.py with LF": manifest.get("generator_sha256") == files["inputs55.py"]["sha256_lf"],
        "manifest plan, seed, n and unique": (manifest.get("plan"), manifest.get("seed"), manifest.get("n"),
                                               manifest.get("unique")) == (PLAN_ID, PLAN_SEED, 960, 960),
    }
    return dict(files=files, manifest=manifest, checks=checks)


def copies_report(pdir: Path, copy_dir: Path = COPY_DIR) -> dict:
    out = {}
    for name in COPIED:
        f = copy_dir / name
        out[name] = (f.is_file() and f.read_bytes() == (pdir / name).read_bytes())
    return out


# ------------------------------------------------------------------ private copy and his programs
def make_private_copy(root: Path, pdir: Path, dest: Path) -> dict:
    """phase_direct.make_copy plus the joint55 folder; every copied file must equal the checkout."""
    info = PD.make_copy(root, dest)
    target = dest / PLAN_REL
    target.mkdir(parents=True, exist_ok=True)
    for name in PLAN_FILES:
        if not (target / name).is_file():
            shutil.copyfile(pdir / name, target / name)
        if (target / name).read_bytes() != (pdir / name).read_bytes():
            raise CheckFailed("private copy of joint55 differs from the checkout: " + name)
    info = dict(info, joint55_files=len(PLAN_FILES))
    return info


def run_codex(copy_root: Path, script: str) -> dict:
    """Run one program of Codex unchanged as python -B -S from the copied joint55 folder."""
    proc = subprocess.run([sys.executable, "-B", "-S", script], cwd=str(copy_root / PLAN_REL),
                          env=clean_env(), capture_output=True, text=True, encoding="utf-8")
    for cache in (copy_root / CHAIN).rglob("__pycache__"):
        shutil.rmtree(cache)
    return dict(command="python -B -S " + script, cwd=PLAN_REL.as_posix(), exit=proc.returncode,
                stdout=proc.stdout.strip(), stderr_tail=proc.stderr[-400:])


def generate_inputs(copy_root: Path, out_file: Path) -> bytes:
    """inputs55.generate() in a separate python -B -S interpreter; returns the serialised bytes."""
    folder = copy_root / PLAN_REL
    driver = folder / "_paired55_gen_driver.py"
    driver.write_text(GEN_DRIVER, encoding="utf-8", newline="\n")
    try:
        proc = subprocess.run([sys.executable, "-B", "-S", driver.name, str(out_file)], cwd=str(folder),
                              env=clean_env(), capture_output=True, text=True, encoding="utf-8")
    finally:
        driver.unlink()
        for cache in folder.rglob("__pycache__"):
            shutil.rmtree(cache)
    if proc.returncode != 0:
        raise CheckFailed("generator driver failed: " + proc.stderr[-2000:])
    return out_file.read_bytes()


def run_aux(copy_root: Path, inputs: list) -> dict:
    loop = copy_root / PD.LOOP
    driver = loop / "_paired55_aux_driver.py"
    driver.write_text(AUX_DRIVER, encoding="utf-8", newline="\n")
    spec_path, out_path = copy_root / "_spec_aux55.json", copy_root / "_out_aux55.json"
    spec_path.write_text(json.dumps(dict(inputs=inputs)), encoding="utf-8")
    try:
        proc = subprocess.run([sys.executable, "-B", "-S", driver.name, str(spec_path), str(out_path)],
                              cwd=str(loop), env=clean_env(), capture_output=True, text=True, encoding="utf-8")
        if proc.returncode != 0:
            raise CheckFailed("auxiliary driver failed: " + proc.stderr[-2000:])
        data = json.loads(out_path.read_text(encoding="utf-8"))
    finally:
        for p in (driver, spec_path, out_path):
            if p.exists():
                p.unlink()
        for cache in loop.rglob("__pycache__"):
            shutil.rmtree(cache)
    return data


# ------------------------------------------------------------------ plan labels (own recomputation)
def plan_number(*parts) -> int:
    return int(sha256(json.dumps([PLAN_SEED, *parts], separators=(",", ":")).encode()), 16)


def plan_name(*parts) -> str:
    return UUID(int=plan_number(*parts) % 2 ** 128, version=4).hex


def plan_labels() -> dict:
    """{operation: (block, side)} recomputed from the generator constants (plan label)."""
    out = {}
    for block in itertools.product(KINDS, ORDERS, KEEPS, CASES, ENDS):
        for side in (0, 1):
            out[plan_name(list(block), side, "operation")] = (block, side)
    return out


# ------------------------------------------------------------------ format check of the points
def convert(point) -> tuple[dict | None, list]:
    """Input of divergence_points for one planned point, or None and the list of missing facts.

    The plan rows already have the documented input format; nothing is renamed or filled in.
    A point that lacks a field the frozen view or check reads is not converted (no invented fact).
    """
    missing = []
    if not isinstance(point, dict):
        return None, ["point is not an object"]
    for key in ("series", "op", "who", "calls", "tick"):
        if key not in point:
            missing.append(key)
    if missing:
        return None, missing
    calls = point["calls"]
    if not isinstance(calls, list) or len(calls) != 3:
        return None, ["calls: three rows"]
    for i, (row, kind) in enumerate(zip(calls, ("next", "prepare", "reserve"))):
        if not isinstance(row, dict):
            missing.append("calls[%d]" % i)
            continue
        missing += ["calls[%d].%s" % (i, k) for k in VIEW_FIELDS["row"] if k not in row]
        reply = row.get("reply")
        if isinstance(reply, dict):
            missing += ["calls[%d].reply.%s" % (i, k) for k in VIEW_FIELDS["reply"] if k not in reply]
            if reply.get("kind") != kind:
                missing.append("calls[%d].reply.kind == %s" % (i, kind))
            if i == 0 and isinstance(reply.get("answer"), dict):
                missing += ["calls[0].reply.answer.%s" % k for k in VIEW_FIELDS["next"] if k not in reply["answer"]]
    if missing:
        return None, missing
    return dict(series=point["series"], op=point["op"], who=point["who"], calls=calls, tick=point["tick"]), []


def format_report(points: list, labels: dict) -> dict:
    keys = Counter(tuple(sorted(p)) for p in points if isinstance(p, dict))
    converted, not_conv = [], []
    for p in points:
        item, missing = convert(p)
        if item is None:
            not_conv.append(dict(op=p.get("op") if isinstance(p, dict) else None, missing=missing))
        else:
            converted.append(item)
    ops = [p.get("op") for p in points if isinstance(p, dict)]
    bound = sum(1 for p in points if isinstance(p, dict) and isinstance(p.get("who"), dict)
                and p["who"].get("operation") == p.get("op"))
    series = Counter(p.get("series") for p in points if isinstance(p, dict))
    matched = [labels.get(op) for op in ops]
    blocks = Counter(m[0] for m in matched if m is not None)
    sides = Counter(m[1] for m in matched if m is not None)
    return dict(
        n=len(points), unique_operations=len(set(ops)), operation_bound_to_who=bound,
        series=dict(series), point_keys={",".join(k): n for k, n in keys.items()},
        converted=len(converted), not_convertible=len(not_conv), not_convertible_points=not_conv[:20],
        conversion="none: every planned point already has the keys series, op, who, calls (next, prepare, "
                   "reserve rows) and tick that divergence_points documents; divergence_points itself adds "
                   "answer=None and check=None (no reproduction, no admission recount)",
        fields_absent_against_recorded_rows=ABSENT_FIELDS,
        plan_labels=dict(note=PLAN_LABEL, points_matched=sum(m is not None for m in matched),
                         blocks=len(blocks), points_per_block=sorted(set(blocks.values())),
                         sides=dict(sorted(sides.items())))), converted


# ------------------------------------------------------------------ per-level summary
def level_summary(tokens: dict, aux: dict, labels: dict, ia: int, ib: int) -> dict:
    c, first, second, kinds = Counter(), Counter(), Counter(), Counter()
    differing, blocks_diff = [], set()
    exc_first = exc_second = exc_points = 0
    for op, t in sorted(tokens.items()):
        p, d = t[ia], t[ib]
        cls = PD.pair_class(p, d)
        c["points"] += 1
        c[cls] += 1
        first[TOKEN_NAME[p]] += 1
        second[TOKEN_NAME[d]] += 1
        if p == "x":
            exc_first += 1
        if d == "x":
            exc_second += 1
        if "x" in (p, d):
            exc_points += 1
        if PD.ACTION[p] == PD.ACTION[d] == "a0":
            c["holds_both"] += 1
            if p == d == "0":
                c["holds_both_valid"] += 1
        if cls == "same" and p != d:
            c["same_action_different_validity"] += 1
        if cls != "same":
            kinds[p + d] += 1
            lab = labels.get(op)
            differing.append(dict(op=op, phase_token=p, direct_token=d, cls=cls,
                                  block=list(lab[0]) if lab else None, side=lab[1] if lab else None))
            if lab:
                blocks_diff.add(lab[0])
    a = aux
    rejected = sum(1 for op in tokens if a.get(op, {}).get("check_inputs") != "pass")
    return dict(
        points=c["points"], same_action=c["same"], both_valid_different=c["both_valid_different"],
        one_abstains_or_raises=c["one_abstains_or_raises"],
        same_action_different_validity=c["same_action_different_validity"],
        exceptions=dict(points=exc_points, first_method=exc_first, second_method=exc_second),
        invalid_inputs_common_check=rejected,
        invalid_answers=dict(first_method=first.get(TOKEN_NAME["n"], 0), second_method=second.get(TOKEN_NAME["n"], 0)),
        holds_both=c["holds_both"], holds_both_valid=c["holds_both_valid"],
        actions_first=dict(sorted(first.items())), actions_second=dict(sorted(second.items())),
        differing_token_pairs=dict(sorted(kinds.items())), differing_points=differing,
        blocks_with_different_actions=len(blocks_diff), blocks_of=len({lab[0] for lab in labels.values()}),
        blocks_label=PLAN_LABEL)


def cross_level(tokens: dict, labels: dict) -> dict:
    """For each method: action at L0 against action at L1 on the same point."""
    out = {}
    for method, (i0, i1) in (("phase method (phase -> ledger_phase)", (0, 2)),
                             ("direct rule (observable -> ledger_direct)", (1, 3))):
        table = Counter()
        by_case = defaultdict(Counter)
        for op, t in tokens.items():
            a, b = PD.ACTION[t[i0]], PD.ACTION[t[i1]]
            table[a + "/" + b] += 1
            lab = labels.get(op)
            if lab and a != b:
                by_case["%s|%s" % (lab[0][3], lab[0][4])][a + "/" + b] += 1
        changed = sum(n for k, n in table.items() if k.split("/")[0] != k.split("/")[1])
        hold_to_change = sum(n for k, n in table.items() if k.startswith("a0/") and k != "a0/a0")
        change_to_hold = sum(n for k, n in table.items() if k.endswith("/a0") and k != "a0/a0")
        out[method] = dict(table=dict(sorted(table.items())), changed=changed, of=len(tokens),
                           hold_to_change=hold_to_change, change_to_hold=change_to_hold,
                           change_to_other_change=changed - hold_to_change - change_to_hold,
                           unchanged=len(tokens) - changed,
                           changed_by_case_and_end={k: dict(sorted(v.items())) for k, v in sorted(by_case.items())},
                           label="case and end of approval are " + PLAN_LABEL)
    return out


def aux_summary(aux: dict) -> dict:
    out = dict(points=len(aux))
    out["view"] = dict(Counter(r.get("view") for r in aux.values()))
    out["check_inputs"] = dict(Counter(r.get("check_inputs") for r in aux.values()))
    out["service_binding"] = dict(Counter(r.get("binding", "not reached") for r in aux.values()))
    out["classifier_codes"] = dict(sorted(Counter(
        ",".join(r["codes"]) if isinstance(r.get("codes"), list) else str(r.get("codes")) for r in aux.values()).items()))
    out["single_code"] = sum(isinstance(r.get("codes"), list) and len(r["codes"]) == 1 for r in aux.values())
    out["state"] = dict(sorted(Counter(str(r.get("state")) for r in aux.values()).items()))
    out["seed_is_int"] = sum(r.get("seed_is_int") is True for r in aux.values())
    out["packet_keys"] = dict(Counter(",".join(r["packet_keys"]) if isinstance(r.get("packet_keys"), list)
                                      else str(r.get("packet_keys")) for r in aux.values()))
    per_policy = {}
    for policy in POLICIES:
        ans = [r["answers"][policy] for r in aux.values() if "answers" in r]
        per_policy[policy] = dict(
            exceptions=sum("exception" in a for a in ans),
            valid=sum(a.get("valid") is True for a in ans),
            selected=dict(sorted(Counter(str(a.get("selected")) for a in ans if "exception" not in a).items())),
            evidence=dict(sorted(Counter(str(a.get("evidence")) for a in ans if "exception" not in a).items())),
            phase_set_size=dict(sorted(Counter(str(a.get("phases")) for a in ans if "exception" not in a).items())),
            ambiguous_valid=sum(a.get("valid") is True and (a.get("phases") or 0) > 1 for a in ans),
            hold_with_single_phase=sum(a.get("valid") is True and a.get("phases") == 1 and a.get("selected") == "a0"
                                       for a in ans))
    out["answers"] = per_policy
    return out


def aux_tokens(aux: dict) -> dict:
    """Tokens of the auxiliary driver in the alphabet of phase_direct.DRIVER (for a cross-check)."""
    sym = {"a0": "0", "aS": "S", "aE": "E"}
    out = {}
    for op, r in aux.items():
        t = ""
        for policy in POLICIES:
            a = r.get("answers", {}).get(policy, {"exception": "absent"})
            if "exception" in a:
                t += "x"
            elif a.get("valid") is True and a.get("selected") in sym:
                t += sym[a["selected"]]
            elif a.get("valid") is False and a.get("selected") == "a0":
                t += "n"
            else:
                t += "?"
        out[op] = t
    return out


def verdict(levels: dict) -> dict:
    """Prediction 1 as NEXT_COMPARISON.md section 3 defines it."""
    bvd = {lv: levels[lv]["both_valid_different"] for lv in levels}
    other = {lv: levels[lv]["one_abstains_or_raises"] for lv in levels}
    points = [dict(level=lv, **{k: v for k, v in d.items()}) for lv in levels
              for d in levels[lv]["differing_points"] if d["cls"] == "both_valid_different"]
    total = sum(bvd.values())
    return dict(
        definition="NEXT_COMPARISON.md section 3: among inputs that pass the common input check, the number "
                   "of points where the frozen phase method and the frozen direct rule choose different "
                   "actions is 0; points where one method abstains or raises are a separate class and are no "
                   "gain of the phase.  0 -> equivalence on this plan; more than 0 -> refuted on this plan, "
                   "the points are listed.",
        both_valid_different=bvd, one_abstains_or_raises=other,
        result=("equivalence on this plan (prediction 1 holds)" if total == 0 else
                "prediction 1 refuted on this plan"),
        points=points, evidence_kind=EVIDENCE)


# ------------------------------------------------------------------ main computation
def compute(copy_dir=None) -> dict:
    root, pdir = main_root(), plan_dir()
    checks = []

    def check(name, ok, mine, theirs=None):
        checks.append(dict(check=name, holds=bool(ok), my_value=mine, astra_value=theirs))

    # tooling and the registered hypothesis
    repo = CV.parents[1]
    tooling = {p.as_posix(): sha256((repo / p).read_bytes()) for p in TOOLING}
    check("NEXT_COMPARISON.md is the registered file (sha256 of message 02)",
          tooling[TOOLING[2].as_posix()] == NEXT_SHA256, tooling[TOOLING[2].as_posix()], NEXT_SHA256)

    anchors = []
    for path, line, text, statement in LEVEL_ANCHORS:
        lines = (root / path).read_text(encoding="utf-8").splitlines()
        anchors.append(dict(file=path.as_posix(), line=line, text=text, statement=statement,
                            found=len(lines) >= line and text in lines[line - 1]))
    check("every cited line on the two information levels contains the cited text",
          all(a["found"] for a in anchors), sum(a["found"] for a in anchors), len(anchors))

    # 1. frozen files
    table = frozen_table()
    check("NEXT_COMPARISON.md lists 56 frozen files", len(table) == 56, len(table), 56)
    frozen = compare_frozen(root, table)
    check("56 frozen files present and byte-equal at the checkout (raw)", frozen["equal_raw"] == 56,
          frozen["equal_raw"], 56)
    check("56 frozen files equal at the checkout (LF)", frozen["equal_lf"] == 56, frozen["equal_lf"], 56)
    rules = json.loads((pdir / "rules.json").read_bytes())
    check("rules.json of Codex equals the table of NEXT_COMPARISON.md", rules == table,
          len(set(rules.items()) ^ set(table.items())), len(rules))
    pdj = json.loads(PD.OUTPUT.read_bytes())
    pd_files = {f: h["sha256_lf"] for f, h in pdj["frozen_rules"]["files"].items()}
    check("frozen_rules of phase_direct.json equals the table of NEXT_COMPARISON.md", pd_files == table,
          len(set(pd_files.items()) ^ set(table.items())))

    # 2. plan files
    plan = plan_files_report(pdir)
    for name, ok in plan["checks"].items():
        check(name, ok, ok)
    copies = copies_report(pdir)
    check("verbatim copies in article3/joint55 equal the checkout", all(copies.values()), copies)

    primary = {(PLAN_REL / n).as_posix(): plan["files"][n]["sha256_raw"] for n in PLAN_FILES}
    primary.update({p: h["sha256_raw"] for p, h in frozen["files"].items()})

    # 3-7. private copy, his programs, generator, divergence_points, auxiliary driver
    own_copy = copy_dir is None
    copy_root = Path(tempfile.mkdtemp(prefix="p55_copy_")) if own_copy else Path(copy_dir)
    try:
        copy_info = make_private_copy(root, pdir, copy_root)
        codex_inputs = run_codex(copy_root, "inputs55.py")
        try:
            printed = ast.literal_eval(codex_inputs["stdout"])
        except (ValueError, SyntaxError):
            printed = None
        check("python -B -S inputs55.py exits 0 and prints the manifest", codex_inputs["exit"] == 0
              and printed == plan["manifest"], codex_inputs["exit"])
        codex_check = run_codex(copy_root, "check55.py")
        try:
            printed55 = ast.literal_eval(codex_check["stdout"])
        except (ValueError, SyntaxError):
            printed55 = None
        proposals = json.loads((pdir / "proposals.json").read_bytes())
        check("python -B -S check55.py exits 0 and prints proposals.json", codex_check["exit"] == 0
              and printed55 == proposals, codex_check["exit"])
        out_file = copy_root / "paired55_inputs.jsonl"
        body = generate_inputs(copy_root, out_file)
        input_sha = sha256(body)
        check("serialised inputs55.generate() has the recorded sha256", input_sha == RECORDED["input_sha256"],
              input_sha, RECORDED["input_sha256"])
        check("serialisation ends with LF and has 960 lines", body.endswith(b"\n") and body.count(b"\n") == 960,
              body.count(b"\n"))
        points = [json.loads(line) for line in body.splitlines()]
        labels = plan_labels()
        fmt, inputs = format_report(points, labels)
        check("960 points, 960 unique operations, operation bound to who", fmt["n"] == 960
              and fmt["unique_operations"] == 960 and fmt["operation_bound_to_who"] == 960,
              [fmt["n"], fmt["unique_operations"], fmt["operation_bound_to_who"]])
        check("every point is an approval49 input", fmt["series"] == {"approval49": 960}, fmt["series"])
        check("every point converts without an invented field", fmt["not_convertible"] == 0, fmt["not_convertible"])
        check("plan labels: 480 blocks of two sides (" + PLAN_LABEL + ")",
              fmt["plan_labels"]["points_matched"] == 960 and fmt["plan_labels"]["blocks"] == 480
              and fmt["plan_labels"]["points_per_block"] == [2], fmt["plan_labels"])

        guard = dict(table)
        dp = PD.divergence_points(inputs, copy_root=copy_root, frozen=guard)
        spec = dict(mode="probe", seeds=False, grid=False,
                    series={"approval49": dict(episodes=[dict(it, answer=None, check=None) for it in inputs])})
        raw = PD.run_driver(copy_root, spec, "points55")["approval49"]["recorded"]
        tokens = {op: r["t"] for op, r in raw.items()}
        exc_detail = {op: r["exc"] for op, r in raw.items() if r["exc"]}
        aux = run_aux(copy_root, inputs)
        trace = PD.run_driver(copy_root, dict(mode="trace", seeds=False, grid=False,
                                              series={"approval49": dict(episodes=[dict(it, answer=None, check=None)
                                                                                   for it in inputs])}), "trace55")
        roots, closure = PD.frozen_rules(root, copy_root)
    finally:
        if own_copy:
            shutil.rmtree(copy_root, ignore_errors=True)

    executed = set()
    for f in trace["files"]:
        try:
            executed.add(Path(f).resolve().relative_to(copy_root.resolve()).as_posix())
        except ValueError:
            continue
    executed = sorted(f for f in executed if not f.endswith("_phase_direct_driver.py"))
    check("import closure of the nine frozen roots at " + MAIN_REVISION + " is exactly the 56 files",
          set(closure) == set(table), dict(extra=sorted(set(closure) - set(table)),
                                           missing=sorted(set(table) - set(closure))))
    check("every file executed on the 960 planned decisions is one of the 56 frozen files",
          set(executed) <= set(table), sorted(set(executed) - set(table)))
    check("per-point tokens: 960 operations, 4 tokens each",
          len(tokens) == 960 and all(len(t) == 4 for t in tokens.values()), len(tokens))
    check("auxiliary driver tokens equal the tokens of phase_direct.DRIVER", aux_tokens(aux) == tokens,
          sum(aux_tokens(aux).get(op) != t for op, t in tokens.items()))

    levels = {}
    for lv, a, b in LEVELS:
        s = level_summary(tokens, aux, labels, POLICIES.index(a), POLICIES.index(b))
        s["comparison"] = a + "/" + b
        s["mode_rules"] = {a: PD.MODE_RULES["approval49"][a], b: PD.MODE_RULES["approval49"][b]}
        levels[lv] = s
        r = dp["approval49/" + lv]
        check("divergence_points approval49/%s equals the per-point recount" % lv,
              (r["n"], r["same"], r["both_valid_different"], r["one_abstains_or_raises"],
               r["same_action_different_validity"]) ==
              (s["points"], s["same_action"], s["both_valid_different"], s["one_abstains_or_raises"],
               s["same_action_different_validity"]), r)
    asum = aux_summary(aux)
    cross = cross_level(tokens, labels)

    # numbers of Codex (README.md table and text; proposals.json)
    readme = {"L0": dict(same=960, hold=768, aE=96, aS=96, ambiguous=400),
              "L1": dict(same=960, hold=672, aE=144, aS=144, ambiguous=120),
              "cross": dict(changed=160, hold_to_change=128, change_to_hold=32, unchanged=800,
                            unchanged_hold=640, unchanged_aE=80, unchanged_aS=80)}
    astra_cmp = {}
    for lv, a, b in LEVELS:
        s = levels[lv]
        pr = proposals[a]
        mine = dict(same=s["same_action"],
                    hold=[s["actions_first"].get("a0 (valid answer)", 0), s["actions_second"].get("a0 (valid answer)", 0)],
                    aE=[s["actions_first"].get("aE", 0), s["actions_second"].get("aE", 0)],
                    aS=[s["actions_first"].get("aS", 0), s["actions_second"].get("aS", 0)],
                    ambiguous=asum["answers"][a]["ambiguous_valid"])
        theirs = dict(same=pr.get("same"), hold=[pr.get(a + "_a0"), pr.get(b + "_a0")],
                      aE=[pr.get(a + "_aE"), pr.get(b + "_aE")], aS=[pr.get(a + "_aS"), pr.get(b + "_aS")],
                      ambiguous=pr.get("ambiguous"), readme=readme[lv])
        ok = (mine["same"] == theirs["same"] == readme[lv]["same"]
              and mine["hold"] == theirs["hold"] == [readme[lv]["hold"]] * 2
              and mine["aE"] == theirs["aE"] == [readme[lv]["aE"]] * 2
              and mine["aS"] == theirs["aS"] == [readme[lv]["aS"]] * 2
              and mine["ambiguous"] == theirs["ambiguous"] == readme[lv]["ambiguous"])
        astra_cmp[lv] = dict(mine=mine, theirs=theirs, reproduced=ok)
        check("Codex numbers for %s (README.md, proposals.json) reproduced" % lv, ok, mine, theirs)
    pm = cross["phase method (phase -> ledger_phase)"]
    by_level_mine = {k: v for k, v in pm["table"].items()}
    t = pm["table"]
    cross_mine = dict(changed=pm["changed"], hold_to_change=pm["hold_to_change"], change_to_hold=pm["change_to_hold"],
                      unchanged=pm["unchanged"], unchanged_hold=t.get("a0/a0", 0), unchanged_aE=t.get("aE/aE", 0),
                      unchanged_aS=t.get("aS/aS", 0))
    check("proposals.json by_level equals the phase-method table L0/L1", by_level_mine == proposals["by_level"],
          by_level_mine, proposals["by_level"])
    check("README.md: 160 of 960 changed between levels (128 hold -> change, 32 change -> hold; 640/80/80 unchanged)",
          cross_mine == readme["cross"], cross_mine, readme["cross"])
    dm = cross["direct rule (observable -> ledger_direct)"]
    check("the direct rule changes between levels on the same points as the phase method",
          dm["table"] == pm["table"], dm["table"], pm["table"])
    check("README.md: every point passed the common check and has a single code",
          asum["check_inputs"] == {"pass": 960} and asum["single_code"] == 960,
          [asum["check_inputs"], asum["single_code"]])
    check("no exception at either level", all(levels[lv]["exceptions"]["points"] == 0 for lv in levels),
          {lv: levels[lv]["exceptions"] for lv in levels})

    pred = verdict(levels)

    result = dict(
        program="analyses/claude_validation/article3/joint/paired55_check.py",
        main_revision=MAIN_REVISION, main_commit=MAIN_COMMIT, plan=PLAN_ID, plan_seed=PLAN_SEED,
        evidence_kinds={"hashes and plan files": "чтение документа, чтение кода",
                        "decisions on the 960 planned points": EVIDENCE,
                        "blocks, sides, case and end": PLAN_LABEL},
        python=sys.version.split()[0],
        primary_files_sha256=primary,
        tooling_sha256=tooling,
        recorded_sums_message_22=RECORDED,
        level_anchors=anchors,
        frozen_files=dict({k: v for k, v in frozen.items() if k != "files"},
                          rules_json_equals_table=rules == table, phase_direct_json_equals_table=pd_files == table,
                          import_closure_at_checkout=dict(files=len(closure), roots={k: len(v["files"]) for k, v in roots.items()}),
                          executed_on_plan_inputs=executed),
        plan_files=plan,
        verbatim_copies_equal=copies,
        private_copy=copy_info,
        codex_programs=dict(inputs55=dict(codex_inputs, stdout_equals_manifest=printed == plan["manifest"]),
                            check55=dict({k: v for k, v in codex_check.items() if k != "stdout"},
                                         stdout_equals_proposals_json=printed55 == proposals)),
        inputs=dict(fmt, serialisation="inputs55.manifest: one json.dumps(point, separators=(',',':'), "
                                       "sort_keys=True) per line, LF after each, in the order of generate()",
                    sha256=input_sha, equals_recorded=input_sha == RECORDED["input_sha256"]),
        common_check_and_answers=aux_summary(aux),
        levels=levels,
        divergence_points=dp,
        exceptions_by_operation=exc_detail,
        cross_level=cross,
        astra_values=dict(levels=astra_cmp, by_level=proposals["by_level"], readme_cross=readme["cross"],
                          mine_cross=cross_mine),
        admission="not computed: the plan carries no admission readings (check row, moment of admission); "
                  "divergence_points is called without them",
        prediction_1=pred,
        tokens_by_operation=dict(sorted(tokens.items())),
        tokens_legend=dict(order=list(POLICIES), **TOKEN_NAME),
        checks=checks,
        all_checks_hold=all(c["holds"] for c in checks),
    )
    return result


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def summary(result) -> str:
    lines = []
    for lv, s in result["levels"].items():
        lines.append("%s %s: points %d same %d both-valid-different %d one-abstains-or-raises %d "
                     "exceptions %d invalid-inputs %d holds-both %d; first %s; second %s" % (
                         lv, s["comparison"], s["points"], s["same_action"], s["both_valid_different"],
                         s["one_abstains_or_raises"], s["exceptions"]["points"], s["invalid_inputs_common_check"],
                         s["holds_both"], s["actions_first"], s["actions_second"]))
    for m, c in result["cross_level"].items():
        lines.append("%s: changed %d of %d (hold->change %d, change->hold %d)" % (
            m, c["changed"], c["of"], c["hold_to_change"], c["change_to_hold"]))
    lines.append("prediction 1: " + result["prediction_1"]["result"])
    for c in result["checks"]:
        if not c["holds"]:
            lines.append("FAILED: " + c["check"] + ": " + json.dumps(c["my_value"])[:400])
    lines.append("checks %d, all hold: %s" % (len(result["checks"]), result["all_checks_hold"]))
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store paired55_check.json next to the program")
    parser.add_argument("--check", action="store_true", help="recompute and compare with paired55_check.json")
    parser.add_argument("--copy", default=None, help="folder of a private copy to reuse or create")
    args = parser.parse_args(argv)
    if main_root() is None or plan_dir() is None:
        print("checkout of main with approval49 and joint55 not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    try:
        result = compute(args.copy)
    except (CheckFailed, PD.CheckFailed) as exc:
        print("check failed: " + str(exc), file=sys.stderr)
        return 1
    print(summary(result))
    text = dump(result)
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    if args.check:
        stored = OUTPUT.read_bytes().decode("utf-8") if OUTPUT.is_file() else None
        if stored != text:
            print("stored paired55_check.json differs from the recount", file=sys.stderr)
            return 1
        print("stored JSON equals the recount")
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
