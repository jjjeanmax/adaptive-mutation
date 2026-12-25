"""The recount base of version 3.4 for journals of format stand-v3.8 (pilot 76): the loader base_v38.load_base.

As evaluate_v35.load_base and evaluate_v36.load_base do for their formats, the source of evaluate_v3.py is read, its
SHA-256 must equal BASE_SHA256 (otherwise Refused), and it is executed as a separate module in memory with the counted
substitutions SUBSTITUTIONS (each must occur exactly as often as stated, otherwise Refused).  The file evaluate_v3.py
and the modules evaluate_v3, evaluate_v35 and evaluate_v36 of other programs are not touched.

Substitutions (stand-v3.8 only; the formats 3.1-3.4 keep their rules):
* the eight comparisons == "stand-v3.4" become membership in ("stand-v3.4", "stand-v3.8"), and the tuple
  ("stand-v3.3", "stand-v3.4") of the prefix rule gains "stand-v3.8": the rules of 3.4 (chain digests, block files,
  confirmed boundaries, torn tails) apply to stand-v3.8;
* the uniqueness check of identifiers reads its counts through _v38_identifier_use: for stand-v3.8 the rule of 3.6
  (evaluate_v36._v36_identifier_use, unchanged): the two tasks of a block share their session;
* the accept of a request whose request_id is no key of a declared task is a failure service_accept of the base,
  except, in stand-v3.8 only, an accept whose five keys equal those of the record declare_background of its block in
  the coordinator journal (the harmless background client of the pilot; PILOT76.md, sec. 2): _v38_background.  Its
  answer record and every other check of the base are unchanged.

Schema: SCHEMA_V38 = adapter_v38.schema_v38(M.SCHEMA_V34) (SCHEMA_V34 of this module plus the new records of the
recipient, the delivery service and the coordinator of 3.8), installed as M.SCHEMAS["stand-v3.8"]; stand-v3.8 is added
to M.FORMATS and M.RECOUNT_VERSION.

prefix74.load(base_v38, (prefix74.S5, prefix74.S4), hooks) loads this base with the substitutions of final73 and 74
after these (the loader reads the module global SUBSTITUTIONS when it is called), so the code of 73-75 is used by
import, unchanged: coordinator_v38 computes the preliminary row of a block file with it (rule prefix-variant1-74).
"""
from __future__ import annotations

import hashlib
import sys
import types
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v38 as AD  # noqa: E402  (schema_v38; imports the frozen evaluate_v3 itself, SHA-256 checked)
import evaluate_v36 as V36  # noqa: E402  (_v36_identifier_use, unchanged)

FORMAT_V38 = "stand-v3.8"
BASE_PROGRAM = "evaluate_v3.py"
BASE_SHA256 = "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b"
LOADER = "base_v38.load_base"
BACKGROUND_FROM = ('                if want is None:\n'
                   '                    fnd.add(req_meter.get(rid, sclock), "service_accept", '
                   'f"accept of an unknown request_id {rid}",\n')
BACKGROUND_TO = ('                if want is None and _v38_background(r, crecs):\n'
                 '                    pass                # a declared background request of stand-v3.8 (base_v38)\n'
                 '                elif want is None:\n'
                 '                    fnd.add(req_meter.get(rid, sclock), "service_accept", '
                 'f"accept of an unknown request_id {rid}",\n')
SUBSTITUTIONS = (('== "stand-v3.4"', " in _V34_FAMILY", 8),
                 ('("stand-v3.3", "stand-v3.4")', '("stand-v3.3", "stand-v3.4", "stand-v3.8")', 1),
                 ("for (f, v), n in used.items():", "for (f, v), n in _v38_identifier_use(used, declared, "
                                                    "journal_format).items():", 1),
                 (BACKGROUND_FROM, BACKGROUND_TO, 1))
KEY = ("run_id", "block", "session", "task", "operation")
RULES_V38 = {
    "format": "stand-v3.8 is recounted by the rules of 3.4 (the comparisons with stand-v3.4 include stand-v3.8)",
    "identifiers": "the rule of 3.6 (evaluate_v36._v36_identifier_use): the two tasks of a block share their session; "
                   "a session in two blocks, a repeated (session, task) pair, task, operation or request_id is refused",
    "background": "an accept whose five keys equal those of declare_background of its block (coordinator journal) is "
                  "not an accept of an unknown request_id; every other accept, and every answer, is checked as in 3.4",
}


class Refused(Exception):
    pass


def _v38_identifier_use(used, declared, journal_format):
    """The counts of the uniqueness check: stand-v3.8 by the rule of 3.6, every other format unchanged."""
    if journal_format != FORMAT_V38:
        return used
    return V36._v36_identifier_use(used, declared, V36.FORMAT_V36)


def _v38_background(r, crecs) -> bool:
    """True iff the coordinator journal is stand-v3.8 and declares a background client of the accept's block with the
    accept's five keys (record declare_background, written before block_start)."""
    first = crecs[0] if crecs else {}
    if first.get("journal_format") != FORMAT_V38:
        return False
    k = tuple(r.get(f) for f in KEY)
    return any(c.get("event") == "declare_background" and tuple(c.get(f) for f in KEY) == k for c in crecs)


def program_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def load_base():
    """The version-3.4 recount as a separate module that also accepts stand-v3.8 journals (see the docstring)."""
    path = HERE / BASE_PROGRAM
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BASE_SHA256:
        raise Refused(f"{BASE_PROGRAM}: SHA-256 {digest} differs from the pinned {BASE_SHA256}")
    text = data.decode("utf-8")
    for old, new, count in SUBSTITUTIONS:
        if text.count(old) != count:
            raise Refused(f"{BASE_PROGRAM}: {old!r} occurs {text.count(old)} times, {count} expected")
        text = text.replace(old, new)
    mod = types.ModuleType("evaluate_v3_base38")
    mod.__file__ = str(path)
    mod._V34_FAMILY = ("stand-v3.4", FORMAT_V38)
    mod._v38_identifier_use = _v38_identifier_use
    mod._v38_background = _v38_background
    exec(compile(text, str(path), "exec"), mod.__dict__)
    M = mod
    S = AD.schema_v38(M.SCHEMA_V34)
    M.SCHEMA_V38 = S
    M.FORMATS = M.FORMATS + (FORMAT_V38,)
    M.SCHEMAS[FORMAT_V38] = S
    M.RECOUNT_VERSION[FORMAT_V38] = FORMAT_V38
    return M


M = load_base()
