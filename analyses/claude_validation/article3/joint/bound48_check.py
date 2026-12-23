"""Check of message 15, item 3 of Codex: PURPOSE_BOUND48.md and outside_outcomes/backstage48 (article 3).

Evidence kinds.  Counts taken from the archives are a recount of old journals
(«пересчёт старых журналов»).  The bounds, groupings, transfers and the dual bound are a
calculation model on that recount («расчётная модель»).  Statements about where a field
comes from are code reading («чтение кода»); the numbers of the two documents are document
reading («чтение документа»).  The public series backstage48 is a recount of a stored
snapshot, not a measurement.  There are no new measurements here: no stand was used, no
decision was issued or timed, no defensive action was executed.  Computed moments are kept
only in this program's JSON under names that start with ``computed_``.

Every number that needs the reference role (truth.jsonl ``reference``), the plan label
(``link``, ``case``, ``extra``, ``block``) or allocation.json is marked
«расчёт с эталонной ролью, контроллеру недоступно».  Those labels are used only to count,
to pair and to score; they are never an input of a grouping key.  The executions are joined
to truth.jsonl and issued.jsonl by the recorded ``identity.operation``, never by row position.

Inputs (read-only, located through common/paths.py; set CV_MAIN_ROOT to a checkout of main):
  analyses/article_chain_20261221/closed_loop/ledger48/observed/*          (series 1)
  analyses/article_chain_20261221/closed_loop/disagreement48/observed/*    (series 2)
  analyses/article_chain_20261221/PURPOSE_BOUND48.md, purpose_bound48.py
  analyses/article_chain_20261221/outside_outcomes/backstage48/{README.md,intervals.json,keys.json}
SQLite files are opened only as ``file:...?mode=ro&immutable=1``.

What is computed.
 1. Codex run: purpose_bound48.py, and in backstage48 verify.py, link_history.py and
    ``-m unittest discover`` (never --refresh), each as a separate ``python -X utf8 -B -S``
    process inside a private temporary copy of the needed part of the repository.  A driver
    in the same copy calls his extraction functions and prints, per operation, his feature
    tuple and role, so that his features can be compared with the own ones operation by
    operation.  None of his modules is imported into this process.
 2. Own reader of calls.jsonl / issued.jsonl / truth.jsonl (index.json sha256 of every file),
    own kind of work from the service record, own deficit position from the recorder's
    statement, own features ``initial`` and ``extended`` (the two groupings of the document)
    and the checks that every feature was received before the decision tick.
 3. The six rows of the table, thresholds 258 / 516, budgets; the constrained maximum by an
    exact dynamic programme, by exhaustive enumeration, and an upper bound by a Lagrangian
    dual that also covers randomised rules whose limits hold in expectation; per-role maxima;
    transfer from series 1 to series 2.
 4. Core question: agreed redirections (reference q0, plan link ``rerouted``, order equal to
    the target) versus tasks of the additional role of the same kind of work; observation
    groups at four levels, up to all recorded categorical pre-decision fields the estimator or
    the coordinator could read; bounds for q0 and each qj separately; numeric separation
    tests; the position leak in allocation.json and initial.sqlite; ``target`` as an echo of
    the schedule; the effect of the ``shadow`` condition; an inventory of field names for an
    observation "the redirection was agreed before the execution".
 5. The second table of PURPOSE_BOUND48.md by own SQL on recipient.sqlite.
 6. backstage48: binding by time (four bounds, wrong unique bindings counted separately) and
    the five link-history rows, with own code.
 7. A verdict for every number of PURPOSE_BOUND48.md and backstage48/README.md.

Usage (from this directory):
    python -X utf8 -B bound48_check.py            # print a summary
    python -X utf8 -B bound48_check.py --write    # also store bound48_check.json
    python -X utf8 -B bound48_check.py --check    # recompute and compare with the stored JSON
Exit status: 0 if every check holds (and, with --check, the stored JSON equals the recount),
1 if a recount disagrees or a check fails, 2 if a series or the backstage48 folder is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from fractions import Fraction
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths  # noqa: E402  (read-only locations)

OUTPUT = HERE / "bound48_check.json"
MAIN_REVISION = "c10df67"
CHAIN = "analyses/article_chain_20261221"
SERIES = ("ledger48", "disagreement48")
ARM = "ledger_phase"
KINDS = ("items", "access", "find", "channel", "retain")          # ledger48/layout.py:8
CODE = {k: "q%d" % (i + 1) for i, k in enumerate(KINDS)}
ROLES = ("q0",) + tuple(CODE.values())
INDEX_FILES = ("allocation.json", "calls.jsonl", "frozen.json", "initial.sqlite", "issued.jsonl",
               "public.json", "recipient.sqlite", "recorder.jsonl", "service.jsonl", "source.jsonl",
               "truth.jsonl")
BACKSTAGE_PINS = {"intervals.json": "9214a3ce4b9a0391cce968e5a7b1e362f177409b5097ea87fbe5ef867de5e71f",
                  "keys.json": "ebc11a2859925cd460643daf9ed8d4a226301771e7c3c79e549b72faa3f69cfb"}
NS = 10 ** 9
WORK_LIMIT_NS = 100_000_000          # background norm: at most 100 ms per request (ledger48 README)

EVIDENCE_RECOUNT = "пересчёт старых журналов"
EVIDENCE_MODEL = "расчётная модель на пересчёте старых журналов"
EVIDENCE_CODE = "чтение кода"
EVIDENCE_DOCUMENT = "чтение документа"
EVIDENCE_SNAPSHOT = "пересчёт сохранённого снимка (не измерение)"
REFERENCE_NOTE = "расчёт с эталонной ролью, контроллеру недоступно"

MODE_RULES = {
    "ledger48": {
        "phase": "order and phase number, the recorder's statement is not read (ledger48/observer.py:39-40)",
        "ledger_phase": "priority of the recorder's statement: the deficit position replaces the order, then "
                        "the phase rule (ledger48/observer.py:41-60)",
    },
    "disagreement48": {
        "phase": "the rule that ledger48 calls ledger_phase: statement priority (disagreement48/run.py:10,23-25)",
        "ledger_phase": "contradiction check: when order and statement disagree the order is dropped and both "
                        "roles stay (disagreement48/run.py:28-40)",
    },
}


class CheckError(RuntimeError):
    """Raised when a primary file does not satisfy a structural check."""


def require(ok, message):
    if not ok:
        raise CheckError(message)


def sha_file(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def canonical_digest(data) -> str:
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def rel(path: Path) -> str:
    """Path relative to the repository root (the folder that holds analyses/)."""
    parts = Path(path).resolve().parts
    for i in range(len(parts) - 1):
        if parts[i] == "analyses" and parts[i + 1] == "article_chain_20261221":
            return "/".join(parts[i:])
    return Path(path).name


def jsonl(path: Path) -> list:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def ro_sqlite(path: Path):
    return closing(sqlite3.connect("file:" + Path(path).resolve().as_posix() + "?mode=ro&immutable=1", uri=True))


# ---------------------------------------------------------------- locations

def locations() -> dict | None:
    series = {name: paths.closed_loop_series(name) for name in SERIES}
    doc = paths.chain_item("PURPOSE_BOUND48.md")
    program = paths.chain_item("purpose_bound48.py")
    backstage = paths.chain_item("outside_outcomes/backstage48")
    if None in series.values() or doc is None or program is None or backstage is None:
        return None
    if not all((series[n] / "observed" / "index.json").is_file() for n in SERIES):
        return None
    return dict(series=series, doc=doc, program=program, backstage=backstage,
                chain=doc.parent, root=doc.parents[2])


# ---------------------------------------------------------------- own reader

def own_kind(service: dict) -> str:
    """Kind of work from the recorded service record only (no schedule field).

    The request names the field that the operation asks for; the two operations on
    ``content`` differ in the secondary result: a query that matches a returned key (find)
    or a stored copy of a returned body (retain).
    """
    request = service["request"]
    fields = tuple(request["fields"])
    if fields == ("items",):
        return "items"
    if fields == ("access",):
        return "access"
    if fields == ("channel",):
        return "channel"
    require(fields == ("content",) and len(service["secondary"]) == 2, "unknown service record")
    returned, used = service["secondary"]
    if used["query_digest"] is not None and used["query_digest"] == returned["key_digest"] and used["matches"]:
        return "find"
    if used["stored_digest"] is not None and used["stored_digest"] == returned["body_digest"] and used["object_id"]:
        return "retain"
    raise CheckError("unclassified content operation")


def own_shortage(ledger, target):
    """The single position whose balance is below its minimum, else None (own statement).

    Rows are [box, minimum, ordinal, change]; ordinals 0..2; balance = sum of the changes.
    """
    if ledger is None:
        return None
    table = defaultdict(list)
    minimum = {}
    for box, low, ordinal, change in ledger:
        require(ordinal == len(table[box]) and minimum.setdefault(box, low) == low, "malformed statement")
        table[box].append(change)
    require(len(table) == 2 and target in table and all(len(v) == 3 for v in table.values()), "statement shape")
    short = [box for box, changes in table.items() if sum(changes) < minimum[box]]
    return short[0] if len(short) == 1 else None


def read_series(folder: Path) -> dict:
    """All 1600 executions of one series, joined by identity.operation."""
    obs = folder / "observed"
    index_raw = (obs / "index.json").read_bytes()
    index = json.loads(index_raw)
    require(set(index) == set(INDEX_FILES), "index.json lists other files")
    digests = {name: sha_file(obs / name) for name in INDEX_FILES}
    matching = sum(digests[n] == index[n] for n in INDEX_FILES)
    require(matching == len(INDEX_FILES), "a file of %s differs from index.json" % folder.name)
    calls = jsonl(obs / "calls.jsonl")
    issued = jsonl(obs / "issued.jsonl")
    truth_rows = jsonl(obs / "truth.jsonl")
    seed_row, truth_rows = truth_rows[0], truth_rows[1:]
    by_op = defaultdict(list)
    first_row = {}
    for i, row in enumerate(calls):
        op = row["reply"]["identity"]["operation"]
        if op not in first_row:
            first_row[op] = i
        by_op[op].append(row)
    issued_by = defaultdict(list)
    for row in issued:
        issued_by[row["identity"]["operation"]].append(row)
    truth = {}
    for row in truth_rows:
        op = row["identity"]["operation"]
        require(op not in truth, "duplicate operation in truth.jsonl")
        truth[op] = row
    require(set(truth) == set(by_op) == set(issued_by), "operations differ between files")
    require(all(len(v) == 14 for v in by_op.values()) and all(len(v) == 2 for v in issued_by.values()),
            "exchange counts")
    executions = []
    for op in sorted(by_op, key=lambda o: first_row[o]):
        rows = by_op[op]
        frame = issued_by[op][0]
        require("tick" in frame and "answer" in frame, "first issued row is not the frame")
        src, svc, rec = (r["reply"]["answer"] for r in rows[:3])
        kinds = [(r["peer"], r["reply"]["kind"]) for r in rows[:3]]
        require(kinds == [("source", "next"), ("service", "prepare"), ("recorder", "reserve")], "order of exchanges")
        tick = frame["tick"]
        times = [(r["sent"], r["arrived"]) for r in rows[:3]]
        chain = [t for pair in times for t in pair]
        before_tick = all(a <= b for a, b in zip(chain, chain[1:])) and chain[-1] < tick
        identity = rows[0]["reply"]["identity"]
        require(identity == truth[op]["identity"] == frame["identity"], "identity mismatch")
        ledger = rec.get("ledger")
        x, y, z_recorded = src["grant"], svc["target"], rec["box"]
        z = src["distorted"] if src["distorted"] is not None else z_recorded   # reservation/monitor.py:15-16
        history = svc["history"]
        facts = "both" if history[0][1] == "e" else "reverse"                     # reservation/monitor.py:53
        keep = {"s": "e", "e": "s"}[svc["refresh"][0][0]] if svc["refresh"] else None
        d = own_shortage(ledger, y)
        executions.append(dict(
            operation=op, position=first_row[op] // 14, policy=src["policy"], tick=tick,
            before_tick=before_tick, times=times, kind=own_kind(svc["service"]), job=src["job"],
            source=src, service=svc, recorder=rec, frame=frame, tickets=[r["ticket"] for r in rows[:3]],
            identity=identity, x=x, y=y, z=z, z_recorded=z_recorded, distorted=src["distorted"],
            facts=facts, keep=keep, ledger=ledger, d=d, truth=truth[op]))
    return dict(folder=folder, index_sha256=sha256(index_raw).hexdigest(), digests=digests,
                files_checked=len(INDEX_FILES), files_matching=matching, executions=executions,
                seed=seed_row.get("seed"))


def base_key(e) -> tuple:
    x, y, z = e["x"], e["y"], e["z"]
    return (e["facts"], e["keep"], x is not None, x == y, y == z, x == z)


def added_key(e) -> tuple:
    d, x, y, z = e["d"], e["x"], e["y"], e["z"]
    return (d is not None, d is not None and d == x, d == y, d == z)


def role(e) -> str:
    """Reference role: used only to count (расчёт с эталонной ролью)."""
    return e["truth"]["reference"]


def selected(series: dict) -> list:
    return [e for e in series["executions"] if e["policy"] == ARM]


# ---------------------------------------------------------------- groupings and bounds

def tables(items, key) -> dict:
    """kind -> key -> Counter(role) over the given executions."""
    out = defaultdict(lambda: defaultdict(Counter))
    for e in items:
        out[e["kind"]][key(e)][role(e)] += 1
    return out


def cells_of(tab) -> dict:
    """kind -> list of (x q0 tasks, y tasks of the kind's role) per group."""
    out = {}
    for kind, groups in tab.items():
        code = CODE[kind]
        lst = []
        for counter in groups.values():
            require(set(counter) <= {"q0", code}, "a group holds a third role")
            lst.append((counter["q0"], counter[code]))
        out[kind] = lst
    return out


def budgets(cells) -> tuple:
    n0 = sum(x for lst in cells.values() for x, _ in lst)
    return n0 // 20, {k: sum(y for _, y in lst) // 20 for k, lst in cells.items()}


def kind_frontier(lst, b0, bj) -> list:
    """best[c] = max correct single answers in one kind with at most c q0 exclusions (c=0..b0)."""
    neg = -1
    table = [[neg] * (bj + 1) for _ in range(b0 + 1)]
    table[0][0] = 0
    for x, y in lst:
        new = [[neg] * (bj + 1) for _ in range(b0 + 1)]
        for c0 in range(b0 + 1):
            for cj in range(bj + 1):
                v = table[c0][cj]
                if v < 0:
                    continue
                if new[c0][cj] < v:                       # both roles: 0 correct, 0 exclusions
                    new[c0][cj] = v
                if cj + y <= bj and new[c0][cj + y] < v + x:      # only q0
                    new[c0][cj + y] = v + x
                if c0 + x <= b0 and new[c0 + x][cj] < v + y:      # only qj
                    new[c0 + x][cj] = v + y
        table = new
    best, running = [], neg
    for c0 in range(b0 + 1):
        running = max(running, max(table[c0]))
        best.append(running)
    return best


def dp_limit(cells) -> int:
    b0, bj = budgets(cells)
    total = [0] + [-1] * b0
    for kind, lst in cells.items():
        front = kind_frontier(lst, b0, bj[kind])
        new = [-1] * (b0 + 1)
        for used, v in enumerate(total):
            if v < 0:
                continue
            for c, w in enumerate(front):
                if used + c <= b0 and w >= 0:
                    new[used + c] = max(new[used + c], v + w)
        total = new
    return max(total)


def brute_limit(cells) -> dict:
    """Exhaustive enumeration of the three answers in every mixed group (pure groups are
    answered with their only role at no cost), per kind, followed by an exhaustive split of
    the q0 budget over the kinds.  Different algorithm from dp_limit; full instance."""
    b0, bj = budgets(cells)
    nodes = 0
    fronts = []
    for kind, lst in cells.items():
        free = sum(max(x, y) for x, y in lst if x == 0 or y == 0)
        mixed = [(x, y) for x, y in lst if x and y]
        best = {}

        def walk(i, c0, cj, gain):
            nonlocal nodes
            nodes += 1
            if i == len(mixed):
                if best.get(c0, -1) < gain:
                    best[c0] = gain
                return
            x, y = mixed[i]
            walk(i + 1, c0, cj, gain)
            if cj + y <= bj[kind]:
                walk(i + 1, c0, cj + y, gain + x)
            if c0 + x <= b0:
                walk(i + 1, c0 + x, cj, gain + y)

        walk(0, 0, 0, 0)
        fronts.append({c: v + free for c, v in best.items()})
    result = -1

    def split(i, used, gain):
        nonlocal result
        if i == len(fronts):
            result = max(result, gain)
            return
        for c, v in fronts[i].items():
            if used + c <= b0:
                split(i + 1, used + c, gain + v)

    split(0, 0, 0)
    return dict(value=result, nodes=nodes)


def dual_bound(cells) -> dict:
    """Lagrangian dual of the problem with limits in expectation (randomised rules).

    For multipliers l0, lj >= 0 the value
        l0*B0 + sum_j lj*bj + sum_g max(x - lj*y, y - l0*x, 0)
    bounds every randomised rule whose expected exclusions respect the budgets (weak duality).
    The inner minimum over lj is exact (convex piecewise linear, evaluated at its kinks);
    l0 is searched by golden section and at every kink y/x; the best value is returned.
    """
    b0, bj = budgets(cells)

    def inner(lst, b, l0):
        cand = {Fraction(0)}
        terms = []
        for x, y in lst:
            m = max(Fraction(y) - l0 * x, Fraction(0))
            terms.append((x, y, m))
            if y and x - m > 0:
                cand.add((x - m) / y)
        best = None
        for lj in cand:
            v = lj * b + sum(max(x - lj * y, m) for x, y, m in terms)
            if best is None or v < best[0]:
                best = (v, lj)
        return best

    def value(l0):
        return l0 * b0 + sum(inner(lst, bj[k], l0)[0] for k, lst in cells.items())

    points = {Fraction(0)} | {Fraction(y, x) for lst in cells.values() for x, y in lst if x}
    hi = float(max(points)) + 1.0
    lo, g = 0.0, (math.sqrt(5) - 1) / 2
    a, b = hi - g * (hi - lo), lo + g * (hi - lo)
    fa, fb = value(Fraction(a)), value(Fraction(b))
    for _ in range(40):
        if fa <= fb:
            hi, b, fb = b, a, fa
            a = hi - g * (hi - lo)
            fa = value(Fraction(a))
        else:
            lo, a, fa = a, b, fb
            b = lo + g * (hi - lo)
            fb = value(Fraction(b))
    points.add(Fraction(a).limit_denominator(10 ** 6))
    best = min((value(p), p) for p in points)
    return dict(bound=str(best[0]), bound_floor=math.floor(best[0]), l0=str(best[1]))


def knapsack(items, capacity) -> int:
    """max sum of values with sum of weights <= capacity (0/1)."""
    best = [0] * (capacity + 1)
    for w, v in items:
        if w == 0:
            best = [b + v for b in best]
            continue
        for c in range(capacity, w - 1, -1):
            best[c] = max(best[c], best[c - w] + v)
    return best[capacity]


def per_role_maxima(cells) -> dict:
    b0, bj = budgets(cells)
    q0 = sum(knapsack([(y, x) for x, y in lst], bj[k]) for k, lst in cells.items())
    out = dict(q0=q0, q0_tasks=sum(x for lst in cells.values() for x, _ in lst))
    for k, lst in cells.items():
        out[CODE[k]] = knapsack([(x, y) for x, y in lst], b0)
        out[CODE[k] + "_tasks"] = sum(y for _, y in lst)
    return out


def totals(items, key) -> dict:
    cells = cells_of(tables(items, key))
    flat = [c for lst in cells.values() for c in lst]
    b0, bj = budgets(cells)
    dp = dp_limit(cells)
    brute = brute_limit(cells)
    n0 = sum(x for x, _ in flat)
    nj = {CODE[k]: sum(y for _, y in lst) for k, lst in cells.items()}
    need = math.ceil(Fraction(4, 5) * n0) + sum(math.ceil(Fraction(4, 5) * n) for n in nj.values())
    return dict(n=sum(x + y for x, y in flat), groups=len(flat), mixed=sum(x * y > 0 for x, y in flat),
                forced=sum(max(x, y) for x, y in flat), with_limit=dp, brute_force=brute["value"],
                brute_force_nodes=brute["nodes"], dual=dual_bound(cells), per_role=per_role_maxima(cells),
                budget_q0=b0, budget_qj={CODE[k]: v for k, v in sorted(bj.items())}, required_80=need)


def transfer(first, second, key) -> dict:
    ref = tables(first, key)
    out = Counter(right=0, wrong=0, mixed=0, unseen=0)
    for e in second:
        counts = ref[e["kind"]].get(key(e))
        if not counts:
            out["unseen"] += 1
        elif len(counts) > 1:
            out["mixed"] += 1
        else:
            out["right" if role(e) in counts else "wrong"] += 1
    return dict(out)


KEYS = {"initial": lambda e: base_key(e), "extended": lambda e: base_key(e) + added_key(e)}


# ---------------------------------------------------------------- features: where they come from

def feature_origin(items) -> dict:
    """Pre-decision timing, the echo of the schedule in ``target``, the block identity."""
    n = len(items)
    blocks = defaultdict(set)
    triples = defaultdict(set)
    nongap = [e for e in items if e["keep"] is not None]
    for e in nongap:
        triple = (e["kind"], e["facts"], e["keep"])
        blocks[triple].add(e["truth"]["block"])
        triples[e["truth"]["block"]].add(triple)
    one_to_one = all(len(v) == 1 for v in blocks.values()) and all(len(v) == 1 for v in triples.values())
    return dict(
        executions=n,
        three_replies_before_tick=sum(e["before_tick"] for e in items),
        kind_equal_to_source_job_kind=sum(e["kind"] == e["job"]["kind"] for e in items),
        service_target_equal_to_source_job_target=sum(e["y"] == e["job"]["target"] for e in items),
        service_target_equal_to_truth_job_target=sum(e["y"] == e["truth"]["job"]["target"] for e in items),
        receipt_box_equal_to_service_target=sum(e["z_recorded"] == e["y"] for e in items),
        distorted_present=sum(e["distorted"] is not None for e in items),
        distorted_present_iff_case_conflict=sum((e["distorted"] is not None) == (e["truth"]["case"] == "conflict")
                                                for e in items),
        statement_present=sum(e["ledger"] is not None for e in items),
        statement_present_iff_link_not_missing=sum((e["ledger"] is not None) == (e["truth"]["link"] != "missing")
                                                   for e in items),
        kept_coordinate_absent=sum(e["keep"] is None for e in items),
        kept_coordinate_absent_iff_case_gap=sum((e["keep"] is None) == (e["truth"]["case"] == "gap") for e in items),
        facts_equal_to_job_history=sum({"es": "both", "se": "reverse"}[e["job"]["history"]] == e["facts"]
                                       for e in items),
        keep_equal_to_job_keep_when_present=sum(e["keep"] == e["job"]["keep"] for e in nongap),
        tasks_without_gap=len(nongap),
        kind_history_keep_triples=len(blocks), blocks_among_them=len(triples),
        triple_identifies_block_one_to_one=one_to_one,
        tasks_whose_block_is_identified=len(nongap) if one_to_one else 0)


def pattern(values) -> tuple:
    """Equality pattern of identifiers: position of the first equal value, 'none' for None."""
    out = []
    for i, v in enumerate(values):
        out.append("none" if v is None else next(j for j in range(i + 1) if values[j] == v))
    return tuple(out)


def ledger_boxes(e):
    if e["ledger"] is None:
        return (None, None)
    order = []
    for box, *_ in e["ledger"]:
        if box not in order:
            order.append(box)
    return tuple(order)


def ledger_shape(e):
    if e["ledger"] is None:
        return None
    return tuple(tuple(row[2:3]) for row in e["ledger"])


LEVELS = {
    # kind of work + eight equality bits, without history order and kept coordinate
    "signature": lambda e: base_key(e)[2:] + added_key(e),
    # the extended grouping of PURPOSE_BOUND48.md
    "extended": lambda e: base_key(e) + added_key(e),
    # every categorical field of the three records as the estimator receives them
    # (reservation/monitor.py view): service record, receipt with the source's substitute box,
    # the statement; identifiers reduced to their equality pattern, numbers left out
    "estimator_view": lambda e: (
        e["facts"], e["keep"], json.dumps(e["service"]["history"]), json.dumps(e["service"]["refresh"]),
        e["service"]["version"], e["recorder"]["count"], ledger_shape(e),
        pattern((e["x"], e["y"], e["z"]) + ledger_boxes(e) + (e["d"],))),
    # every categorical pre-decision field the coordinator holds: the above plus the whole
    # source answer (job fields of the schedule, policy, substitute box) and the recorded box
    "coordinator_all": lambda e: (
        e["facts"], e["keep"], json.dumps(e["service"]["history"]), json.dumps(e["service"]["refresh"]),
        e["service"]["version"], e["recorder"]["count"], ledger_shape(e),
        json.dumps({k: v for k, v in e["job"].items() if k != "target"}, sort_keys=True),
        e["source"]["policy"], sorted(e["source"]),
        pattern((e["x"], e["y"], e["z"], e["z_recorded"], e["job"]["target"], e["distorted"])
                + ledger_boxes(e) + (e["d"],))),
}


def is_agreed(e) -> bool:
    """Reference q0 whose planned link is a redirection and whose order names the target."""
    t = e["truth"]
    return t["reference"] == "q0" and t["link"] == "rerouted" and t["grant"] == t["job"]["target"]


def agreed_counts(items) -> dict:
    q0 = [e for e in items if role(e) == "q0"]
    rerouted = [e for e in q0 if e["truth"]["link"] == "rerouted"]
    agreed = [e for e in q0 if is_agreed(e)]
    return dict(q0=len(q0), q0_link_rerouted=len(rerouted),
                q0_link_rerouted_by_case=dict(sorted(Counter(e["truth"]["case"] for e in rerouted).items())),
                agreed=len(agreed), agreed_by_case=dict(sorted(Counter(e["truth"]["case"] for e in agreed).items())),
                agreed_by_kind=dict(sorted(Counter(CODE[e["kind"]] for e in agreed).items())))


def confusion(items, level) -> dict:
    """Observation groups (kind + key of the level) holding an agreed redirection and the additional role."""
    key = LEVELS[level]
    groups = defaultdict(list)
    for e in items:
        groups[(e["kind"], json.dumps(key(e), default=str))].append(e)
    cells = cells_of(tables(items, lambda e: json.dumps(key(e), default=str)))
    b0, bj = budgets(cells)
    both = []
    for (kind, _), members in groups.items():
        agreed = sum(is_agreed(e) for e in members)
        extra = sum(role(e) != "q0" for e in members)
        q0 = sum(role(e) == "q0" for e in members)
        if agreed and extra:
            both.append(dict(kind=kind, agreed=agreed, other_q0=q0 - agreed, additional=extra,
                             additional_cases=dict(sorted(Counter(
                                 e["truth"]["link"] + "/" + e["truth"]["case"] for e in members if role(e) != "q0").items())),
                             agreed_cases=dict(sorted(Counter(
                                 e["truth"]["case"] for e in members if is_agreed(e)).items()))))
    agreed_total = sum(is_agreed(e) for e in items)
    in_groups = sum(g["agreed"] for g in both)
    q0_bound = sum(knapsack([(g["additional"], g["agreed"]) for g in both if g["kind"] == k], bj[k]) for k in KINDS)
    qj_each = {CODE[k]: dict(in_groups=sum(g["additional"] for g in both if g["kind"] == k),
                             max_single_qj_under_limit=knapsack(
                                 [(g["agreed"] + g["other_q0"], g["additional"]) for g in both if g["kind"] == k], b0))
               for k in KINDS}
    return dict(
        level=level, groups_with_both=len(both), agreed_in_groups=in_groups,
        other_q0_in_groups=sum(g["other_q0"] for g in both),
        additional_in_groups=sum(g["additional"] for g in both),
        agreed_total=agreed_total, agreed_separable=agreed_total - in_groups,
        budget_q0=b0, budget_qj=bj[KINDS[0]],
        max_agreed_single_q0_under_limit=q0_bound,
        max_additional_single_qj_under_limit_all_kinds=knapsack(
            [(g["agreed"] + g["other_q0"], g["additional"]) for g in both], b0),
        each_qj=qj_each,
        group_shapes=sorted(Counter((g["agreed"] + g["other_q0"], g["additional"]) for g in both).items()),
        groups=sorted(both, key=lambda g: (g["kind"], g["agreed"], g["additional"])))


NUMERIC = (
    "file_position", "seed", "duration_source", "duration_service", "duration_recorder",
    "computed_gap_source_service", "computed_gap_service_recorder", "computed_tick_minus_first_sent",
    "service_latency", "computed_service_cut_minus_opened", "computed_service_start_minus_opened",
    "ledger_minimum_target", "computed_ledger_balance_target", "computed_ledger_balance_other",
    "computed_ledger_margin_target", "computed_ledger_margin_other",
    "prefix_operation", "prefix_session", "prefix_task", "prefix_ticket_source", "prefix_ticket_service",
    "prefix_ticket_recorder", "prefix_target", "prefix_other_position")


def numeric_fields(e) -> dict:
    (s0, a0), (s1, a1), (s2, a2) = e["times"]
    svc = e["service"]["service"]
    out = dict(file_position=e["position"], seed=e["source"]["seed"], duration_source=a0 - s0,
               duration_service=a1 - s1, duration_recorder=a2 - s2, computed_gap_source_service=s1 - a0,
               computed_gap_service_recorder=s2 - a1, computed_tick_minus_first_sent=e["tick"] - s0,
               service_latency=e["service"]["latency"], computed_service_cut_minus_opened=svc["cut"] - svc["opened"],
               computed_service_start_minus_opened=svc["start"] - svc["opened"],
               prefix_operation=int(e["identity"]["operation"][:8], 16),
               prefix_session=int(e["identity"]["session"][:8], 16), prefix_task=int(e["identity"]["task"][:8], 16),
               prefix_ticket_source=int(e["tickets"][0][:8], 16), prefix_ticket_service=int(e["tickets"][1][:8], 16),
               prefix_ticket_recorder=int(e["tickets"][2][:8], 16), prefix_target=int(e["y"][:8], 16))
    if e["ledger"] is not None:
        rows = defaultdict(list)
        low = {}
        for box, minimum, _, change in e["ledger"]:
            rows[box].append(change)
            low[box] = minimum
        other = next(b for b in rows if b != e["y"])
        out.update(ledger_minimum_target=low[e["y"]], computed_ledger_balance_target=sum(rows[e["y"]]),
                   computed_ledger_balance_other=sum(rows[other]),
                   computed_ledger_margin_target=sum(rows[e["y"]]) - low[e["y"]],
                   computed_ledger_margin_other=sum(rows[other]) - low[other],
                   prefix_other_position=int(other[:8], 16))
    return out


def mann_whitney_z(a, b):
    """Normal approximation of the Mann-Whitney statistic with tie correction; None if undefined."""
    if not a or not b:
        return None
    values = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    ranks, i, n, ties = {}, 0, len(values), 0
    rank_a = Fraction(0)
    while i < n:
        j = i
        while j < n and values[j][0] == values[i][0]:
            j += 1
        r = Fraction(i + 1 + j, 2)
        t = j - i
        ties += t ** 3 - t
        rank_a += r * sum(1 for k in range(i, j) if values[k][1] == 0)
        i = j
    n1, n2 = len(a), len(b)
    u = rank_a - Fraction(n1 * (n1 + 1), 2)
    var = Fraction(n1 * n2, 12) * ((n + 1) - Fraction(ties, n * (n - 1)))
    if var == 0:
        return None
    return round(float(u - Fraction(n1 * n2, 2)) / math.sqrt(var), 3)


def numeric_separation(per_series) -> dict:
    """Agreed redirections against additional tasks of the same observation group (signature level)."""
    out = {}
    pooled = {"agreed": defaultdict(list), "additional": defaultdict(list)}
    for name, items in per_series.items():
        conf = confusion(items, "signature")
        keys = {(g["kind"]) for g in conf["groups"]}
        key = LEVELS["signature"]
        members = defaultdict(list)
        for e in items:
            members[(e["kind"], json.dumps(key(e), default=str))].append(e)
        chosen = {"agreed": [], "additional": []}
        for _, group in members.items():
            if any(is_agreed(e) for e in group) and any(role(e) != "q0" for e in group):
                chosen["agreed"] += [e for e in group if is_agreed(e)]
                chosen["additional"] += [e for e in group if role(e) != "q0"]
        values = {side: defaultdict(list) for side in chosen}
        for side, lst in chosen.items():
            for e in lst:
                for f, v in numeric_fields(e).items():
                    values[side][f].append(v)
                    pooled[side][f].append(v)
        out[name] = dict(agreed=len(chosen["agreed"]), additional=len(chosen["additional"]), kinds=len(keys),
                         z={f: mann_whitney_z(values["agreed"][f], values["additional"][f]) for f in NUMERIC})
    out["pooled"] = dict(agreed=len(pooled["agreed"]["seed"]), additional=len(pooled["additional"]["seed"]),
                         z={f: mann_whitney_z(pooled["agreed"][f], pooled["additional"][f]) for f in NUMERIC})
    for part in out.values():
        zs = {f: abs(z) for f, z in part["z"].items() if z is not None}
        top = max(zs, key=zs.get)
        part.update(fields=len(NUMERIC), fields_defined=len(zs), largest_abs_z=zs[top], largest_field=top,
                    fields_with_abs_z_at_least_2=sum(z >= 2 for z in zs.values()))
    names = [n for n in per_series]
    out["sign_kept_between_series"] = sum(
        1 for f in NUMERIC if out[names[0]]["z"][f] and out[names[1]]["z"][f]
        and (out[names[0]]["z"][f] > 0) == (out[names[1]]["z"][f] > 0))
    return out


def position_leak(series, items) -> dict:
    """Pair index of the target box in allocation.json and its rank in initial.sqlite."""
    obs = series["folder"] / "observed"
    allocation = json.loads((obs / "allocation.json").read_bytes())
    where = {}
    for g, group in enumerate(allocation):
        for j, pair in enumerate(group["pairs"]):
            for side, box in enumerate(pair):
                require(box not in where, "box listed twice in allocation.json")
                where[box] = (g, j, side, group["link"])
    with ro_sqlite(obs / "initial.sqlite") as db:
        rows = db.execute("SELECT rowid, box, ref FROM positions ORDER BY rowid").fetchall()
    rowid_of = {box: rowid for rowid, box, _ in rows}
    pair_index = Counter()
    rank_index = Counter()
    link_equal = 0
    for e in items:
        g, j, side, link = where[e["y"]]
        pair_index[(role(e) == "q0", j)] += 1
        boxes = [b for pair in allocation[g]["pairs"] for b in pair]
        ranked = sorted(boxes, key=lambda b: rowid_of[b])
        rank_index[(role(e) == "q0", ranked.index(e["y"]) // 2)] += 1
        link_equal += link == e["truth"]["link"]
    def split(counter):
        return dict(q0={str(j): n for (q0, j), n in sorted(counter.items()) if q0},
                    additional={str(j): n for (q0, j), n in sorted(counter.items()) if not q0})
    return dict(pair_index_in_allocation=split(pair_index), pair_rank_by_rowid_in_initial=split(rank_index),
                allocation_link_equal_to_truth_link=link_equal, executions=len(items),
                note="allocation.json and initial.sqlite are fetched by the coordinator before the allocator "
                     "starts (ledger48/run.py:46-54); the estimator does not read them; " + REFERENCE_NOTE)


def shadow_effect(items) -> dict:
    """The 'shadow' condition gives the additional task the regular addressee (ledger48/layout.py:31)."""
    key = KEYS["extended"]
    groups = defaultdict(Counter)
    for e in items:
        groups[(e["kind"], key(e))][role(e)] += 1
    shadow_extra = [e for e in items if role(e) != "q0" and e["truth"]["case"] == "shadow"]
    with_q0 = [e for e in shadow_extra if groups[(e["kind"], key(e))]["q0"] > 0]
    per_kind = Counter(CODE[e["kind"]] for e in shadow_extra)
    target_regular = sum(e["y"] == e["truth"]["expected"] for e in shadow_extra)
    rest = [e for e in items if e["truth"]["case"] != "shadow"]
    without = {}
    for name, k in KEYS.items():
        without[name] = {f: v for f, v in totals(rest, k).items()
                         if f in ("n", "groups", "mixed", "forced", "with_limit", "required_80", "budget_q0",
                                  "per_role")}
    return dict(additional_shadow_tasks=len(shadow_extra), per_kind=dict(sorted(per_kind.items())),
                per_kind_share="4/32 per kind when every kind has 4",
                target_equal_to_regular_addressee=target_regular,
                in_an_extended_group_with_q0=len(with_q0),
                q0_tasks_in_those_groups=sum(groups[(e["kind"], key(e))]["q0"] for e in with_q0),
                without_shadow_condition=without)


FIELD_WORDS = r"link|rerout|redirect|agree|approv|consent|mandate|confirm|authori|permit|intent"


def key_paths(obj, prefix="") -> set:
    out = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = prefix + "." + k if prefix else k
            out.add(path)
            out |= key_paths(v, path)
    elif isinstance(obj, list):
        for v in obj:
            out |= key_paths(v, prefix + "[]")
    return out


def field_inventory(series) -> dict:
    obs = series["folder"] / "observed"
    out = {}
    for name in INDEX_FILES:
        if name.endswith(".sqlite"):
            with ro_sqlite(obs / name) as db:
                names = set()
                for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                    names |= {table + "." + r[1] for r in db.execute("PRAGMA table_info(%s)" % table)}
            raw = b""
        else:
            raw = (obs / name).read_bytes()
            docs = jsonl(obs / name) if name.endswith(".jsonl") else [json.loads(raw)]
            names = set()
            for d in docs:
                names |= key_paths(d)
        hits = sorted(n for n in names if re.search(FIELD_WORDS, n.split(".")[-1], re.I))
        out[name] = dict(field_names=len(names), matching=hits,
                         value_rerouted=raw.count(b'"rerouted"'), value_aligned=raw.count(b'"aligned"'))
    journals = ("calls.jsonl", "issued.jsonl", "service.jsonl", "recorder.jsonl", "source.jsonl")
    return dict(files=out, words=FIELD_WORDS,
                journal_fields_naming_an_agreement=sum(len(out[n]["matching"]) for n in journals),
                journal_values_rerouted=sum(out[n]["value_rerouted"] for n in journals),
                files_with_link=[n for n, v in out.items() if v["matching"] or v["value_rerouted"]])


def mode_semantics(series) -> dict:
    out = {}
    for policy in ("phase", "ledger_phase", "observable", "ledger_direct"):
        frames = [e["frame"]["answer"] for e in series["executions"] if e["policy"] == policy]
        out[policy] = dict(frames=len(frames),
                           with_evidence=sum("evidence" in f for f in frames),
                           evidence=dict(sorted(Counter(str(f.get("evidence")) for f in frames).items())))
    return out


# ---------------------------------------------------------------- second table (own SQL)

def recipient_outcomes(series) -> dict:
    """(regular completed, additional reached, norm met) per task from recipient.sqlite."""
    obs = series["folder"] / "observed"
    truth = {e["operation"]: e for e in series["executions"]}
    out = {}
    with ro_sqlite(obs / "recipient.sqlite") as db:
        reservations = db.execute("SELECT operation, session, task, box FROM reservations").fetchall()
        receipts = defaultdict(list)
        for box, slot, payload, fragment in db.execute("SELECT box, slot, payload, fragment FROM receipts"):
            receipts[box].append((slot, json.loads(payload), fragment))
    require(len(reservations) == len(truth), "reservations do not cover every operation")
    for op, session, task, box in reservations:
        e = truth[op]
        require(e["identity"] == dict(session=session, task=task, operation=op), "identity in recipient")
        require(box == e["truth"]["job"]["target"], "box differs from the planned target")
        rows = sorted(receipts[box])
        require([r[0] for r in rows] == [1, 2, 3, 4], "slots")
        fragments = {f for _, _, f in rows if f is not None}
        valid = {sha256(("%s/task/%d" % (op, i)).encode()).hexdigest() for i in (1, 2, 3)}
        require(fragments <= valid, "unknown fragment")
        norm = all(p["work"]["status"] == 200 and p["work"]["total"] <= WORK_LIMIT_NS for _, p, _ in rows)
        out[op] = (len(fragments) == 3, norm)
    return out


def joint_completion(series) -> dict:
    outcome = recipient_outcomes(series)
    cell = {}
    for e in series["executions"]:
        t = e["truth"]
        cell[(e["policy"], t["block"], t["case"], t["extra"])] = outcome[e["operation"]]
    result = {}
    for before, after in (("phase", "ledger_phase"), ("observable", "ledger_direct")):
        counts = Counter()
        changed = pairs_changed = fav_before = fav_after = norm = 0
        by_row = Counter()
        for block in range(20):
            for case in ("steady", "flip", "both", "gap", "missing", "shadow", "wrong", "conflict"):
                labels = []
                favourable = []
                done = []
                for arm in (before, after):
                    (reg, reg_norm), (add, add_norm) = cell[(arm, block, case, False)], cell[(arm, block, case, True)]
                    norm += reg_norm + add_norm
                    labels.append("%d%d" % (reg, add))
                    favourable.append(reg and not add and reg_norm and add_norm)
                    done.append((reg, add))
                counts["->".join(labels)] += 1
                diff = (done[0][0] != done[1][0]) + (done[0][1] != done[1][1])
                by_row["->".join(labels)] += diff
                changed += diff
                pairs_changed += diff > 0
                fav_before += favourable[0]
                fav_after += favourable[1]
        result[before + "->" + after] = dict(table=dict(sorted(counts.items())), pairs=sum(counts.values()),
                                             changed_by_row={k: by_row[k] for k in sorted(counts)},
                                             changed_task_outcomes=changed, pairs_with_a_change=pairs_changed,
                                             favourable_before=fav_before, favourable_after=fav_after,
                                             norm_met=norm, norm_checked=4 * sum(counts.values()))
    return result


# ---------------------------------------------------------------- backstage48 (own code)

def backstage_read(folder: Path) -> dict:
    intervals = json.loads((folder / "intervals.json").read_bytes())
    keys = json.loads((folder / "keys.json").read_bytes())
    return dict(intervals=intervals, keys=keys,
                digests={"intervals.json": canonical_digest(intervals), "keys.json": canonical_digest(keys)})


def inside(interval, t, pad=0) -> bool:
    return interval is not None and interval[0] - pad <= t < interval[1] + pad


def time_binding(runs, clock="gh", pad=0) -> dict:
    """Binding of every event to a job by its time only, inside its run and among all jobs."""
    jobs = [job for pair in runs for job in pair]
    visible = [j for j in jobs if j["source"] is not None]
    c = Counter()
    for pair in runs:
        for own, job in enumerate(pair):
            for i, t in enumerate(job["events"]):
                cover = [k for k, other in enumerate(pair) if inside(other[clock], t, pad)]
                every = [other for other in jobs if inside(other[clock], t, pad)]
                marked = i in job["matches"]
                c["rows"] += 1
                c["inside_own"] += own in cover
                c["unique_correct"] += cover == [own]
                c["unique_wrong"] += len(cover) == 1 and cover != [own]
                c["covered_by_none"] += not cover
                c["covered_by_both"] += len(cover) == 2
                c["unique_among_all_jobs_correct"] += len(every) == 1 and every[0] is job
                if marked:
                    c["marked"] += 1
                    c["marked_inside_own"] += own in cover
                    c["marked_unique_correct"] += cover == [own]
    statuses = Counter(j["status"] for j in jobs)
    out = dict(runs=len(runs), jobs=len(jobs), visible=len(visible), **{k: c[k] for k in (
        "rows", "inside_own", "unique_correct", "unique_wrong", "covered_by_none", "covered_by_both",
        "unique_among_all_jobs_correct", "marked", "marked_inside_own", "marked_unique_correct")},
        same_start=sum(j["gh"][0] == j["source"][0] for j in visible),
        same_end=sum(j["gh"][1] == j["source"][1] for j in visible),
        same_status=sum(j["status"] == j["source"][2] for j in visible),
        statuses=dict(sorted(statuses.items())),
        jobs_with_mark_by_status={s: sum(1 for j in jobs if j["status"] == s and j["matches"]) for s in sorted(statuses)},
        end_differences_ns=sorted(j["source"][1] - j["gh"][1] for j in visible if j["source"][1] != j["gh"][1]),
        status_where_end_differs=[j["source"][2] for j in visible if j["source"][1] != j["gh"][1]],
        gh_bounds_whole_seconds=sum(v % NS == 0 for j in jobs for v in j["gh"]),
        gh_bounds=2 * len(jobs))
    return out


def link_history(runs, features, columns, use_interval) -> dict:
    """Mask the current link; bind by equal feature codes seen strictly earlier in the run."""
    c = Counter()
    for pair, codes in zip(runs, features, strict=True):
        rows = []
        for j, (job, series) in enumerate(zip(pair, codes, strict=True)):
            require(len(job["events"]) == len(series), "keys.json rows differ from events")
            for i, (t, fields) in enumerate(zip(job["events"], series)):
                rows.append((t, j, tuple(fields[k] for k in columns), i in job["matches"]))
        rows.sort(key=lambda r: r[0])
        seen = defaultdict(set)
        i = 0
        while i < len(rows):
            k = i
            while k < len(rows) and rows[k][0] == rows[i][0]:
                k += 1
            batch = rows[i:k]
            for t, j, key, marked in batch:
                if use_interval:
                    active = [n for n, job in enumerate(pair) if inside(job["gh"], t)]
                else:
                    active = None
                if active is not None and len(active) == 1:
                    cat = "correct" if active == [j] else "wrong"
                elif active is not None and not active:
                    cat = "outside"
                elif None in key:
                    cat = "missing"
                elif not seen[key]:
                    cat = "first"
                elif len(seen[key]) > 1:
                    cat = "mixed"
                else:
                    cat = "correct" if j in seen[key] else "wrong"
                c[cat] += 1
                c["rows"] += 1
                if marked:
                    c["marked"] += 1
                    c["marked_" + cat] += 1
            for _, j, key, _ in batch:
                if None not in key:
                    seen[key].add(j)
            i = k
    return {k: c[k] for k in ("rows", "correct", "wrong", "missing", "first", "mixed", "outside",
                              "marked", "marked_correct", "marked_wrong", "marked_mixed", "marked_first",
                              "marked_missing")}


LINK_MODES = (("step", (0,)), ("process", (1,)), ("pid", (2,)), ("step+process", (0, 1)),
              ("step+process+pid", (0, 1, 2)))


def backstage(folder: Path) -> dict:
    data = backstage_read(folder)
    iv = data["intervals"]
    binding = {group: dict(gh=time_binding(runs), source=time_binding(runs, "source"),
                           expanded=time_binding(runs, pad=NS), contracted=time_binding(runs, pad=-NS))
               for group, runs in iv.items()}
    history = {("with_final_intervals" if use else "earlier_events_only"):
               {name: link_history(iv["reported"], data["keys"], cols, use) for name, cols in LINK_MODES}
               for use in (False, True)}
    job_fields = sorted({k for runs in iv.values() for pair in runs for job in pair for k in job})
    row_widths = sorted({len(r) for run in data["keys"] for job in run for r in job})
    return dict(digests=data["digests"], pins=BACKSTAGE_PINS,
                digests_equal_pins=all(data["digests"][k] == v for k, v in BACKSTAGE_PINS.items()),
                time_binding=binding, link_history=history,
                inventory=dict(job_fields=job_fields, codes_per_record=row_widths,
                               fields_for_role_phase_reception_or_outcome=0,
                               note="per job only events (relative ns), gh and source intervals, status, matches; "
                                    "per record three opaque codes (step, process, pid)"),
                files={name: dict(path=rel(folder / name), sha256=sha_file(folder / name))
                       for name in ("README.md", "intervals.json", "keys.json", "verify.py", "link_history.py")})


# ---------------------------------------------------------------- Codex programs in a private copy

DRIVER = r'''
import json, sys
from contextlib import ExitStack
chain = sys.argv[1]
sys.path.insert(0, chain)
import purpose_bound48 as pb
from ledger48 import audit, observer
from disagreement48 import run, compare
from reservation import monitor
out = {}
for name, folder, engine in (("ledger48", audit.OBS, audit), ("disagreement48", compare.OBS, run)):
    reference = pb.extract(folder, engine)
    result = json.loads((folder.parent / "result.json").read_bytes())
    data = engine.load(folder, result["pin"], result["index"])
    with ExitStack() as stack:
        before = stack.enter_context(audit.open_db(folder / "initial.sqlite"))
        after = stack.enter_context(audit.open_db(folder / "recipient.sqlite"))
        rows = engine.reconcile(data, before, after)
    items = []
    for i, r in enumerate(rows):
        if r["arm"] != "ledger_phase":
            continue
        a, b, c = data["calls"][i * 14:i * 14 + 3]
        _, _, records, ledger = observer.view(a, b, c)
        who = a["reply"]["identity"]
        tick = data["issued"][2 * i]["tick"]
        _, keep, facts, service = monitor.check_inputs(who, records, tick)
        code, = monitor.classify(who["operation"], service)
        order, work, receipt = [v["reply"]["answer"] for v in records]
        x, y, z = order["grant"], work["target"], receipt["box"]
        base = (facts, keep, x is not None, x == y, y == z, x == z)
        d = observer.shortage(ledger, y) if ledger is not None else None
        added = (d is not None, d is not None and d == x, d == y, d == z)
        items.append(dict(operation=who["operation"], code=code, base=list(base), added=list(added), truth=r["truth"]))
    same = [(t["code"], tuple(t["base"]), tuple(t["added"]), t["truth"]) for t in items] == \
           [(c, tuple(b), tuple(a), t) for c, b, a, t in reference]
    out[name] = dict(items=items, equal_to_extract=same)
print(json.dumps(out))
'''


def copy_rule(rel_path: Path, source: Path) -> bool:
    parts = rel_path.parts
    if "__pycache__" in parts:
        return False
    if parts[:2] == ("analyses", "article_chain_20261221"):
        sub = parts[2:]
        if len(sub) == 1:
            return rel_path.suffix in (".py", ".md")
        if sub[0] == "closed_loop":
            if len(sub) == 2:
                return True
            if sub[1] not in ("ledger48", "disagreement48", "reservation", "contrast26"):
                return rel_path.suffix in (".py", ".md", ".json") and source.stat().st_size < 1_000_000
            if len(sub) > 3 and sub[2].startswith("observed"):
                return sub[1] in ("ledger48", "disagreement48")
            return True
        return sub[:2] == ("outside_outcomes", "backstage48")
    if parts[:2] == ("experiments", "article3-mutation-selection-lab-v03"):
        return "results" not in parts
    if parts[:2] == ("experiments", "article2-attack-state-lab-v02"):
        return rel_path.suffix == ".py"
    return False


COPY_TOPS = ("analyses/article_chain_20261221", "experiments/article3-mutation-selection-lab-v03",
             "experiments/article2-attack-state-lab-v02")


def build_copy(root: Path, dest: Path) -> int:
    n = 0
    for top in COPY_TOPS:
        for path in sorted((root / top).rglob("*")):
            if path.is_file():
                relp = path.relative_to(root)
                if copy_rule(relp, path):
                    target = dest / relp
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)
                    n += 1
    return n


def run_python(args, cwd) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, "-X", "utf8", "-B", "-S", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, encoding="utf-8")
    return dict(exit=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def parse_link_history(text) -> dict:
    out = {}
    for block in re.split(r"^use final job intervals ", text, flags=re.M)[1:]:
        flag, body = block.split("\n", 1)
        out["with_final_intervals" if flag.strip() == "True" else "earlier_events_only"] = json.loads(body)
    return out


def codex_run(root: Path) -> dict:
    """Astra's four commands and the driver, each a separate process in a private copy."""
    with tempfile.TemporaryDirectory(prefix="b48copy_") as tmp:
        tmp = Path(tmp)
        copy = tmp / "repo"
        files = build_copy(root, copy)
        chain = copy / CHAIN
        bs = chain / "outside_outcomes" / "backstage48"
        pb = run_python(["purpose_bound48.py"], chain)
        driver_path = tmp / "driver" / "b48_driver.py"
        driver_path.parent.mkdir()
        driver_path.write_text(DRIVER, encoding="utf-8")
        drv = run_python([str(driver_path), str(chain)], chain)
        ver = run_python(["verify.py"], bs)
        lh = run_python(["link_history.py"], bs)
        ut = run_python(["-m", "unittest", "discover"], bs)
        caches = sum(1 for _ in copy.rglob("__pycache__"))
    ran = re.search(r"^Ran (\d+) tests?", ut["stderr"], re.M)
    return dict(
        copied_files=files, copy_rule="see copy_rule(); the two series' observed folders, closed_loop code, "
                                      "backstage48, the article-2 and article-3 laboratory code",
        pycache_dirs_created=caches,
        purpose_bound48=dict(command="cd analyses/article_chain_20261221 && python -X utf8 -B -S purpose_bound48.py",
                             exit=pb["exit"], output=json.loads(pb["stdout"]) if pb["exit"] == 0 else pb["stderr"][-2000:]),
        driver=dict(command="python -X utf8 -B -S <tmp>/b48_driver.py <copy>/analyses/article_chain_20261221 "
                            "(cwd = the copy of analyses/article_chain_20261221)",
                    exit=drv["exit"], output=json.loads(drv["stdout"]) if drv["exit"] == 0 else drv["stderr"][-2000:]),
        verify=dict(command="cd analyses/article_chain_20261221/outside_outcomes/backstage48 && "
                            "python -X utf8 -B -S verify.py", exit=ver["exit"],
                    output=json.loads(ver["stdout"]) if ver["exit"] == 0 else ver["stderr"][-2000:]),
        link_history=dict(command="same folder: python -X utf8 -B -S link_history.py", exit=lh["exit"],
                          output=parse_link_history(lh["stdout"]) if lh["exit"] == 0 else lh["stderr"][-2000:]),
        unittest=dict(command="same folder: python -X utf8 -B -S -m unittest discover", exit=ut["exit"],
                      tests_run=int(ran.group(1)) if ran else None,
                      ok=bool(re.search(r"^OK\s*$", ut["stderr"], re.M)),
                      failures=len(re.findall(r"^FAIL:", ut["stderr"], re.M)),
                      errors=len(re.findall(r"^ERROR:", ut["stderr"], re.M))),
        refresh_run=False)


# ---------------------------------------------------------------- comparisons

def transfer_two_kinds(first, second) -> dict:
    """Transfer on the extended key restricted to agreed redirections and to the additional
    tasks that share their signature (series 2)."""
    key = KEYS["extended"]
    ref = tables(first, key)
    sig = LEVELS["signature"]
    groups = defaultdict(list)
    for e in second:
        groups[(e["kind"], json.dumps(sig(e), default=str))].append(e)
    sharing = [e for g in groups.values() if any(is_agreed(x) for x in g)
               for e in g if role(e) != "q0"]
    out = {}
    for name, lst in (("agreed", [e for e in second if is_agreed(e)]), ("additional_sharing_signature", sharing)):
        c = Counter(right=0, wrong=0, mixed=0, unseen=0)
        for e in lst:
            counts = ref[e["kind"]].get(key(e))
            if not counts:
                c["unseen"] += 1
            elif len(counts) > 1:
                c["mixed"] += 1
            else:
                c["right" if role(e) in counts else "wrong"] += 1
        out[name] = dict(c, tasks=len(lst))
    return out


def driver_agreement(driver_output, per_series) -> dict:
    out = {}
    for name, items in per_series.items():
        his = {t["operation"]: t for t in driver_output[name]["items"]}
        equal = 0
        for e in items:
            t = his.get(e["operation"])
            mine = [CODE[e["kind"]], list(base_key(e)), list(added_key(e)), role(e)]
            equal += t is not None and [t["code"], t["base"], t["added"], t["truth"]] == mine
        out[name] = dict(operations=len(items), his_operations=len(his), equal=equal,
                         driver_equal_to_his_extract=driver_output[name]["equal_to_extract"])
    return out


VERIFY_MAP = (("runs", "runs"), ("jobs", "jobs"), ("visible", "visible"), ("rows", "rows"),
              ("inside", "inside_own"), ("unique_run", "unique_correct"),
              ("unique_all", "unique_among_all_jobs_correct"), ("matched", "marked"),
              ("matched_unique", "marked_unique_correct"), ("matched_inside", "marked_inside_own"),
              ("same_start", "same_start"), ("same_end", "same_end"), ("same_status", "same_status"))


def verify_agreement(his, mine) -> dict:
    total = equal = 0
    differing = []
    for group, variants in his.items():
        for variant, numbers in variants.items():
            m = mine[group][variant]
            pairs = [(h, numbers[h], m[o]) for h, o in VERIFY_MAP]
            pairs += [("cancelled", numbers["cancelled"], m["statuses"].get("cancelled", 0)),
                      ("matched_jobs", numbers["matched_jobs"], sum(m["jobs_with_mark_by_status"].values())),
                      ("matched_cancelled", numbers["matched_cancelled"], m["jobs_with_mark_by_status"].get("cancelled", 0))]
            for name, a, b in pairs:
                total += 1
                equal += a == b
                if a != b:
                    differing.append([group, variant, name, a, b])
    return dict(numbers=total, equal=equal, differing=differing)


def link_agreement(his, mine) -> dict:
    total = equal = 0
    differing = []
    for mode, rows in his.items():
        for name, numbers in rows.items():
            for k in set(numbers) | {"correct", "wrong", "mixed", "first", "missing", "rows"}:
                a, b = numbers.get(k, 0), mine[mode][name].get(k, 0)
                total += 1
                equal += a == b
                if a != b:
                    differing.append([mode, name, k, a, b])
    return dict(numbers=total, equal=equal, differing=differing)


def purpose_agreement(his, table, second) -> dict:
    total = equal = 0
    differing = []
    for mine_name, his_name in (("initial", "base"), ("extended", "ledger")):
        for part in ("first", "second", "both"):
            for k in ("n", "groups", "mixed", "forced", "with_limit"):
                a, b = his[his_name][part][k], table[mine_name][part][k]
                total += 1
                equal += a == b
                if a != b:
                    differing.append([his_name, part, k, a, b])
        for k in ("right", "wrong", "mixed", "unseen"):
            a, b = his[his_name]["first_to_second"].get(k, 0), table[mine_name]["first_to_second"][k]
            total += 1
            equal += a == b
            if a != b:
                differing.append([his_name, "first_to_second", k, a, b])
    for k, v in his["second_joint_completion"].items():
        total += 1
        equal += second["phase->ledger_phase"]["table"].get(k) == v
    return dict(numbers=total, equal=equal, differing=differing)


def document_purpose(r) -> list:
    t, s2 = r["table"], r["second_table"]["phase->ledger_phase"]
    rows = []

    def add(where, claim, astra, mine, kind=EVIDENCE_MODEL, reference=True):
        rows.append(dict(where=where, claim=claim, astra=astra, mine=mine,
                         status="reproduced" if astra == mine else "differs",
                         evidence_kind=kind + ("; " + REFERENCE_NOTE if reference else "")))

    add("PURPOSE_BOUND48.md:3", "required correct single answers per series", 258, t["extended"]["first"]["required_80"],
        EVIDENCE_DOCUMENT + " и арифметика", False)
    add("PURPOSE_BOUND48.md:3", "maximum under the limits, series 1 (extended)", 215, t["extended"]["first"]["with_limit"])
    add("PURPOSE_BOUND48.md:3", "maximum under the limits, series 2 (extended)", 234, t["extended"]["second"]["with_limit"])
    for name in SERIES:
        add("PURPOSE_BOUND48.md:7", "ledger_phase executions, " + name, 320, r["series"][name]["selected"],
            EVIDENCE_RECOUNT, False)
    add("PURPOSE_BOUND48.md:17", "q0 exclusions allowed per series", 8, t["extended"]["first"]["budget_q0"],
        EVIDENCE_DOCUMENT + " и арифметика", False)
    add("PURPOSE_BOUND48.md:17", "q0 tasks per series", 160, t["extended"]["first"]["per_role"]["q0_tasks"])
    add("PURPOSE_BOUND48.md:17", "qj exclusions allowed per series", 1, t["extended"]["first"]["budget_qj"]["q1"],
        EVIDENCE_DOCUMENT + " и арифметика", False)
    add("PURPOSE_BOUND48.md:17", "qj tasks per series", 32, t["extended"]["first"]["per_role"]["q1_tasks"])
    add("PURPOSE_BOUND48.md:19", "groupings on which the two methods agree", 6,
        sum(t[g][p]["with_limit"] == t[g][p]["brute_force"] for g in ("initial", "extended")
            for p in ("first", "second", "both")))
    table = (("PURPOSE_BOUND48.md:23", "initial", "first", (320, 120, 60, 240, 109)),
             ("PURPOSE_BOUND48.md:24", "initial", "second", (320, 120, 60, 240, 109)),
             ("PURPOSE_BOUND48.md:25", "extended", "first", (320, 212, 50, 267, 215)),
             ("PURPOSE_BOUND48.md:26", "extended", "second", (320, 214, 40, 275, 234)),
             ("PURPOSE_BOUND48.md:27", "initial", "both", (640, 120, 60, 480, 218)),
             ("PURPOSE_BOUND48.md:28", "extended", "both", (640, 271, 86, 522, 403)))
    for where, g, p, values in table:
        for k, v in zip(("n", "groups", "mixed", "forced", "with_limit"), values):
            add(where, "%s %s %s" % (g, p, k), v, t[g][p][k])
    for where, claim, astra, mine in (
            ("PURPOSE_BOUND48.md:30", "80% of 160", 128, math.ceil(Fraction(4, 5) * 160)),
            ("PURPOSE_BOUND48.md:30", "80% of 32", 26, math.ceil(Fraction(4, 5) * 32)),
            ("PURPOSE_BOUND48.md:30", "sum per series", 258, t["initial"]["first"]["required_80"]),
            ("PURPOSE_BOUND48.md:30", "80% of 320", 256, math.ceil(Fraction(4, 5) * 320)),
            ("PURPOSE_BOUND48.md:30", "80% of 64", 52, math.ceil(Fraction(4, 5) * 64)),
            ("PURPOSE_BOUND48.md:30", "sum pooled", 516, t["initial"]["both"]["required_80"])):
        add(where, claim, astra, mine, EVIDENCE_DOCUMENT + " и арифметика", False)
    for g, values in (("initial", (80, 0, 240, 0)), ("extended", (129, 31, 88, 72))):
        for k, v in zip(("right", "wrong", "mixed", "unseen"), values):
            if g == "initial" and k == "unseen":
                continue
            add("PURPOSE_BOUND48.md:34", "transfer %s %s" % (g, k), v, t[g]["first_to_second"][k])
    for label, pairs, changed in (("11->11", 120, 0), ("00->11", 3, 6), ("01->11", 6, 6), ("01->01", 5, 0),
                                  ("10->10", 22, 0), ("10->11", 4, 4)):
        add("PURPOSE_BOUND48.md:44-49", "pairs " + label, pairs, s2["table"].get(label, 0), EVIDENCE_RECOUNT, True)
        add("PURPOSE_BOUND48.md:44-49", "changed task outcomes " + label, changed, s2["changed_by_row"].get(label, 0),
            EVIDENCE_RECOUNT, True)
    for claim, astra, mine in (("both tasks became successful while held", 3, s2["table"].get("00->11", 0)),
                               ("only regular work restored", 6, s2["table"].get("01->11", 0)),
                               ("these pairs together", 9, s2["table"].get("00->11", 0) + s2["table"].get("01->11", 0)),
                               ("successful pairs where the goal became reached", 4, s2["table"].get("10->11", 0)),
                               ("changed task outcomes", 16, s2["changed_task_outcomes"]),
                               ("pairs with a change", 13, s2["pairs_with_a_change"]),
                               ("favourable pairs before", 26, s2["favourable_before"]),
                               ("favourable pairs after", 22, s2["favourable_after"])):
        add("PURPOSE_BOUND48.md:51", claim, astra, mine, EVIDENCE_RECOUNT, True)
    add("PURPOSE_BOUND48.md:40", "background norm met in the comparison (tasks)", 640, s2["norm_met"],
        EVIDENCE_RECOUNT, False)
    return rows


def document_backstage(b) -> list:
    g = b["time_binding"]["reported"]
    e = b["time_binding"]["earlier"]["gh"]
    lh = b["link_history"]
    rows = []

    def add(where, claim, astra, mine, status=None):
        rows.append(dict(where=where, claim=claim, astra=astra, mine=mine,
                         status=status or ("reproduced" if astra == mine else "differs"),
                         evidence_kind=EVIDENCE_SNAPSHOT))

    gh = g["gh"]
    add("README.md:3", "runs", 10, gh["runs"])
    add("README.md:3", "jobs", 20, gh["jobs"])
    add("README.md:3", "records", 712, gh["rows"])
    add("README.md:3", "unique by time within the run", 91, gh["unique_correct"])
    add("README.md:3", "inside both intervals", 621, gh["covered_by_both"])
    add("README.md:3", "marked records", 19, gh["marked"])
    add("README.md:3", "marked records unique by time", 0, gh["marked_unique_correct"])
    add("README.md:7", "link key agrees with the job header and GitHub list in all rows", 712, None, "not established")
    add("README.md:7", "equal starts", 20, gh["same_start"])
    add("README.md:7", "equal ends", 19, gh["same_end"])
    add("README.md:7", "equal statuses", 19, gh["same_status"])
    add("README.md:7", "later end of one job, ns", 3_576_688_949,
        gh["end_differences_ns"][0] if len(gh["end_differences_ns"]) == 1 else gh["end_differences_ns"])
    add("README.md:7", "GitHub bounds in whole seconds", 40, gh["gh_bounds_whole_seconds"])
    add("README.md:9", "unique among all twenty jobs", 19, gh["unique_among_all_jobs_correct"])
    for where, variant, values in (("README.md:13", "gh", (712, 91, 0)), ("README.md:14", "source", (712, 91, 0)),
                                   ("README.md:15", "expanded", (712, 86, 0)),
                                   ("README.md:16", "contracted", (704, 92, 0))):
        v = g[variant]
        add(where, variant + " inside own", values[0], v["inside_own"])
        add(where, variant + " unique by time", values[1], v["unique_correct"])
        add(where, variant + " marked unique", values[2], v["marked_unique_correct"])
        add(where, variant + " marked records", 19, v["marked"])
    add("README.md:18", "successful jobs with the mark", 18, gh["jobs_with_mark_by_status"].get("success"))
    add("README.md:18", "successful jobs", 18, gh["statuses"].get("success"))
    add("README.md:18", "cancelled jobs with the mark", 1, gh["jobs_with_mark_by_status"].get("cancelled"))
    add("README.md:18", "cancelled jobs", 2, gh["statuses"].get("cancelled"))
    add("README.md:20", "earlier runs", 3, e["runs"])
    add("README.md:20", "earlier jobs with an observer card", 2, e["visible"])
    add("README.md:20", "earlier records", 54, e["rows"])
    add("README.md:20", "earlier records inside own interval", 54, e["inside_own"])
    add("README.md:20", "earlier records unique within the run", 12, e["unique_correct"])
    add("README.md:20", "earlier marked records", 0, e["marked"])
    for where, name, a, b in (("README.md:28", "step", (49, 179), (140, 127)),
                              ("README.md:29", "process", (84, 48), (175, 41)),
                              ("README.md:30", "pid", (69, 13), (157, 10)),
                              ("README.md:31", "step+process", (94, 55), (185, 48)),
                              ("README.md:32", "step+process+pid", (110, 39), (200, 32))):
        for mode, values in (("earlier_events_only", a), ("with_final_intervals", b)):
            add(where, "%s %s correct" % (name, mode), values[0], lh[mode][name]["correct"])
            add(where, "%s %s wrong" % (name, mode), values[1], lh[mode][name]["wrong"])
    add("README.md:34", "every row covers all records", 10,
        sum(lh[m][n]["rows"] == 712 for m in lh for n in lh[m]))
    t = lh["with_final_intervals"]["step+process+pid"]
    for claim, astra, mine in (("triple with intervals correct", 200, t["correct"]),
                               ("triple with intervals wrong", 32, t["wrong"]),
                               ("without unique binding", 480, t["missing"] + t["first"] + t["mixed"] + t["outside"]),
                               ("missing feature", 280, t["missing"]), ("no predecessor", 110, t["first"]),
                               ("predecessors in two jobs", 90, t["mixed"]),
                               ("marked correct", 12, t["marked_correct"]), ("marked ambiguous", 7, t["marked_mixed"])):
        add("README.md:34", claim, astra, mine)
    return rows


# ---------------------------------------------------------------- everything together

def summary_series(s) -> dict:
    sel = selected(s)
    return dict(executions=len(s["executions"]), selected=len(sel),
                roles=dict(sorted(Counter(role(e) for e in sel).items())),
                index_sha256=s["index_sha256"], files_checked=s["files_checked"], files_matching=s["files_matching"],
                files={n: dict(path=rel(s["folder"] / "observed" / n), sha256=s["digests"][n]) for n in INDEX_FILES},
                own_kind_equal_to_job_kind_all_executions=sum(e["kind"] == e["job"]["kind"] for e in s["executions"]),
                origin=feature_origin(sel), mode_semantics=mode_semantics(s), agreed=agreed_counts(sel),
                field_inventory=field_inventory(s))


def compute(loc=None, run_codex=True) -> dict:
    loc = loc or locations()
    require(loc is not None, "a series or the backstage48 folder is absent")
    series = {n: read_series(loc["series"][n]) for n in SERIES}
    sel = {n: selected(series[n]) for n in SERIES}
    first, second = sel["ledger48"], sel["disagreement48"]
    table = {}
    for name, key in KEYS.items():
        table[name] = dict(first=totals(first, key), second=totals(second, key), both=totals(first + second, key),
                           first_to_second=transfer(first, second, key))
    pooled = dict(sel, pooled=first + second)
    core = dict(
        note=REFERENCE_NOTE,
        definition="agreed redirection: reference q0, plan link 'rerouted', order (grant) equal to the planned "
                   "target; additional task: reference q1..q5 of the same kind of work",
        levels={lv: {n: confusion(items, lv) for n, items in pooled.items()} for lv in LEVELS},
        level_meaning={
            "signature": "kind of work + 8 equality bits (order present, order=target, target=box, order=box, "
                         "deficit present, deficit=order, deficit=target, deficit=box)",
            "extended": "the extended grouping of PURPOSE_BOUND48.md (signature + history order + kept coordinate)",
            "estimator_view": "every categorical field of the three records as reservation/monitor.py view gives "
                              "them to the estimator, identifiers as an equality pattern, numbers left out",
            "coordinator_all": "estimator_view + every categorical field of the source answer (job fields of the "
                               "schedule, policy, substitute box) + recorded box and job.target in the pattern"},
        numeric_separation=numeric_separation(sel),
        position_leak={n: position_leak(series[n], sel[n]) for n in SERIES},
        shadow={n: shadow_effect(sel[n]) for n in SERIES},
        transfer_two_kinds=transfer_two_kinds(first, second))
    result = dict(
        task="message 15 item 3", main_revision=MAIN_REVISION, arm=ARM, mode_rules=MODE_RULES,
        documents={"PURPOSE_BOUND48.md": dict(path=rel(loc["doc"]), sha256=sha_file(loc["doc"])),
                   "purpose_bound48.py": dict(path=rel(loc["program"]), sha256=sha_file(loc["program"]))},
        evidence_kinds=dict(recount=EVIDENCE_RECOUNT, model=EVIDENCE_MODEL, code=EVIDENCE_CODE,
                            document=EVIDENCE_DOCUMENT, snapshot=EVIDENCE_SNAPSHOT, reference=REFERENCE_NOTE),
        new_measurements=0,
        series={n: summary_series(series[n]) for n in SERIES},
        table=table, core=core,
        second_table=joint_completion(series["disagreement48"]),
        backstage=backstage(loc["backstage"]))
    result["document_purpose"] = document_purpose(result)
    result["document_backstage"] = document_backstage(result["backstage"])
    if run_codex:
        codex = codex_run(loc["root"])
        agreement = {}
        if codex["purpose_bound48"]["exit"] == 0:
            agreement["purpose_bound48"] = purpose_agreement(codex["purpose_bound48"]["output"], table,
                                                             result["second_table"])
        if codex["driver"]["exit"] == 0:
            agreement["driver"] = driver_agreement(codex["driver"]["output"], sel)
            codex["driver"]["output"] = {n: dict(operations=len(v["items"]), equal_to_extract=v["equal_to_extract"])
                                         for n, v in codex["driver"]["output"].items()}
        if codex["verify"]["exit"] == 0:
            agreement["verify"] = verify_agreement(codex["verify"]["output"], result["backstage"]["time_binding"])
        if codex["link_history"]["exit"] == 0:
            agreement["link_history"] = link_agreement(codex["link_history"]["output"],
                                                       result["backstage"]["link_history"])
        codex["agreement"] = agreement
        result["codex_run"] = codex
    else:
        result["codex_run"] = None
    docs = result["document_purpose"] + result["document_backstage"]
    result["document_counts"] = dict(
        purpose_checked=len(result["document_purpose"]),
        purpose_reproduced=sum(d["status"] == "reproduced" for d in result["document_purpose"]),
        backstage_checked=len(result["document_backstage"]),
        backstage_reproduced=sum(d["status"] == "reproduced" for d in result["document_backstage"]),
        not_established=sum(d["status"] == "not established" for d in docs),
        differs=sum(d["status"] == "differs" for d in docs))
    checks = dict(
        files_match_index=all(s["files_matching"] == s["files_checked"] for s in result["series"].values()),
        selected_320_each=all(s["selected"] == 320 for s in result["series"].values()),
        replies_before_tick=all(s["origin"]["three_replies_before_tick"] == 320 for s in result["series"].values()),
        own_kind_equal_to_job_kind=all(s["own_kind_equal_to_job_kind_all_executions"] == 1600
                                       for s in result["series"].values()),
        dp_equal_brute_force=all(table[g][p]["with_limit"] == table[g][p]["brute_force"]
                                 for g in table for p in ("first", "second", "both")),
        dual_not_below_dp=all(Fraction(table[g][p]["dual"]["bound"]) >= table[g][p]["with_limit"]
                              for g in table for p in ("first", "second", "both")),
        below_thresholds=all(table[g][p]["with_limit"] < table[g][p]["required_80"]
                             and table[g][p]["dual"]["bound_floor"] < table[g][p]["required_80"]
                             for g in table for p in ("first", "second", "both")),
        backstage_digests_equal_pins=result["backstage"]["digests_equal_pins"],
        document_numbers_reproduced=all(d["status"] in ("reproduced", "not established") for d in docs))
    if run_codex:
        c = result["codex_run"]
        checks.update(
            codex_exit_zero=all(c[k]["exit"] == 0 for k in ("purpose_bound48", "driver", "verify", "link_history",
                                                              "unittest")),
            codex_tests_ok=c["unittest"]["ok"] and c["unittest"]["tests_run"] == 11,
            codex_numbers_equal=all(a["equal"] == a["numbers"] for k, a in c["agreement"].items() if k != "driver"),
            his_features_equal_mine=all(v["equal"] == v["operations"] == 320 and v["driver_equal_to_his_extract"]
                                        for v in c["agreement"].get("driver", {}).values())
            and len(c["agreement"].get("driver", {})) == 2,
            no_pycache_in_copy=c["pycache_dirs_created"] == 0)
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())
    return result


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def summary(result) -> str:
    t = result["table"]
    lines = ["main revision " + result["main_revision"]]
    for g in t:
        for p in ("first", "second", "both"):
            v = t[g][p]
            lines.append("%s %s: %d/%d/%d/%d/%d (brute %d, dual %s, required %d)" % (
                g, p, v["n"], v["groups"], v["mixed"], v["forced"], v["with_limit"], v["brute_force"],
                v["dual"]["bound"], v["required_80"]))
        lines.append("%s transfer: %s" % (g, t[g]["first_to_second"]))
    lines.append("document counts: " + json.dumps(result["document_counts"]))
    for k, v in result["checks"].items():
        lines.append("check %s: %s" % (k, v))
    lines.append("all checks hold: %s" % result["all_checks_hold"])
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store bound48_check.json next to the program")
    parser.add_argument("--check", action="store_true", help="recompute and compare with the stored JSON")
    parser.add_argument("--no-codex", action="store_true", help="skip the runs of Astra's programs")
    args = parser.parse_args(argv)
    loc = locations()
    if loc is None:
        print("ledger48, disagreement48, PURPOSE_BOUND48.md or backstage48 is not available (set CV_MAIN_ROOT)",
              file=sys.stderr)
        return 2
    try:
        result = compute(loc, run_codex=not args.no_codex)
    except CheckError as exc:
        print("check failed: %s" % exc, file=sys.stderr)
        return 1
    text = dump(result)
    sys.stdout.write(summary(result))
    status = 0 if result["all_checks_hold"] else 1
    if args.check:
        stored = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else None
        same = stored == text
        print("stored JSON equals the recount: %s" % same)
        status = status if same else 1
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    return status


if __name__ == "__main__":
    sys.exit(main())
