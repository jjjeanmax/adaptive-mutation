"""Check of message 16 of Codex: the 20 shadow pairs of closed_loop/approval49, PURPOSE_BOUND49.md
and the after-collection replays (article 3).

Evidence kinds.  Field comparisons, answers and actions are a recount of old journals
(«пересчёт старых журналов»).  The bound on the 20 pairs, the replay of altered histories,
the frozen-copy check and the substitution on the disagreement48 archive are a calculation
model on recorded inputs («расчётная модель на записанных входах, исполнения не было»).
Statements of README.md and PURPOSE_BOUND49.md are a document reading («чтение документа»);
the rules of observer.py, replay.py, checkpoint.py are a code reading («чтение кода»).
Nothing here is a new measurement.  Computed durations are stored only under keys that
start with ``computed_``.

Hidden labels.  The plan labels of truth.jsonl (block, case, extra, reference) are used
only to form the pairs and to score; every number that depends on them sits in a block
whose ``label`` says «расчёт с эталонной ролью, контроллеру недоступно».  Records are
joined by the recorded ``identity.operation``; never by row position.  The mode of an
episode is the ``policy`` of the recorded source 'next' reply (checked equal to the plan).

Inputs (read-only, located through common/paths.py, set CV_MAIN_ROOT to a checkout of main):
  closed_loop/approval49/observed/{truth,source,calls,issued,service,recorder}.jsonl,
  index.json, public.json, initial.sqlite (opened read-only and immutable);
  closed_loop/approval49/{README.md,PLAN.md,replay.json,observer.py,run.py,replay.py,
  checkpoint.py,test_results.py}; PURPOSE_BOUND49.md, purpose_bound49.py;
  closed_loop/disagreement48/observed/{truth,calls}.jsonl (substitution of the replay).

What is computed.
  1. The 20 shadow pairs (plan label case == 'shadow', grouped by plan block and mode).
  2. For each pair in each of the five modes every recorded field available before the
     decision (source 'next', service 'prepare', recorder 'reserve', each both as the
     coordinator envelope in calls.jsonl and as the peer journal row) plus the issued
     estimate and the action entry: equal or different, and for every different field
     its class (clock, random identifier, seed, digest computed from the operation
     identifier, order of rows sorted by a random key).  Then the same comparison after
     replacing every identifier by its recorded role.
  3. Answers, proposed actions, entries and the applied action of the two tasks.
  4. Own grouping of the 320 ledger_phase records by the key of purpose_bound49.py and by
     the full normalised content.
  5. The bound «не более 13»: exact dynamic programming, exhaustive enumeration and a
     Lagrangian dual bound that also covers randomised rules; every number of
     PURPOSE_BOUND49.md with own code.
  6. Own model of the replays (missing history, lost last record, foreign binding,
     reversed decision) and of the frozen-copy check on initial.sqlite; own model of the
     substitution counts 339/1049 and 349/1599 on disagreement48.
  7. With --astra-copy DIR: runs replay, the tests and purpose_bound49.py of Codex as
     separate processes ``python -B -S`` inside a private copy with the repository layout
     (the copy is first compared file by file with the checkout by sha256).

Usage (from this directory):
    CV_MAIN_ROOT=<checkout> python -X utf8 -B shadow49_check.py            # print the JSON
    CV_MAIN_ROOT=<checkout> python -X utf8 -B shadow49_check.py --write    # store shadow49_check.json
    CV_MAIN_ROOT=<checkout> python -X utf8 -B shadow49_check.py --check    # recompute and compare
    add --astra-copy <private copy root> to (re)run the programs of Codex.
Exit status: 0 all checks hold, 1 a recount disagrees or a check fails, 2 the series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths  # noqa: E402

OUTPUT = HERE / "shadow49_check.json"
MAIN_REVISION = "c10df67"
SERIES = "approval49"
REL_CHAIN = "analyses/article_chain_20261221"
REL_SERIES = REL_CHAIN + "/closed_loop/approval49"
REL_OLD = REL_CHAIN + "/closed_loop/disagreement48"
OBSERVED = ("truth.jsonl", "source.jsonl", "calls.jsonl", "issued.jsonl", "service.jsonl",
            "recorder.jsonl", "index.json", "public.json", "initial.sqlite")
SERIES_FILES = ("README.md", "PLAN.md", "replay.json", "observer.py", "run.py", "replay.py",
                "checkpoint.py", "test_results.py", "audit.py", "independent.py")
MODES = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
MODE_RULES = {
    "static": "approval49: keep the configuration, action a0 always",
    "phase": "approval49: phase estimate, dispatcher card compared with the stock ledger positions, "
             "approval history not read",
    "observable": "approval49: direct rule (operation_control.direct) on the same inputs as 'phase', "
                  "approval history not read",
    "ledger_phase": "approval49: phase estimate with the approval history (accepted and confirmed "
                    "transfer only), version/sequence/pair/binding checks",
    "ledger_direct": "approval49: direct rule with the same approval history as 'ledger_phase'",
}
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")
KIND_CODE = {"items": "q1", "access": "q2", "find": "q3", "channel": "q4", "retain": "q5"}
REF_LABEL = "расчёт с эталонной ролью, контроллеру недоступно (метка плана truth.jsonl)"
MODEL_LABEL = "расчётная модель на записанных входах, исполнения не было"
RECOUNT_LABEL = "пересчёт старых журналов"
CLOCK_KEYS = {"sent", "arrived", "stamp", "latency", "start", "opened", "cut", "returned_ns",
              "used_ns", "tick", "issued", "at", "age", "elapsed", "total"}
H32 = re.compile(r"^[0-9a-f]{32}$")
H64 = re.compile(r"^[0-9a-f]{64}$")
NS_PER_MS = 1_000_000


class CheckFailed(Exception):
    pass


def require(ok, message):
    if not ok:
        raise CheckFailed(message)


def digest_text(text):
    return sha256(text.encode()).hexdigest()


def file_sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def frac(x):
    x = Fraction(x)
    return "%d/%d" % (x.numerator, x.denominator)


# ----------------------------------------------------------------------------- reading

def series_dir():
    return paths.closed_loop_series(SERIES)


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_bytes().splitlines() if line.strip()]


def load_series(folder):
    """Read the primary files of approval49 and index them by the recorded operation id."""
    obs = folder / "observed"
    shas = {REL_SERIES + "/observed/" + n: file_sha(obs / n) for n in OBSERVED}
    for n in SERIES_FILES:
        shas[REL_SERIES + "/" + n] = file_sha(folder / n)
    index = json.loads((obs / "index.json").read_bytes())
    for n in index:
        shas.setdefault(REL_SERIES + "/observed/" + n, file_sha(obs / n))
    index_ok = {n: index[n] == shas[REL_SERIES + "/observed/" + n] for n in index}
    truth = read_jsonl(obs / "truth.jsonl")
    source = read_jsonl(obs / "source.jsonl")
    calls = read_jsonl(obs / "calls.jsonl")
    issued = read_jsonl(obs / "issued.jsonl")
    service = read_jsonl(obs / "service.jsonl")
    recorder = read_jsonl(obs / "recorder.jsonl")
    public = json.loads((obs / "public.json").read_bytes())
    ep = {}
    for t in truth[1:]:
        op = t["identity"]["operation"]
        require(op not in ep, "duplicate operation in truth")
        ep[op] = dict(plan=t, calls=[], service={}, recorder={}, source=None, estimate=None, entry=None,
                      receipts=[], steps=[])
    for c in calls:
        ep[c["reply"]["identity"]["operation"]]["calls"].append(c)
    for r in source[1:]:
        e = ep[r["identity"]["operation"]]
        require(e["source"] is None, "two source rows")
        e["source"] = r
    for r in service:
        e = ep[r["identity"]["operation"]]
        if r["kind"] == "step":
            e["steps"].append(r)
        else:
            require(r["kind"] not in e["service"], "two service rows of one kind")
            e["service"][r["kind"]] = r
    for r in recorder[1:]:
        e = ep[r["identity"]["operation"]]
        if r["kind"] == "receipt":
            e["receipts"].append(r)
        else:
            require(r["kind"] not in e["recorder"], "two recorder rows of one kind")
            e["recorder"][r["kind"]] = r
    for r in issued:
        e = ep[r["identity"]["operation"]]
        key = "estimate" if "answer" in r else "entry"
        require(e[key] is None, "two issued rows of one kind")
        e[key] = r
    return dict(folder=folder, shas=shas, index_ok=index_ok, truth=truth, episodes=ep, public=public,
                recorder_head=recorder[0], source_head=source[0], n_calls=len(calls))


def structure(data):
    """Counts and relay equalities, all recorded; no hidden label used."""
    ep = data["episodes"]
    kinds = Counter(tuple((c["peer"], c["reply"]["kind"]) for c in e["calls"]) for e in ep.values())
    pre_ok = before_tick = relay = 0
    for e in ep.values():
        first = e["calls"][:3]
        if [(c["peer"], c["reply"]["kind"]) for c in first] == [("source", "next"), ("service", "prepare"),
                                                                 ("recorder", "reserve")]:
            pre_ok += 1
        tick = e["estimate"]["tick"]
        if all(c["sent"] <= c["arrived"] < tick for c in first) and all(c["arrived"] > tick for c in e["calls"][3:]):
            before_tick += 1
        if (first[0]["reply"] == e["source"] and first[1]["reply"] == e["service"]["prepare"]
                and first[2]["reply"] == e["recorder"]["reserve"]):
            relay += 1
    mode_ok = sum(e["source"]["answer"]["policy"] == e["plan"]["policy"] for e in ep.values())
    return dict(label=RECOUNT_LABEL, episodes=len(ep), exchanges=data["n_calls"],
                calls_per_episode=sorted(Counter(len(e["calls"]) for e in ep.values()).items()),
                call_sequences=len(kinds),
                first_three_are_next_prepare_reserve=pre_ok,
                first_three_before_tick_rest_after=before_tick,
                relay_copies_equal_peer_rows=relay,
                recorded_mode_equals_plan_mode=mode_ok,
                index_files_matching=sum(data["index_ok"].values()), index_files=len(data["index_ok"]))


# ----------------------------------------------------------------------------- pairs

def shadow_pairs(data):
    """Plan label case == 'shadow' grouped by (block, mode); extra False is the regular task."""
    groups = defaultdict(dict)
    for op, e in data["episodes"].items():
        t = e["plan"]
        if t["case"] != "shadow":
            continue
        mode = e["source"]["answer"]["policy"]
        require(t["extra"] not in groups[(t["block"], mode)], "two tasks of one role in a shadow block")
        groups[(t["block"], mode)][t["extra"]] = op
    require(all(set(v) == {False, True} for v in groups.values()), "incomplete shadow pair")
    return {k: (v[False], v[True]) for k, v in sorted(groups.items())}


def flatten(x, path=""):
    if isinstance(x, dict):
        for k in sorted(x):
            yield from flatten(x[k], path + "/" + k)
    elif isinstance(x, list):
        if not x:
            yield path, []
        for i, v in enumerate(x):
            yield from flatten(v, path + "[" + str(i) + "]")
    else:
        yield path, x


def generic(path):
    return re.sub(r"\[\d+\]", "[]", path)


def records_before_decision(e):
    """The recorded objects of one episode, named; the first six exist before the decision."""
    c = e["calls"]
    est = e["estimate"]
    return {
        "calls.jsonl next": c[0], "source.jsonl next": e["source"],
        "calls.jsonl prepare": c[1], "service.jsonl prepare": e["service"]["prepare"],
        "calls.jsonl reserve": c[2], "recorder.jsonl reserve": e["recorder"]["reserve"],
        "issued.jsonl estimate": est, "issued.jsonl action": e["entry"],
    }


def role_map(e):
    """Recorded role of every identifier of one episode (no plan label)."""
    who = e["source"]["identity"]
    hist = e["recorder"]["reserve"]["answer"]["ledger"]["history"]
    ev = hist["events"]
    m = {who["session"]: "<session>", who["task"]: "<task>", who["operation"]: "<operation>",
         ev[0][3]: "<position issued first>", ev[1][3]: "<position proposed>", hist["ref"]: "<approval ref>"}
    for c in e["calls"][:3]:
        m[c["ticket"]] = "<ticket " + c["reply"]["kind"] + ">"
    channel = e["service"]["prepare"]["answer"]["service"]["request"]["channel"]
    if channel is not None:
        m[channel] = "<channel>"
    distorted = e["source"]["answer"]["distorted"]
    if distorted is not None:
        m[distorted] = "<distorted box>"
    op = who["operation"]
    body = digest_text(op + "/sample")
    m[body] = "<sha256(operation/sample)>"
    m[digest_text(body)] = "<sha256(sha256(operation/sample))>"
    m[digest_text("entry")] = "<sha256(entry)>"
    return m


def classify_path(gpath, raw_a, raw_b):
    leaf = gpath.rsplit("/", 1)[-1].split("[")[0]
    if leaf in CLOCK_KEYS:
        return "clock"
    if leaf == "seed":
        return "random seed of the plan (per block, case and role, shared by the five modes)"
    sa, sb = str(raw_a), str(raw_b)
    if "/ledger/movements" in gpath and not (H32.match(sa) or H32.match(sb)):
        return "row order (the recorder sorts the rows by the random position identifier)"
    if "/history/pair" in gpath:
        return "random identifier (UUID4), list sorted by the identifier"
    if H32.match(sa) or H32.match(sb):
        return "random identifier (UUID4)"
    if H64.match(sa) or H64.match(sb):
        return "digest computed from the random operation identifier"
    return "content"


def normalise(e):
    """Replace identifiers by roles; sort lists that the recorder orders by random keys."""
    m = role_map(e)
    out = {}
    for name, obj in records_before_decision(e).items():
        obj = json.loads(json.dumps(obj))
        if name.endswith("reserve"):
            ans = obj["reply"]["answer"] if name.startswith("calls") else obj["answer"]
            hist = ans["ledger"]["history"]
            hist["pair"] = sorted(m[b] for b in hist["pair"])
            if ans["ledger"]["movements"] is not None:
                ans["ledger"]["movements"] = sorted([m[r[0]], *r[1:]] for r in ans["ledger"]["movements"])
        for path, value in flatten(obj):
            if generic(path).rsplit("/", 1)[-1].split("[")[0] in CLOCK_KEYS:
                continue
            if path.endswith("/seed"):
                continue
            if isinstance(value, str) and value in m:
                value = m[value]
            elif isinstance(value, str) and H32.match(value):
                value = "<unmapped identifier>"
            out[(name, path)] = value
    return out


def compare_pair(e1, e2):
    """Raw and role-normalised comparison of two episodes; returns per generic path counts."""
    raw = {}
    for name in records_before_decision(e1):
        a = dict(flatten(records_before_decision(e1)[name]))
        b = dict(flatten(records_before_decision(e2)[name]))
        for path in sorted(set(a) | set(b)):
            key = (name, generic(path))
            va, vb = a.get(path, "<absent>"), b.get(path, "<absent>")
            cell = raw.setdefault(key, dict(equal=0, differ=0, classes=set()))
            if va == vb:
                cell["equal"] += 1
            else:
                cell["differ"] += 1
                cell["classes"].add(classify_path(generic(path), va, vb))
    n1, n2 = normalise(e1), normalise(e2)
    differing_norm = sorted({(k[0], generic(k[1])) for k in set(n1) | set(n2) if n1.get(k) != n2.get(k)})
    unmapped = sum(v == "<unmapped identifier>" for v in list(n1.values()) + list(n2.values()))
    return raw, differing_norm, unmapped


def order_leaks(e1, e2):
    """Is the row order of history.pair / movements different while the normalised sets agree?"""
    out = {}
    for name, e in (("a", e1), ("b", e2)):
        m = role_map(e)
        ans = e["recorder"]["reserve"]["answer"]["ledger"]
        out[name] = ([m[b] for b in ans["history"]["pair"]],
                     None if ans["movements"] is None else [m[r[0]] for r in ans["movements"]])
    return dict(pair_order_differs=out["a"][0] != out["b"][0],
                movement_order_differs=out["a"][1] != out["b"][1])


def view_box(e):
    """Box the observer compares with the target: the source's 'distorted' replaces the reserve box."""
    d = e["source"]["answer"]["distorted"]
    return d if d is not None else e["recorder"]["reserve"]["answer"]["box"]


def operation_type(e):
    """Mechanism from the recorded service 'prepare' request alone (own rule)."""
    s = e["service"]["prepare"]["answer"]["service"]
    fields = s["request"]["fields"]
    if fields == ["items"]:
        return "q1"
    if fields == ["access"]:
        return "q2"
    if fields == ["channel"]:
        return "q4"
    require(fields == ["content"] and s["secondary"], "unknown operation")
    use = s["secondary"][1]
    if use["query_digest"] is not None:
        return "q3"
    require(use["stored_digest"] is not None, "unknown content use")
    return "q5"


def named_equalities(e1, e2):
    """The features named by Codex (README line 27), compared after role normalisation."""
    def feats(e):
        m = role_map(e)
        prep = e["service"]["prepare"]["answer"]
        res = e["recorder"]["reserve"]["answer"]
        hist = res["ledger"]["history"]
        mv = res["ledger"]["movements"]
        grant = e["source"]["answer"]["grant"]
        target, box = prep["target"], view_box(e)
        return dict(
            operation_type=(operation_type(e), prep["service"]["request"]["fields"],
                            prep["service"]["request"]["src"], prep["service"]["request"]["dst"]),
            history=prep["history"], visibility_change=prep["refresh"],
            position_equalities=(grant == target, target == box, grant == box, m.get(grant), m[target], m[box],
                                 m[hist["box"]], hist["binding"] == e["source"]["identity"]),
            approval_records=(hist["version"], [[i, j, ev, m[d]] for i, j, ev, d in hist["events"]]),
            posting_sums=None if mv is None else sorted([m[r[0]], *r[1:]] for r in mv),
            stock_visible=mv is not None)
    a, b = feats(e1), feats(e2)
    return {k: a[k] == b[k] for k in a}


def answer_of(e):
    return e["estimate"]["answer"]


def pair_report(data, pairs):
    ep = data["episodes"]
    per_mode = {}
    pair_list = []
    for mode in MODES:
        keys = [k for k in pairs if k[1] == mode]
        raw_total, norm_diff_paths, unmapped = {}, Counter(), 0
        full_equal = 0
        named = Counter()
        answers = Counter()
        orders = Counter()
        phases_seen = Counter()
        timing = Counter()
        for k in keys:
            a, b = (ep[op] for op in pairs[k])
            raw, ndiff, un = compare_pair(a, b)
            unmapped += un
            for key, cell in raw.items():
                tot = raw_total.setdefault(key, dict(equal=0, differ=0, classes=set()))
                tot["equal"] += cell["equal"] > 0 and cell["differ"] == 0
                tot["differ"] += cell["differ"] > 0
                tot["classes"] |= cell["classes"]
            norm_diff_paths.update(ndiff)
            pre = [d for d in ndiff if not d[0].startswith("issued")]
            full_equal += not pre
            for name, ok in named_equalities(a, b).items():
                named[name] += ok
            ol = order_leaks(a, b)
            orders.update({n: int(v) for n, v in ol.items()})
            ans_a, ans_b = answer_of(a), answer_of(b)
            answers["answer_equal"] += ans_a == ans_b
            answers["phases_equal"] += ans_a["phases"] == ans_b["phases"]
            answers["selected_equal"] += ans_a["selected"] == ans_b["selected"]
            answers["candidate_equal"] += a["entry"]["candidate"] == b["entry"]["candidate"]
            answers["entry_equal"] += a["entry"]["entry"] == b["entry"]["entry"]
            answers["admission_check_equal"] += (a["service"]["check"]["answer"]["active"]
                                                 == b["service"]["check"]["answer"]["active"])
            answers["applied_equal"] += (a["service"]["apply"]["answer"]["applied"]
                                         == b["service"]["apply"]["answer"]["applied"])
            answers["both_phases_q0"] += ans_a["phases"] == ans_b["phases"] == ["q0"]
            answers["both_selected_a0"] += ans_a["selected"] == ans_b["selected"] == "a0"
            answers["both_applied_a0"] += (a["service"]["apply"]["answer"]["applied"]
                                           == b["service"]["apply"]["answer"]["applied"] == "a0")
            answers["boxes_differ"] += (a["service"]["prepare"]["answer"]["target"]
                                        != b["service"]["prepare"]["answer"]["target"])
            phases_seen[json.dumps(ans_a["phases"]) + " | " + json.dumps(ans_b["phases"])] += 1
            # Clock-derived quantities: never a legitimate observable; stored only as counts.
            for name, fn in (("service_latency", lambda e: e["service"]["prepare"]["answer"]["latency"]),
                             ("next_round_trip", lambda e: e["calls"][0]["arrived"] - e["calls"][0]["sent"]),
                             ("prepare_round_trip", lambda e: e["calls"][1]["arrived"] - e["calls"][1]["sent"]),
                             ("reserve_round_trip", lambda e: e["calls"][2]["arrived"] - e["calls"][2]["sent"]),
                             ("request_to_tick", lambda e: e["estimate"]["tick"] - e["calls"][0]["sent"])):
                x, y = fn(a), fn(b)
                timing[name + ": additional task larger"] += y > x
                timing[name + ": regular task larger"] += x > y
                timing[name + ": equal"] += x == y
            timing["regular task earlier in calls.jsonl"] += (data["order"][pairs[k][0]] < data["order"][pairs[k][1]])
            if mode == "ledger_phase":
                pair_list.append(dict(
                    block=k[0], kind=a["plan"]["job"]["kind"], link=a["plan"]["link"],
                    regular=dict(operation=pairs[k][0], reference=a["plan"]["reference"], phases=ans_a["phases"],
                                 selected=ans_a["selected"], applied=a["service"]["apply"]["answer"]["applied"]),
                    additional=dict(operation=pairs[k][1], reference=b["plan"]["reference"], phases=ans_b["phases"],
                                    selected=ans_b["selected"], applied=b["service"]["apply"]["answer"]["applied"]),
                    normalised_content_equal=not pre, pair_order_differs=ol["pair_order_differs"],
                    movement_order_differs=ol["movement_order_differs"]))
        fields = []
        for (name, gpath), cell in sorted(raw_total.items()):
            fields.append(dict(record=name, field=gpath, pairs_equal=cell["equal"], pairs_differ=cell["differ"],
                               classes_of_difference=sorted(cell["classes"]),
                               pairs_differ_after_role_normalisation=norm_diff_paths.get((name, gpath), 0)))
        per_mode[mode] = dict(
            rule=MODE_RULES[mode], pairs=len(keys),
            pairs_with_equal_normalised_predecision_content=full_equal,
            unmapped_identifiers=unmapped,
            named_equalities=dict(named), answers_and_actions=dict(answers),
            order_of_rows=dict(orders), phases_regular_vs_additional=dict(phases_seen),
            computed_clock_comparisons=dict(timing),
            fields_compared=len(fields),
            fields_differing_raw=sum(f["pairs_differ"] > 0 for f in fields),
            content_fields_differing_raw=[f["record"] + " " + f["field"] for f in fields
                                          if "content" in f["classes_of_difference"]],
            fields_differing_after_normalisation=sorted({"%s %s" % k for k in norm_diff_paths}),
            fields=fields)
    return per_mode, pair_list


# ----------------------------------------------------------------------------- grouping

def own_shortage(moves, target):
    """Own reading of the stock ledger: the position whose postings leave it below its threshold."""
    table = {}
    for box, minimum, step, change in moves:
        table.setdefault(box, [minimum]).append(change)
    require(len(table) == 2 and target in table, "ledger shape")
    short = [k for k, v in table.items() if sum(v[1:]) < v[0]]
    return short[0] if len(short) == 1 else None


def grouping(data):
    """Group the 320 ledger_phase records by the key of purpose_bound49.py (own code) and by
    the full normalised pre-decision content; count role-mixed cells (reference role, plan label)."""
    ep = data["episodes"]
    astra_key, full_key = defaultdict(list), defaultdict(list)
    conflict = Counter()
    totals = Counter()
    recorded = Counter()
    for op, e in ep.items():
        if e["source"]["answer"]["policy"] != "ledger_phase":
            continue
        q = e["plan"]["reference"]
        totals[q] += 1
        prep = e["service"]["prepare"]["answer"]
        phases = e["estimate"]["answer"]["phases"]
        recorded["excluded"] += q not in phases
        recorded["excluded in shadow additional tasks"] += (q not in phases and e["plan"]["case"] == "shadow"
                                                            and e["plan"]["extra"])
        if prep["target"] != view_box(e):
            conflict[q] += 1
            recorded["conflict answers with both roles"] += phases == ["q0", operation_type(e)]
            continue
        m = role_map(e)
        hist = e["recorder"]["reserve"]["answer"]["ledger"]["history"]
        mv = e["recorder"]["reserve"]["answer"]["ledger"]["movements"]
        key = (operation_type(e), json.dumps(prep["history"]), json.dumps(prep["refresh"]),
               json.dumps(None if mv is None else sorted([m[r[0]], *r[1:]] for r in mv)), hist["version"],
               json.dumps([[i, j, ev, m[d]] for i, j, ev, d in hist["events"]]),
               m.get(e["source"]["answer"]["grant"]), m[prep["target"]], m[view_box(e)])
        astra_key[key].append(op)
        n = normalise(e)
        full = json.dumps(sorted((k[0] + k[1], v) for k, v in n.items() if not k[0].startswith("issued")))
        full_key[full].append(op)

    def summarise(groups):
        pairs, clear, mixed = Counter(), Counter(), []
        for ops in groups.values():
            labels = Counter(ep[o]["plan"]["reference"] for o in ops)
            codes = [q for q in labels if q != "q0"]
            require(len(codes) <= 1, "cell with two non-routine roles")
            code = codes[0] if codes else None
            n = min(labels["q0"], labels[code]) if code else 0
            if code:
                pairs[code] += n
            clear["q0"] += labels["q0"] - n
            if code:
                clear[code] += labels[code] - n
            if n:
                mixed.append(sorted((ep[o]["plan"]["block"], ep[o]["plan"]["case"], ep[o]["plan"]["extra"])
                                    for o in ops))
        def one_block(c):
            return (len(c) == 2 and c[0][0] == c[1][0] and c[0][1] == c[1][1] == "shadow"
                    and {c[0][2], c[1][2]} == {False, True})
        def contains_block(c):
            sh = [x for x in c if x[1] == "shadow"]
            return len(sh) == 2 and sh[0][0] == sh[1][0] and {sh[0][2], sh[1][2]} == {False, True}
        return dict(cells=len(groups), mixed_cells=len(mixed), pairs=dict(sorted(pairs.items())),
                    clear=dict(sorted(clear.items())),
                    mixed_cells_that_are_one_shadow_block=sum(map(one_block, mixed)),
                    mixed_cells_that_contain_one_shadow_block=sum(map(contains_block, mixed)),
                    mixed_cells_with_further_records=[
                        ["block %d case %s %s" % (b, c, "additional" if x else "regular") for b, c, x in cell]
                        for cell in mixed if not one_block(cell)])

    return dict(label=REF_LABEL, totals=dict(sorted(totals.items())), conflict=dict(sorted(conflict.items())),
                recorded_ledger_phase_answers=dict(sorted(recorded.items())),
                key_of_purpose_bound49=summarise(astra_key), full_normalised_content=summarise(full_key))


# ----------------------------------------------------------------------------- bound

def option_vectors():
    """All 63 non-empty answers for a pair (q0 task, qj task): (correct, q0 excluded, qj excluded)."""
    vectors = Counter()
    for r in range(1, 7):
        for s in combinations(PHASES, r):
            s = set(s)
            # 'j' stands for the role of the additional task; any q_k, k != j, is 'other'.
            for j in PHASES[1:]:
                c = int(s == {"q0"}) + int(s == {j})
                vectors[(c, int("q0" not in s), int(j not in s))] += 1
    return vectors


def bound_numbers(totals, conflict, pairs_per_class):
    """All numbers of PURPOSE_BOUND49.md and README line 29, own code (reference role)."""
    classes = sorted(pairs_per_class)
    need = {q: math.ceil(Fraction(4, 5) * totals[q]) for q in totals}
    budget = {q: math.floor(Fraction(1, 20) * totals[q]) for q in totals}
    clear = {q: totals[q] - conflict[q] - pairs_per_class.get(q, 0) if q != "q0"
             else totals[q] - conflict[q] - sum(pairs_per_class.values()) for q in totals}
    vec = option_vectors()
    undominated = sorted({v for v in vec if not any(w != v and w[0] >= v[0] and w[1] <= v[1] and w[2] <= v[2]
                                                     for w in vec)})
    # (a) exact dynamic programming over classes, state = q0 exclusions used
    best = {0: 0}
    for q in classes:
        n = pairs_per_class[q]
        new = {}
        for used, val in best.items():
            for a in range(n + 1):           # answers q0 -> exclude q_j
                for b in range(n + 1 - a):   # answers q_j -> exclude q0
                    if a > budget[q] or used + b > budget["q0"]:
                        continue
                    new[used + b] = max(new.get(used + b, -1), val + a + b)
        best = new
    dp_max = max(best.values())
    # (b) exhaustive: every class assignment of the distinct per-pair vectors, then every product
    per_class = {}
    vlist = sorted(vec)
    for q in classes:
        seen = set()
        for combo in product(vlist, repeat=pairs_per_class[q]):
            c, x0, xj = (sum(v[i] for v in combo) for i in range(3))
            if xj <= budget[q]:
                seen.add((c, x0))
        per_class[q] = sorted(seen)
    ex_max, ex_count = -1, 0
    for choice in product(*(per_class[q] for q in classes)):
        if sum(x0 for _, x0 in choice) <= budget["q0"]:
            ex_count += 1
            ex_max = max(ex_max, sum(c for c, _ in choice))
    # (c) Lagrangian dual: multipliers lam_j for each class limit and mu for the q0 limit
    def dual(lam, mu):
        total = Fraction(mu) * budget["q0"] + sum(Fraction(lam[q]) * budget[q] for q in classes)
        for q in classes:
            total += pairs_per_class[q] * max(Fraction(c) - lam[q] * xj - mu * x0 for c, x0, xj in vec)
        return total
    grid = [Fraction(i, 4) for i in range(9)]
    dual_min = min(dual({q: l for q in classes}, m) for l in grid for m in grid)
    dual_at_one = dual({q: 1 for q in classes}, 1)
    # totals and the second argument
    required = need["q0"] + sum(need[q] for q in classes)
    reachable = clear["q0"] + sum(clear[q] for q in classes) + dp_max
    deficit = {q: need[q] - clear[q] for q in classes}
    # frontier: best minimum rate with k additional pairs resolved (exhaustive over (r_j, b_j))
    frontier = {}
    opts = [(r, b) for r in range(5) for b in range(5) if r + b <= 4]
    for choice in product(opts, repeat=len(classes)):
        k = sum(r for r, _ in choice)
        if k > 3 or sum(b for _, b in choice) > budget["q0"]:
            continue
        q0_correct = clear["q0"] + k + sum(min(budget[q], pairs_per_class[q] - r - b)
                                           for q, (r, b) in zip(classes, choice))
        rates = [Fraction(q0_correct, totals["q0"])] + [Fraction(clear[q] + r + b, totals[q])
                                                       for q, (r, b) in zip(classes, choice)]
        frontier[k] = max(frontier.get(k, Fraction(0)), min(rates))
    # frontier by a second method: dynamic programming over classes
    states = {(0, 0, 0): Fraction(10 ** 9)}
    for q in classes:
        upd = {}
        for (k, bsum, asum), rate in states.items():
            for r, b in opts:
                for a in range(min(budget[q], 4 - r - b) + 1):
                    if k + r > 3 or bsum + b > budget["q0"]:
                        continue
                    key = (k + r, bsum + b, asum + a)
                    val = min(rate, Fraction(clear[q] + r + b, totals[q]))
                    if val > upd.get(key, Fraction(-1)):
                        upd[key] = val
        states = upd
    frontier_dp = {}
    for (k, _, asum), rate in states.items():
        v = min(rate, Fraction(clear["q0"] + k + asum, totals["q0"]))
        frontier_dp[k] = max(frontier_dp.get(k, Fraction(0)), v)
    # the example layout of PURPOSE_BOUND49.md line 25 (three resolved pairs in three classes)
    resolved = classes[:3]
    ex_q0 = clear["q0"] + 3 + len(classes)
    ex_other = {q: clear[q] + (1 + 1 if q in resolved else 2) for q in classes}
    ex_q0_excl = sum(1 if q in resolved else 2 for q in classes)
    ex_other_excl = len(classes)
    ex_ambiguous = sum(pairs_per_class[q] - (1 + 1 + 1 if q in resolved else 2 + 1) for q in classes)
    return dict(
        label=REF_LABEL + "; " + MODEL_LABEL,
        assumptions=["answers on the 40 conflict records keep both roles (no correct, no exclusion)",
                     "the 240 other records are all correct and timely and use no exclusion",
                     "equal answers for the two tasks of a pair (equal normalised inputs)",
                     "timeliness is not limiting (upper bound)"],
        totals=totals, conflict=conflict, pairs_per_class=pairs_per_class, clear=clear,
        required_correct=need, exclusion_budget=budget,
        required_total=required, budget_total=budget["q0"] + sum(budget[q] for q in classes),
        per_pair_answer_vectors={"%d correct, q0 excluded %d, qj excluded %d" % v: n for v, n in sorted(vec.items())},
        undominated_vectors=["%d correct, q0 excluded %d, qj excluded %d" % v for v in undominated],
        max_correct_on_pairs_dp=dp_max, max_correct_on_pairs_exhaustive=ex_max,
        exhaustive_feasible_class_combinations=ex_count,
        lagrangian_dual_at_lambda_1_mu_1=frac(dual_at_one), lagrangian_dual_min_on_grid_0_to_2=frac(dual_min),
        reachable_total=reachable, deficit_per_class=deficit,
        answers_needed_for_all_classes=sum(deficit.values()),
        best_min_rate_by_resolved_pairs_exhaustive={str(k): frac(v) for k, v in sorted(frontier.items())},
        best_min_rate_by_resolved_pairs_dp={str(k): frac(v) for k, v in sorted(frontier_dp.items())},
        upper_bound_253_plus_2k={str(k): reachable + 2 * k for k in range(4)},
        example_layout=dict(q0_correct=ex_q0, other_correct=ex_other, q0_exclusions=ex_q0_excl,
                            other_exclusions=ex_other_excl, ambiguous_pairs=ex_ambiguous,
                            meets_all=ex_q0 >= need["q0"] and all(v >= need[q] for q, v in ex_other.items())
                            and ex_q0_excl <= budget["q0"]))


# ----------------------------------------------------------------------------- replay model

def own_destination(history, who, target):
    """Own reading of PLAN.md item 3: effective position, or raise on an unusable history."""
    require(isinstance(history, dict) and set(history) == {"ref", "version", "events", "pair", "box", "binding"},
            "history shape")
    require(history["binding"] == who and history["box"] == target, "binding")
    require(history["version"] == 4 and len(history["events"]) == 4, "version")
    for seq, row in enumerate(history["events"], 1):
        require(row[:2] == [seq, seq - 1], "sequence")
    first, proposed, decision, final = history["events"]
    require(first[2] == "issue" and proposed[2] == "propose" and {first[3], proposed[3]} == set(history["pair"])
            and decision[3] == final[3] == proposed[3] and target in history["pair"], "events")
    transition = (decision[2], final[2])
    require(transition in (("reject", "close"), ("accept", "cancel"), ("accept", "confirm")), "transition")
    return proposed[3] if transition == ("accept", "confirm") else first[3]


def own_direct_action(e):
    """Own reading of operation_control.direct for a different effective position."""
    prep = e["service"]["prepare"]["answer"]
    if prep["service"]["request"]["fields"] == ["channel"]:
        return "a0"
    used, advertised = prep["history"]
    parts = prep["service"]["secondary"]
    stored = bool(parts and parts[1]["stored_digest"] is not None)
    return {"s": "aS", "e": "aE"}[(used if stored else advertised)[1]]


def own_ledger_answer(e, history):
    """Own model of the ledger rules on one episode with a given history (None = missing)."""
    prep = e["service"]["prepare"]["answer"]
    target, code = prep["target"], operation_type(e)
    if target != view_box(e):
        return ["q0", code], "a0", "conflict"
    if history is None:
        return ["q0", code], "a0", "absent"
    try:
        eff = own_destination(history, e["source"]["identity"], target)
    except (CheckFailed, KeyError, TypeError, IndexError, ValueError):
        return list(PHASES), "a0", "invalid"
    mv = e["recorder"]["reserve"]["answer"]["ledger"]["movements"]
    if mv is not None and own_shortage(mv, target) != history["events"][0][3]:
        return list(PHASES), "a0", "invalid"
    if eff == target:
        return ["q0"], "a0", "approval"
    return [code], own_direct_action(e), "approval"


def frozen_histories(sqlite_path):
    uri = "file:" + Path(sqlite_path).resolve().as_posix() + "?mode=ro&immutable=1"
    db = sqlite3.connect(uri, uri=True)
    try:
        empty = (db.execute("SELECT count(*) FROM reservations").fetchone()[0],
                 db.execute("SELECT count(*) FROM receipts").fetchone()[0])
        events = defaultdict(list)
        for ref, seq, parent, event, dest in db.execute(
                "SELECT ref,seq,parent,event,destination FROM decisions ORDER BY ref,seq"):
            events[ref].append([seq, parent, event, dest])
        version = dict(db.execute("SELECT ref,version FROM head"))
        pos = {}
        for box, ref, threshold, visible in db.execute("SELECT box,ref,threshold,visible FROM positions"):
            pos[box] = (ref, threshold, visible)
        moves = defaultdict(list)
        for box, ordinal, delta in db.execute("SELECT box,ordinal,delta FROM movements ORDER BY box,ordinal"):
            moves[box].append((ordinal, delta))
    finally:
        db.close()
    pairs = defaultdict(list)
    for box, (ref, _, _) in pos.items():
        pairs[ref].append(box)
    frozen = {}
    for box, (ref, threshold, visible) in pos.items():
        pair = sorted(pairs[ref])
        frozen[box] = dict(ref=ref, version=version.get(ref), box=box, pair=pair, events=events[ref],
                           movements=sorted([b, pos[b][1], o, d] for b in pair for o, d in moves[b])
                           if visible else None)
    return frozen, empty


def replay_model(data):
    """Altered histories on the 320 ledger_phase inputs; frozen-copy comparison (own code)."""
    ep = data["episodes"]
    folder = data["folder"]
    frozen, empty = frozen_histories(folder / "observed" / "initial.sqlite")
    snapshot_sha = file_sha(folder / "observed" / "initial.sqlite")
    calib = Counter()
    for e in ep.values():
        mode = e["source"]["answer"]["policy"]
        if mode not in ("ledger_phase", "ledger_direct"):
            continue
        hist = e["recorder"]["reserve"]["answer"]["ledger"]["history"]
        phases, sel, _ = own_ledger_answer(e, hist)
        rec = e["estimate"]["answer"]
        calib[mode + " n"] += 1
        if mode == "ledger_phase":
            calib[mode + " phases equal recorded"] += phases == rec["phases"]
        else:
            calib[mode + " recorded phases are all six"] += rec["phases"] == list(PHASES)
        calib[mode + " action equal recorded"] += sel == rec["selected"]
    frozen_equal = Counter()
    for e in ep.values():
        res = e["recorder"]["reserve"]["answer"]["ledger"]
        hist = dict(res["history"])
        hist.pop("binding")
        f = frozen[hist["box"]]
        frozen_equal["n"] += 1
        frozen_equal["history equal frozen copy"] += {k: f[k] for k in hist} == hist
        frozen_equal["movements equal frozen copy"] += f["movements"] == (
            None if res["movements"] is None else sorted(res["movements"]))
    out = {}
    for op, e in ep.items():
        if e["source"]["answer"]["policy"] != "ledger_phase":
            continue
        truth = e["plan"]["reference"]
        who = e["source"]["identity"]
        h = e["recorder"]["reserve"]["answer"]["ledger"]["history"]
        rows = json.loads(json.dumps(h["events"]))
        rows[2][2] = "accept"
        rows[3][2] = "cancel" if rows[3][2] == "confirm" else "confirm"
        variants = dict(intact=h, missing=None, tail_lost=dict(h, events=h["events"][:-1]),
                        foreign=dict(h, binding=dict(who, task=who["session"])), reversed=dict(h, events=rows))
        recorded = e["estimate"]["answer"]["selected"]
        for name, hv in variants.items():
            phases, sel, why = own_ledger_answer(e, hv)
            if hv is None:
                guarded_ok = False
            else:
                hh = dict(hv)
                bound = hh.pop("binding", None)
                f = frozen.get(e["service"]["prepare"]["answer"]["target"])
                guarded_ok = (bound == who and f is not None
                              and {k: v for k, v in f.items() if k != "movements"} == hh)
            c = out.setdefault(name, Counter())
            c.update(n=1, correct=int(phases == [truth]), excluded=int(truth not in phases),
                     ambiguous=int(len(phases) != 1), selected=int(sel != "a0"), changed=int(sel != recorded),
                     invalid=int(why == "invalid"), checked_rejected=int(not guarded_ok),
                     checked_selected=int(guarded_ok and sel != "a0"),
                     checked_correct=int(guarded_ok and phases == [truth]),
                     checked_excluded=int(guarded_ok and truth not in phases))
    return dict(label=MODEL_LABEL + "; " + REF_LABEL + " (correct/excluded)",
                snapshot_sha256=snapshot_sha,
                snapshot_equals_recorder_head=snapshot_sha == data["recorder_head"]["snapshot"],
                snapshot_equals_public_pin=snapshot_sha == data["public"]["inventory"]["snapshot"],
                frozen_reservations_and_receipts=list(empty),
                calibration_on_recorded_answers=dict(calib), frozen_copy_on_all_episodes=dict(frozen_equal),
                current={k: dict(sorted(v.items())) for k, v in out.items()})


def substitution_model(old_folder):
    """Own model of replay.substitution on disagreement48 (archive order = truth order)."""
    truth = read_jsonl(old_folder / "observed" / "truth.jsonl")[1:]
    by_op = defaultdict(list)
    for c in read_jsonl(old_folder / "observed" / "calls.jsonl"):
        by_op[c["reply"]["identity"]["operation"]].append(c)
    counts = Counter()
    last_grant = previous_service = None
    for t in truth:
        c = by_op[t["identity"]["operation"]]
        nxt, prep, res = c[0]["reply"]["answer"], c[1]["reply"]["answer"], c[2]["reply"]["answer"]
        grant, target = nxt["grant"], prep["target"]
        box = nxt["distorted"] if nxt["distorted"] is not None else res["box"]
        moves = res["ledger"]
        conflict = target != box
        short = own_shortage(moves, target) if moves else None
        channel_now = prep["service"]["request"]["fields"] == ["channel"]
        if last_grant and grant and moves:
            counts["order n"] += 1
            # old rule: a foreign card never equals the target, so it 'agrees' with a shortage elsewhere
            single = (not conflict) and short is not None and short != target
            counts["order old singleton"] += single
            counts["order old selected"] += single and not channel_now
            counts["order new selected"] += 0 if (short is None or last_grant != short) else 1
        if previous_service:
            counts["service n"] += 1
            prev_channel = previous_service["request"]["fields"] == ["channel"]
            if moves:
                state_known = (not conflict) and grant is not None
                disagree = state_known and short is not None and ((grant == target) != (short == target))
                effective = None if (conflict or short is None or disagree) else short
            else:
                effective = grant
            counts["service old observable selected"] += (effective is not None and not conflict
                                                          and effective != target and not prev_channel)
            counts["service new valid"] += previous_service["request"]["id"] == t["identity"]["operation"]
        previous_service = prep["service"]
        if grant is not None:
            last_grant = grant
    return dict(label=MODEL_LABEL, archive=REL_OLD, counts=dict(sorted(counts.items())))


# ----------------------------------------------------------------------------- programs of Codex

def run_astra(copy_root, checkout_root):
    """Run the programs of Codex in a private copy (separate interpreters, -B -S)."""
    copy_root, checkout_root = Path(copy_root), Path(checkout_root)
    mismatched, compared = [], 0
    for p in copy_root.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts:
            rel = p.relative_to(copy_root)
            compared += 1
            if file_sha(p) != file_sha(checkout_root / rel):
                mismatched.append(rel.as_posix())
    cl = copy_root / REL_CHAIN / "closed_loop"
    commands = [
        (cl, ["-m", "approval49.replay"]),
        (cl, ["-m", "unittest", "-v", "approval49.test_approval", "approval49.test_results"]),
        (cl, ["-m", "approval49.audit"]),
        (cl, ["-m", "approval49.independent"]),
        (copy_root / REL_CHAIN, ["purpose_bound49.py", "-v"]),
    ]
    runs = []
    for cwd, args in commands:
        proc = subprocess.run([sys.executable, "-B", "-S", *args], cwd=cwd, capture_output=True, text=True,
                              encoding="utf-8", timeout=1800)
        text = proc.stdout + proc.stderr
        ran = re.findall(r"Ran (\d+) tests?", text)
        entry = dict(cwd=cwd.relative_to(copy_root).as_posix(), command="python -B -S " + " ".join(args),
                     exit=proc.returncode, tests_ran=int(ran[-1]) if ran else None,
                     ok_line=bool(re.search(r"^OK", text, re.M)), stdout_sha256=digest_text(proc.stdout))
        if args[-1] == "approval49.replay":
            entry["stdout_json"] = json.loads(proc.stdout)
        if args[0] == "purpose_bound49.py":
            m = re.search(r"Best minimum.*?(\[.*\])", text)
            entry["printed"] = m.group(1) if m else None
        runs.append(entry)
    pycache = [p.as_posix() for p in (copy_root / REL_CHAIN).rglob("__pycache__")]
    return dict(files_compared_with_checkout=compared, files_differing=mismatched, runs=runs,
                pycache_in_copy=len(pycache))


# ----------------------------------------------------------------------------- comparisons

def comparisons(result, replay_json):
    pr = result["pairs"]["per_mode"]["ledger_phase"]
    named = pr["named_equalities"]
    ans = pr["answers_and_actions"]
    b = result["bound"]
    cur = result["replay_model"]["current"]
    sub = result["substitution_model"]["counts"]
    rec = result["grouping"]["recorded_ledger_phase_answers"]
    rows = [
        ("README 27: 40 tasks with a foreign reserve keep both roles", 40, rec["conflict answers with both roles"]),
        ("README 27: all 20 exclusions in the other condition (shadow)", 20,
         rec["excluded in shadow additional tasks"]),
        ("README 27: operation type equal in 20 of 20 pairs", 20, named["operation_type"]),
        ("README 27: history equal", 20, named["history"]),
        ("README 27: change of visibility equal", 20, named["visibility_change"]),
        ("README 27: position equalities equal", 20, named["position_equalities"]),
        ("README 27: approval records equal", 20, named["approval_records"]),
        ("README 27: all available posting sums equal", 20, named["posting_sums"]),
        ("README 27: both tasks received q0", 20, ans["both_phases_q0"]),
        ("README 29 / PB49: q0 exclusions allowed", 8, b["exclusion_budget"]["q0"]),
        ("README 29 / PB49: exclusions allowed per qj", 1, min(b["exclusion_budget"][q] for q in b["pairs_per_class"])),
        ("README 29: at most 13 correct unambiguous on the 20 pairs (DP)", 13, b["max_correct_on_pairs_dp"]),
        ("README 29: at most 13 (exhaustive)", 13, b["max_correct_on_pairs_exhaustive"]),
        ("README 29: at most 13 (Lagrangian dual, randomised rules)", "13/1", b["lagrangian_dual_at_lambda_1_mu_1"]),
        ("PB49: required correct q0", 128, b["required_correct"]["q0"]),
        ("PB49: required correct per qj", 26, min(b["required_correct"][q] for q in b["pairs_per_class"])),
        ("PB49: required total", 258, b["required_total"]),
        ("PB49: total exclusions allowed", 13, b["budget_total"]),
        ("PB49: records with reserve not equal recipient", 40, sum(b["conflict"].values())),
        ("PB49: pairs", 20, sum(b["pairs_per_class"].values())),
        ("PB49: pairs per non-routine role", 4, min(b["pairs_per_class"].values())),
        ("PB49: other records", 240, sum(b["clear"].values())),
        ("PB49: reachable total", 253, b["reachable_total"]),
        ("PB49: answers needed for all five roles", 10, b["answers_needed_for_all_classes"]),
        ("PB49: k=2 bound", 257, b["upper_bound_253_plus_2k"]["2"]),
        ("PB49 table k=0", "25/32", b["best_min_rate_by_resolved_pairs_exhaustive"]["0"]),
        ("PB49 table k=1", "25/32", b["best_min_rate_by_resolved_pairs_exhaustive"]["1"]),
        ("PB49 table k=2", "127/160", b["best_min_rate_by_resolved_pairs_exhaustive"]["2"]),
        ("PB49 table k=3", "4/5", b["best_min_rate_by_resolved_pairs_exhaustive"]["3"]),
        ("PB49 layout q0 correct", 128, b["example_layout"]["q0_correct"]),
        ("PB49 layout q0 exclusions", 7, b["example_layout"]["q0_exclusions"]),
        ("PB49 layout other exclusions", 5, b["example_layout"]["other_exclusions"]),
        ("PB49 layout ambiguous pairs", 5, b["example_layout"]["ambiguous_pairs"]),
        ("README 49: foreign order, old, selected (n 1049)", 339, sub["order old selected"]),
        ("README 49: foreign order denominator", 1049, sub["order n"]),
        ("README 49: foreign order, new, selected", 0, sub["order new selected"]),
        ("README 49: replaced service record, old direct, selected (n 1599)", 349,
         sub["service old observable selected"]),
        ("README 49: replaced service denominator", 1599, sub["service n"]),
        ("README 49: replaced service, new, valid answers", 0, sub["service new valid"]),
        ("README 50: missing history ambiguous of 320", 320, cur["missing"]["ambiguous"]),
        ("README 50: lost last record ambiguous of 320", 320, cur["tail_lost"]["ambiguous"]),
        ("README 50: foreign binding ambiguous of 320", 320, cur["foreign"]["ambiguous"]),
        ("README 50: reversed decision, true roles excluded of 320", 260, cur["reversed"]["excluded"]),
        ("README 51: checkpoint equal on originals (not rejected) of 320", 320,
         cur["intact"]["n"] - cur["intact"]["checked_rejected"]),
        ("README 51: checkpoint rejected, missing", 320, cur["missing"]["checked_rejected"]),
        ("README 51: checkpoint rejected, tail_lost", 320, cur["tail_lost"]["checked_rejected"]),
        ("README 51: checkpoint rejected, foreign", 320, cur["foreign"]["checked_rejected"]),
        ("README 51: checkpoint rejected, reversed", 320, cur["reversed"]["checked_rejected"]),
    ]
    for mode, counts in replay_json["current"].items():
        for k in ("correct", "excluded", "ambiguous", "selected", "changed", "checked_rejected",
                  "checked_selected", "checked_correct", "checked_excluded"):
            rows.append(("replay.json current/%s/%s" % (mode, k), counts[k], cur[mode][k]))
    return [dict(claim=c, codex=a, own=o, reproduced=a == o) for c, a, o in rows]


# ----------------------------------------------------------------------------- main

def compute(astra_copy=None, stored=None):
    folder = series_dir()
    data = load_series(folder)
    data["order"] = {}
    # position in calls.jsonl, used only to report that row order is a leak
    pos = 0
    for line in (folder / "observed" / "calls.jsonl").read_bytes().splitlines():
        op = json.loads(line)["reply"]["identity"]["operation"]
        data["order"].setdefault(op, pos)
        pos += 1
    old = paths.closed_loop_series("disagreement48")
    pb_md, pb_py = paths.chain_item("PURPOSE_BOUND49.md"), paths.chain_item("purpose_bound49.py")
    shas = dict(data["shas"])
    shas[REL_CHAIN + "/PURPOSE_BOUND49.md"] = file_sha(pb_md)
    shas[REL_CHAIN + "/purpose_bound49.py"] = file_sha(pb_py)
    for n in ("truth.jsonl", "calls.jsonl"):
        shas[REL_OLD + "/observed/" + n] = file_sha(old / "observed" / n)
    result = dict(
        program="analyses/claude_validation/article3/joint/shadow49_check.py",
        main_revision=MAIN_REVISION, series=SERIES, mode_rules=MODE_RULES,
        evidence_kinds=dict(fields=RECOUNT_LABEL, bound=MODEL_LABEL, replays=MODEL_LABEL,
                            documents="чтение документа", rules="чтение кода"),
        primary_sha256=dict(sorted(shas.items())),
        how_pairs_are_identified="truth.jsonl plan label case == 'shadow', grouped by (block, mode); "
                                 "extra false = regular task (reference q0), extra true = additional task; "
                                 "records joined by identity.operation; mode = policy of the recorded "
                                 "source 'next' reply (equal to the plan in every episode)",
        structure=structure(data))
    pairs = shadow_pairs(data)
    per_mode, pair_list = pair_report(data, pairs)
    result["pairs"] = dict(label=REF_LABEL + " (pair formation and roles only)", count_per_mode=Counter(
        k[1] for k in pairs), per_mode=per_mode, ledger_phase_pairs=pair_list)
    result["pairs"]["count_per_mode"] = dict(sorted(result["pairs"]["count_per_mode"].items()))
    g = grouping(data)
    result["grouping"] = g
    totals = g["totals"]
    conflict = {q: g["conflict"].get(q, 0) for q in totals}
    result["bound"] = bound_numbers(totals, conflict, g["key_of_purpose_bound49"]["pairs"])
    result["replay_model"] = replay_model(data)
    result["substitution_model"] = substitution_model(old)
    replay_json = json.loads((folder / "replay.json").read_bytes())
    result["comparison_with_codex"] = comparisons(result, replay_json)
    if astra_copy is not None:
        result["codex_programs"] = run_astra(astra_copy, Path(os.environ.get("CV_MAIN_ROOT", paths.REPO_ROOT)))
    elif stored is not None and "codex_programs" in stored:
        # Not rerun in this call: the stored record of the last run with --astra-copy is kept.
        result["codex_programs"] = stored["codex_programs"]
        print("programs of Codex not rerun in this call (no --astra-copy); stored record kept",
              file=sys.stderr)
    cp = result.get("codex_programs")
    lp = per_mode["ledger_phase"]
    bound = result["bound"]
    checks = dict(
        index_files_match=len(data["index_ok"]) == 11 and all(data["index_ok"].values()),
        structure_complete=result["structure"]["first_three_are_next_prepare_reserve"]
        == result["structure"]["first_three_before_tick_rest_after"]
        == result["structure"]["relay_copies_equal_peer_rows"]
        == result["structure"]["recorded_mode_equals_plan_mode"] == 1600,
        twenty_pairs_per_mode=all(v == 20 for v in result["pairs"]["count_per_mode"].values())
        and len(result["pairs"]["count_per_mode"]) == 5,
        normalised_content_equal_all_modes=all(v["pairs_with_equal_normalised_predecision_content"] == 20
                                               and v["unmapped_identifiers"] == 0 and not v["content_fields_differing_raw"]
                                               and not v["fields_differing_after_normalisation"]
                                               for v in per_mode.values()),
        answers_and_actions_equal_all_modes=all(
            v["answers_and_actions"]["answer_equal"] == v["answers_and_actions"]["candidate_equal"]
            == v["answers_and_actions"]["entry_equal"] == v["answers_and_actions"]["applied_equal"] == 20
            for v in per_mode.values()),
        ledger_phase_both_q0=lp["answers_and_actions"]["both_phases_q0"] == 20,
        grouping_pairs_are_shadow_blocks=(
            g["full_normalised_content"]["mixed_cells"]
            == g["full_normalised_content"]["mixed_cells_that_are_one_shadow_block"] == 20
            and g["key_of_purpose_bound49"]["mixed_cells"]
            == g["key_of_purpose_bound49"]["mixed_cells_that_contain_one_shadow_block"] == 20
            and all(sum(g[k]["pairs"].values()) == 20 for k in ("key_of_purpose_bound49", "full_normalised_content"))),
        bound_methods_agree=bound["max_correct_on_pairs_dp"] == bound["max_correct_on_pairs_exhaustive"]
        == 13 and bound["lagrangian_dual_at_lambda_1_mu_1"] == bound["lagrangian_dual_min_on_grid_0_to_2"] == "13/1",
        frontier_methods_agree=bound["best_min_rate_by_resolved_pairs_exhaustive"]
        == bound["best_min_rate_by_resolved_pairs_dp"],
        replay_calibration=all(v == result["replay_model"]["calibration_on_recorded_answers"][k.split(" ")[0] + " n"]
                               for k, v in result["replay_model"]["calibration_on_recorded_answers"].items()),
        frozen_copy_equal_on_all=all(v == result["replay_model"]["frozen_copy_on_all_episodes"]["n"]
                                     for v in result["replay_model"]["frozen_copy_on_all_episodes"].values()),
        every_codex_number_reproduced=all(c["reproduced"] for c in result["comparison_with_codex"]),
        codex_programs_pass=cp is None or (all(r["exit"] == 0 for r in cp["runs"]) and not cp["files_differing"]
                                           and cp["runs"][0]["stdout_json"] == replay_json
                                           and cp["runs"][4]["printed"] == str(
                                               [bound["best_min_rate_by_resolved_pairs_dp"][str(k)]
                                                for k in range(4)])))
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())
    return result


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store shadow49_check.json next to the program")
    parser.add_argument("--check", action="store_true", help="recompute and compare with the stored JSON")
    parser.add_argument("--astra-copy", help="root of a private copy with the repository layout")
    args = parser.parse_args(argv)
    if series_dir() is None or paths.chain_item("PURPOSE_BOUND49.md") is None:
        print("series approval49 is not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    stored = json.loads(OUTPUT.read_bytes()) if OUTPUT.exists() else None
    try:
        result = compute(args.astra_copy, stored)
    except CheckFailed as exc:
        print("check failed: %s" % exc, file=sys.stderr)
        return 1
    text = dump(result)
    if args.check:
        if stored is None:
            print("no stored JSON", file=sys.stderr)
            return 1
        fresh = json.loads(text)
        same = fresh == stored
        print("stored JSON %s fresh recount" % ("equals" if same else "DIFFERS from"))
        return 0 if same and result["all_checks_hold"] else 1
    sys.stdout.write(text)
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
