"""Joint check of message 06 of Codex: series closed_loop/obligation36/watch (article 3).

Evidence kind: recount of old journals.  Proposals of a policy evaluated on the archived
answers are a calculation model on that recount.  No defensive action was executed in this
series: a proposal is neither an executed action nor an outcome, and a changed proposal
is not a prevented outcome.

The program only reads.  It does five things.

1. Reads the primary records of both nodes with its own code (schedule.json,
   issued.jsonl, reference.jsonl, received.jsonl, result.sqlite) and derives for each of
   the 2 400 operations per node: the answer usable at the consumer, the age of the
   answer and the reference role at the first and at the second record.
2. Asks the audit of Codex (verify.load) for the same rows in a SEPARATE interpreter and
   compares them operation by operation, by the full key and not by position alone.
3. Asks choice.pick of Codex in a SEPARATE interpreter for the proposals of the four
   policies on the seven conditional histories, and reruns his compare.py unchanged.
4. Rebuilds every line of compare.py from (1) and (3), then applies the declared rule of
   this branch for a set of admissible phases (common/phase_set_policy.py: rule D,
   variant B, reference substitution R) to the same single-phase proposals.
5. Separates "the role changed after a correct answer" (staleness) from "the answer was
   already wrong at the first record" and prints the paired example of the message.

The schedule (condition and observation mode of a session) and the reference roles are
used only to stratify counts after the fact.  They are never an input of a proposal that
is called a controller decision; every calculation with a reference role is marked
"reference role, not available to a controller".

Usage (from this directory; the series is searched by common/paths.py, set CV_MAIN_ROOT
to a checkout of main while this branch is behind it):
    python -B obligation36_check.py            # print a summary
    python -B obligation36_check.py --write    # also write obligation36_check.json
Exit status: 0 if every consistency check holds, 1 otherwise, 2 if the series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV_ROOT = HERE.parents[1]
if str(CV_ROOT) not in sys.path:
    sys.path.insert(0, str(CV_ROOT))

from common import paths  # noqa: E402
from common import phase_set_policy as P  # noqa: E402

SERIES = "obligation36"
SUBSERIES = "watch"
NODES = {"observed": "INTERNAL", "observed_mtd": "MTD-CONTROLLER"}
AGE_NS = 250_000_000                 # the consumer's deadline, strictly less (PLAN.md)
VARIANTS = ("agreed", "event", "size", "both")
MAIN_VARIANT = "both"                # "the main variant" of README.md and of message 06
POLICIES = ("PI_phase", "PI_obs", "Pstate", "Prule")
PHASE_POLICIES = ("PI_phase", "Pstate")
RULES = ("codex_pick", "rule_d", "variant_b")
CLASSES = ("same", "extra", "missed", "different", "late")
SEEDS = list(range(10))
EXAMPLE = dict(node="observed", session=26, version=2, tasks=(1, 2))
OUTPUT = HERE / "obligation36_check.json"

EVIDENCE_RECOUNT = "пересчёт старых журналов"
EVIDENCE_MODEL = "расчётная модель на пересчёте старых журналов"
REFERENCE_NOTE = "расчёт с эталонной ролью, контроллеру недоступно"

# Scripts executed in a separate interpreter; nothing of Codex is imported here.
POLICY_SCRIPT = """
import json,sys
from choice import FACTS,pick
req=json.load(sys.stdin)
rows=[]
for name in req['policies']:
    for h in FACTS:
        for v in req['inputs']:
            rows.append([name,h,v,pick(name,v,h,0),sorted({pick(name,v,h,s) for s in req['seeds']})])
print(json.dumps(dict(histories=list(FACTS),rows=rows)))
"""
ROWS_SCRIPT = """
import json,sys
from verify import load
print(json.dumps([dict(key=r['key'],labels=r['labels'],answers=r['answers'],age=r['age'],
                       issue=r['issue'],mode=r['mode'],scenario=r['scenario'])
                  for r in load(sys.argv[1])]))
"""


class CheckFailed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def series_dir() -> Path | None:
    root = paths.closed_loop_series(SERIES)
    if root is None or not (root / SUBSERIES / "compare.py").is_file():
        return None
    return root / SUBSERIES


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def run_separately(args, cwd: Path, stdin: bytes | None = None) -> bytes:
    """Run Codex's code in its own interpreter, exactly with -X utf8 -B -S."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-S", *args], cwd=str(cwd),
                          input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if done.returncode != 0:
        raise CheckFailed("separate interpreter failed: " + done.stderr.decode("utf-8", "replace")[-400:])
    return done.stdout


# ---------------------------------------------------------------- policy proposals

def policy_inputs():
    singles = [[p] for p in P.PHASES]
    pairs = [[P.REGULAR, p] for p in P.PHASES if p != P.REGULAR]
    return singles + pairs + [list(P.PHASES)]


def policy_table(closed_loop: Path) -> dict:
    """Proposals of choice.pick: {(policy, history): {tuple(set): action}} and seed check."""
    request = dict(policies=list(POLICIES), inputs=policy_inputs(), seeds=SEEDS)
    out = json.loads(run_separately(["-c", POLICY_SCRIPT], closed_loop, json.dumps(request).encode()))
    actions, stable = {}, {p: True for p in POLICIES}
    for policy, history, states, action, over_seeds in out["rows"]:
        actions.setdefault((policy, history), {})[tuple(states)] = action
        if over_seeds != [action]:
            stable[policy] = False
    histories = out["histories"]
    require(len(actions) == len(POLICIES) * len(histories) and
            all(len(a) == len(policy_inputs()) for a in actions.values()), "policy table shape")
    return dict(histories=histories, actions=actions, seed_independent=stable)


def single_phase(table: dict, policy: str, history: str) -> dict:
    return {q: table["actions"][policy, history][(q,)] for q in P.PHASES}


def propose(rule: str, table: dict, policy: str, history: str, phases) -> str:
    """One proposal for a timely set of admissible phases."""
    if rule == "codex_pick":
        return table["actions"][policy, history][tuple(sorted(phases))]
    single = single_phase(table, policy, history)
    if rule == "rule_d":
        return P.rule_d(sorted(phases), single)[0]
    if rule == "variant_b":
        return P.rule_b(sorted(phases), single)[0]
    raise ValueError(rule)


# ---------------------------------------------------------------- primary records

def read_node(folder: Path) -> dict:
    """Own reading of one node.  Returns rows in journal order and integrity counts."""
    index = json.loads((folder / "index.json").read_bytes())
    matching = sum(sha256((folder / name).read_bytes()) == value for name, value in index.items())
    schedule = json.loads((folder / "schedule.json").read_bytes())
    logs = {name: [json.loads(line) for line in (folder / (name + ".jsonl")).read_bytes().splitlines()]
            for name in ("issued", "reference", "received")}
    uri = (folder / "result.sqlite").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        orders = {k: json.loads(doc) for k, doc in db.execute("SELECT id,doc FROM orders")}
        offers = {t: (tx, op) for t, tx, op in db.execute("SELECT ticket,tx,op FROM offers")}
        products = {(tx, step): (cell, ticket, stamp)
                    for tx, step, cell, ticket, stamp in
                    db.execute("SELECT tx,step,cell,ticket,stamp FROM product")}
    require(len(schedule) == len(logs["issued"]) == len(logs["reference"]) == len(logs["received"]),
            "journals of different length")
    rows = []
    for s, spec in enumerate(schedule):
        frames, refs, acks = (logs[n][s] for n in ("issued", "reference", "received"))
        require(len(frames) == len(refs) == len(acks) == 2, "two versions per session")
        for v, (frame, ref, ack) in enumerate(zip(frames, refs, acks)):
            begin = frame["begin"]
            timely = begin < frame["tick"] <= frame["issued"] <= ack["applied"] < begin + AGE_NS
            for i, row in enumerate(frame["rows"]):
                key = row["key"]
                tx = key[3]
                owner = orders[tx]
                ticket = row["service"]["ticket"]
                require(owner["key"] == key and frame["bindings"][i] == dict(key=key)
                        and offers[ticket][0] == tx, "binding of an operation")
                op = offers[ticket][1]
                cells, stamps = [], []
                for step in (0, 1):
                    cell, used, stamp = products[tx, step]
                    require(used == ticket, "product ticket")
                    cells.append(cell)
                    stamps.append(stamp)
                labels = [P.REGULAR if c == owner["cell"] else "q" + str(op) for c in cells]
                first, final = ref["reports"][i], ref["final"][i]
                require(first["key"] == key and final["key"] == key, "write receipts")
                answers = (frame["answers"][i] if timely else {m: list(P.PHASES) for m in VARIANTS})
                rows.append(dict(
                    session=s + 1, version=v + 1, task=i + 1, key=key, op=op,
                    mode=spec[2], scenario=spec[3],          # plan fields, stratification only
                    labels=labels, answers=answers, timely=timely,
                    age=ack["applied"] - begin, issue=frame["issued"] - begin,
                    owner_cell=owner["cell"], cells=cells,
                    times=dict(order_received=row["order"]["received"] - begin,
                               service_seen=row["service"]["seen"] - begin,
                               first_write=first["written"] - begin,
                               witness_seen=row["witness"]["seen"] - begin,
                               observation_cut=frame["tick"] - begin,
                               issued=frame["issued"] - begin,
                               received=ack["received"] - begin,
                               checked=ack["checked"] - begin,
                               applied=ack["applied"] - begin,
                               final_write=final["written"] - begin,
                               first_readback=stamps[0] - begin,
                               final_readback=stamps[1] - begin)))
    return dict(rows=rows, sessions=len(schedule), index_sha256=sha256((folder / "index.json").read_bytes()),
                files_checked=len(index), files_matching=matching)


def codex_rows(watch: Path, node: str) -> list:
    return json.loads(run_separately(["-c", ROWS_SCRIPT, node], watch))


def agreement(mine: list, his: list) -> dict:
    """Compare by full key.  Position is used only to walk the two lists."""
    by_key = {tuple(r["key"]): r for r in his}
    require(len(by_key) == len(his) == len(mine), "row sets differ")
    equal = 0
    for r in mine:
        other = by_key[tuple(r["key"])]
        equal += all(r[f] == other[f] for f in ("labels", "answers", "age", "issue", "mode", "scenario"))
    return dict(operations=len(mine), equal=equal)


# ---------------------------------------------------------------- tallies

def tally(rows, table, rule, policy, history, variant, step) -> list:
    counts = Counter()
    single = single_phase(table, policy, history)
    for r in rows:
        if r["age"] >= AGE_NS:
            counts["late"] += 1
            continue
        by_reference = P.rule_r(r["labels"][step], single)[0]
        counts[P.classify(propose(rule, table, policy, history, r["answers"][variant]), by_reference)] += 1
    return [counts[c] for c in CLASSES]


def all_tallies(rows, table) -> dict:
    out = {}
    for rule in RULES:
        for policy in (POLICIES if rule == "codex_pick" else PHASE_POLICIES):
            for history in table["histories"]:
                for variant in VARIANTS:
                    for step in (0, 1):
                        out[rule, policy, history, variant, step] = tally(
                            rows, table, rule, policy, history, variant, step)
    return out


def rerun_compare(watch: Path) -> dict:
    raw = run_separately(["compare.py"], watch).replace(b"\r\n", b"\n")
    lines = {}
    for line in raw.decode().splitlines():
        node, policy, history, variant, step, *counts = line.split()
        lines[node, policy, history, variant, int(step)] = [int(c) for c in counts]
    return dict(lines=lines, stdout_sha256_lf=sha256(raw), line_count=len(raw.splitlines()))


def rule_difference(rows, table, rule) -> dict:
    """How many timely proposals of a rule differ from choice.pick on the same set."""
    out = {}
    for policy in PHASE_POLICIES:
        differing = total = 0
        for history in table["histories"]:
            for variant in VARIANTS:
                for r in rows:
                    if r["age"] >= AGE_NS:
                        continue
                    total += 1
                    differing += (propose(rule, table, policy, history, r["answers"][variant])
                                  != propose("codex_pick", table, policy, history, r["answers"][variant]))
        out[policy] = dict(different=differing, timely_operation_history_variant=total)
    return out


# ---------------------------------------------------------------- staleness

def set_shape(answer) -> str:
    """Shape of an answer set; it decides whether rule D and choice.pick can differ at all."""
    if set(answer) == set(P.PHASES):
        return "all_six_roles"
    if len(answer) == 1:
        return "regular_alone" if answer == [P.REGULAR] else "one_other_role_alone"
    if len(answer) == 2 and P.REGULAR in answer:
        return "regular_and_one_other_role"
    return "several_roles_without_regular" if P.REGULAR not in answer else "regular_and_several_roles"


SHAPES = ("regular_alone", "one_other_role_alone", "regular_and_one_other_role", "all_six_roles",
          "several_roles_without_regular", "regular_and_several_roles")


def set_shapes(rows, variants) -> dict:
    out = {}
    for variant in variants:
        counts = Counter(set_shape(r["answers"][variant]) for r in rows)
        out[variant] = {shape: counts[shape] for shape in SHAPES}
    return out


def answer_status(answer, label, timely) -> str:
    if not timely:
        return "late"
    if label not in answer:
        return "excluded"
    return "correct" if answer == [label] else "ambiguous"


def staleness(rows, table) -> dict:
    changed = [r for r in rows if r["labels"][0] != r["labels"][1]]
    out = dict(
        operations=len(rows),
        role_changed=len(changed),
        role_unchanged=len(rows) - len(changed),
        regular_to_other=sum(r["labels"][0] == P.REGULAR for r in changed),
        other_to_regular=sum(r["labels"][1] == P.REGULAR for r in changed),
        role_changed_by_condition=dict(sorted(Counter(r["mode"] for r in changed).items())),
        operations_by_condition=dict(sorted(Counter(r["mode"] for r in rows).items())),
        final_write_after_use=sum(r["times"]["final_write"] >= r["times"]["applied"] for r in rows),
        role_changed_final_write_after_use=sum(
            r["times"]["final_write"] >= r["times"]["applied"] for r in changed),
        gap_use_to_final_write_ns=[min(r["times"]["final_write"] - r["times"]["applied"] for r in changed),
                                   max(r["times"]["final_write"] - r["times"]["applied"] for r in changed)],
        # The age limit cannot notice the change: the second write still falls inside the deadline.
        role_changed_timely=sum(r["timely"] for r in changed),
        role_changed_timely_second_write_before_deadline=sum(
            r["timely"] and r["times"]["final_write"] < AGE_NS for r in changed),
        late=sum(r["age"] >= AGE_NS for r in rows),
        variants={}, proposals={})
    for variant in VARIANTS:
        first = Counter(answer_status(r["answers"][variant], r["labels"][0], r["timely"]) for r in rows)
        second = Counter(answer_status(r["answers"][variant], r["labels"][1], r["timely"]) for r in rows)
        cross = Counter((answer_status(r["answers"][variant], r["labels"][0], r["timely"]),
                         "changed" if r["labels"][0] != r["labels"][1] else "unchanged") for r in rows)
        out["variants"][variant] = dict(
            first_record={k: first[k] for k in ("correct", "excluded", "ambiguous", "late")},
            second_record={k: second[k] for k in ("correct", "excluded", "ambiguous", "late")},
            first_record_by_role_change={a + "_" + b: cross[a, b]
                                         for a in ("correct", "excluded", "ambiguous", "late")
                                         for b in ("changed", "unchanged")},
            correct_when_issued_then_stale=cross["correct", "changed"],
            wrong_at_first_record=first["excluded"])
    # Proposal level, main variant: class at the first record -> class at the second record.
    for policy in PHASE_POLICIES:
        for history in ("both", "none"):
            single = single_phase(table, policy, history)
            for rule in RULES:
                moves = Counter()
                for r in rows:
                    if r["age"] >= AGE_NS:
                        moves["late->late"] += 1
                        continue
                    proposed = propose(rule, table, policy, history, r["answers"][MAIN_VARIANT])
                    a, b = (P.classify(proposed, P.rule_r(r["labels"][step], single)[0]) for step in (0, 1))
                    moves[a + "->" + b] += 1
                out["proposals"]["|".join((policy, history, rule))] = dict(sorted(moves.items()))
    return out


# ---------------------------------------------------------------- the paired example

def example(rows, table) -> dict:
    picked = [r for r in rows if r["session"] == EXAMPLE["session"] and r["version"] == EXAMPLE["version"]
              and r["task"] in EXAMPLE["tasks"]]
    require(len(picked) == 2, "example rows")
    a, b = picked
    out = dict(node=NODES[EXAMPLE["node"]], session=EXAMPLE["session"], version=EXAMPLE["version"],
               same_session_and_packet=a["key"][:2] == b["key"][:2] and a["key"][2] != b["key"][2],
               condition_from_schedule=a["mode"], observation_mode_from_schedule=a["scenario"],
               tasks=[])
    for r in picked:
        first, final = r["labels"]
        inputs = [
            ("issued_answer", r["answers"][MAIN_VARIANT], True),
            ("two_roles", sorted({P.REGULAR, final}), True),
            ("reference_first_record", [first], False),
            ("reference_second_record", [final], False),
        ]
        proposals = {}
        for name, phases, available in inputs:
            cell = dict(phases=phases, available_to_controller_at_first_issue=available and name == "issued_answer",
                        note=("" if name == "issued_answer" else
                              "conditional input, not what was issued" if available else REFERENCE_NOTE))
            for policy in PHASE_POLICIES:
                for history in table["histories"]:
                    cell["|".join((policy, history))] = {
                        rule: propose(rule, table, policy, history, phases) for rule in RULES}
            proposals[name] = cell
        out["tasks"].append(dict(
            task=r["task"], key=r["key"], operation_kind=r["op"],
            answers_at_consumer=r["answers"], age_ns=r["age"], issue_ns=r["issue"], timely=r["timely"],
            assigned_cell=r["owner_cell"], first_write_cell=r["cells"][0], second_write_cell=r["cells"][1],
            first_write_in_assigned_cell=r["cells"][0] == r["owner_cell"],
            second_write_in_assigned_cell=r["cells"][1] == r["owner_cell"],
            reference_first_record=first, reference_second_record=final,
            times_ns_from_begin=r["times"],
            second_write_after_use_ns=r["times"]["final_write"] - r["times"]["applied"],
            proposals=proposals))
    return out


# ---------------------------------------------------------------- message 06

def message_numbers(tallies: dict, examples: dict) -> list:
    def cell(node, variant, step):
        return tallies[node]["codex_pick", "PI_phase", "both", variant, step]
    i0, i1 = cell("observed", MAIN_VARIANT, 0), cell("observed", MAIN_VARIANT, 1)
    m1 = cell("observed_mtd", MAIN_VARIANT, 1)
    t1, t2 = examples["tasks"]

    def both(policy_history, name):
        return [t["proposals"][name][policy_history]["codex_pick"] for t in (t1, t2)]
    claims = [
        ("INTERNAL, first record: equal proposals", [2034, 2400], [i0[0], sum(i0)]),
        ("INTERNAL, second record: equal proposals", [1806, 2400], [i1[0], sum(i1)]),
        ("INTERNAL, extra proposals first -> second", [0, 114], [i0[1], i1[1]]),
        ("INTERNAL, misses first -> second", [366, 480], [i0[2], i1[2]]),
        ("MTD-CONTROLLER, equal to the final role among timely", [1759, 2352], [m1[0], sum(m1) - m1[4]]),
        ("MTD-CONTROLLER, late answers", [48], [m1[4]]),
        ("example: age of both answers, ns", [10946711, 10946711], [t1["age_ns"], t2["age_ns"]]),
        ("example: issued answers", [["q0"], ["q0"]],
         [t1["answers_at_consumer"][MAIN_VARIANT], t2["answers_at_consumer"][MAIN_VARIANT]]),
        ("example: reference at the first record", ["q0", "q0"],
         [t1["reference_first_record"], t2["reference_first_record"]]),
        ("example: reference at the second record", ["q5", "q3"],
         [t1["reference_second_record"], t2["reference_second_record"]]),
        ("example: PI_phase, history both, issued answer", ["a0", "a0"], both("PI_phase|both", "issued_answer")),
        ("example: PI_phase, history both, final reference", ["aE", "aS"],
         both("PI_phase|both", "reference_second_record")),
    ]
    return [dict(claim=c, codex_value=theirs, my_value=mine, reproduced=theirs == mine)
            for c, theirs, mine in claims]


# ---------------------------------------------------------------- driver

def key_text(parts) -> str:
    return "|".join(str(p) for p in parts)


def compute() -> dict:
    watch = series_dir()
    require(watch is not None, "series obligation36/watch is not available")
    closed_loop = watch.parents[1]
    table = policy_table(closed_loop)
    rerun = rerun_compare(watch)
    result = dict(
        evidence_kind=EVIDENCE_RECOUNT, evidence_kind_of_proposals=EVIDENCE_MODEL,
        series="closed_loop/obligation36/watch", nodes=NODES, deadline_ns=AGE_NS,
        main_answer_variant=MAIN_VARIANT, class_order=list(CLASSES),
        actions_executed_in_series=0, outcomes_observed_in_series=0,
        reference_note=REFERENCE_NOTE,
        policy_table=dict(
            histories=table["histories"], seeds_checked=SEEDS,
            seed_independent=table["seed_independent"],
            single_phase={p: {h: single_phase(table, p, h) for h in table["histories"]}
                          for p in PHASE_POLICIES},
            set_with_regular_role={p: {h: {q: table["actions"][p, h][(P.REGULAR, q)]
                                           for q in P.PHASES if q != P.REGULAR}
                                       for h in table["histories"]} for p in PHASE_POLICIES}),
        integrity={}, agreement_with_codex_rows={}, tallies={}, rule_d_vs_codex_pick={},
        variant_b_vs_codex_pick={}, staleness={})
    tallies, data = {}, {}
    for node in NODES:
        primary = read_node(watch / node)
        rows = data[node] = primary["rows"]
        result["integrity"][node] = dict(
            sessions=primary["sessions"], operations=len(rows), index_sha256=primary["index_sha256"],
            files_checked=primary["files_checked"], files_matching=primary["files_matching"])
        result["agreement_with_codex_rows"][node] = agreement(rows, codex_rows(watch, node))
        tallies[node] = all_tallies(rows, table)
        result["tallies"][node] = {key_text(k): v for k, v in tallies[node].items()
                                   if k[1] in PHASE_POLICIES}
        result["rule_d_vs_codex_pick"][node] = rule_difference(rows, table, "rule_d")
        result["variant_b_vs_codex_pick"][node] = rule_difference(rows, table, "variant_b")
        result["staleness"][node] = staleness(rows, table)
        result.setdefault("answer_set_shapes", {})[node] = set_shapes(rows, VARIANTS)
    # Cells of compare.py: node, policy, history, variant, moment.
    mine = {(node, *k[1:]): v for node in NODES for k, v in tallies[node].items() if k[0] == "codex_pick"}
    result["compare_py_rerun"] = dict(
        lines=rerun["line_count"], stdout_sha256_lf=rerun["stdout_sha256_lf"],
        lines_equal_to_own_tally=sum(mine.get(k) == v for k, v in rerun["lines"].items()),
        own_cells=len(mine))
    result["example"] = example(data[EXAMPLE["node"]], table)
    result["message_06"] = message_numbers(tallies, result["example"])
    checks = dict(
        files_match_index=all(v["files_matching"] == v["files_checked"] for v in result["integrity"].values()),
        rows_equal_to_codex=all(v["equal"] == v["operations"] == 2400
                                for v in result["agreement_with_codex_rows"].values()),
        compare_lines_equal=(result["compare_py_rerun"]["lines_equal_to_own_tally"]
                             == result["compare_py_rerun"]["lines"] == len(mine)),
        phase_policies_seed_independent=all(table["seed_independent"][p] for p in PHASE_POLICIES),
        message_numbers_reproduced=all(c["reproduced"] for c in result["message_06"]))
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())
    return result


def summary(result: dict) -> str:
    lines = ["series " + result["series"] + ", evidence kind: " + result["evidence_kind"]]
    for node, name in NODES.items():
        ok = result["agreement_with_codex_rows"][node]
        lines.append("%s: rows equal to Codex's audit %d of %d" % (name, ok["equal"], ok["operations"]))
        for step, label in ((0, "first"), (1, "second")):
            for rule in RULES:
                c = result["tallies"][node][key_text((rule, "PI_phase", "both", MAIN_VARIANT, step))]
                lines.append("  PI_phase, both, %s record, %s: same %d, extra %d, missed %d, different %d, late %d"
                             % (label, rule, *c))
        s = result["staleness"][node]
        v = s["variants"][MAIN_VARIANT]
        lines.append("  role changed between the records: %d of %d; correct when issued then stale: %d of %d; "
                     "wrong at the first record: %d of %d"
                     % (s["role_changed"], s["operations"], v["correct_when_issued_then_stale"],
                        s["operations"], v["wrong_at_first_record"], s["operations"]))
    r = result["compare_py_rerun"]
    lines.append("compare.py lines equal to own tally: %d of %d" % (r["lines_equal_to_own_tally"], r["lines"]))
    for c in result["message_06"]:
        lines.append(("reproduced " if c["reproduced"] else "DIFFERENT  ") + c["claim"]
                     + ": " + json.dumps(c["my_value"]))
    lines.append("all checks hold: " + str(result["all_checks_hold"]))
    return "\n".join(lines)


def dump(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write obligation36_check.json")
    args = parser.parse_args(argv)
    if series_dir() is None:
        print("series obligation36/watch is not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    result = compute()
    print(summary(result))
    if args.write:
        OUTPUT.write_bytes(dump(result).encode("utf-8"))
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
