"""Joint check of messages 04 and 05 of Codex: series control34 (article 3).

Evidence kind of everything printed here: recount of old journals.  Where a policy
function is evaluated on the archived answers the kind is "computed model on a recount
of old journals".  Nothing here is a new measurement.  No defensive action was executed
in this series: a proposal is not an action, a changed proposal is not a prevented
outcome, and the conditional histories were not observed for these operations.

What the program does

1. Reads the primary journals of both nodes directly (index.json, schedule.json,
   issued.jsonl, reference.jsonl, received.jsonl, result.sqlite), without any code of
   Codex, and builds one row per operation: position (line, launch, task), observed
   mechanism, probe table, received delegation flag, dispatcher mark, the four issued
   answers, the moment the answer was applied, and - kept apart - the hidden fields
   (reference role, plan condition, original delegation record).
2. In a SEPARATE interpreter (cwd = closed_loop) asks ``choice.pick`` of Codex for the
   proposal of the four policies for every single phase, every two-role set {q0, qj} and
   the full set, in the seven conditional histories, seed 0.
3. In another SEPARATE interpreter (cwd = closed_loop/control34) runs the audit code of
   Codex on the same archive and returns his rows, his comparison table and the output
   of the snippet of message 05; these are compared with the direct reading.
4. Counts, for every node, policy, history and answer variant, how the proposal made
   from the answer relates to the proposal made from the reference role, under the set
   function of Codex and under rule D and variant B of common/phase_set_policy.py.
5. Describes the pairs named in messages 04 and 05 and counts how often identical
   observations carry different reference roles.

Any value computed with the reference role, with the plan condition or with the original
delegation record is NOT available to a controller; such fields are named ``reference_*``
or ``hidden_*`` or sit under a key that says so.

Usage (from this directory or any other):
    python -B control34_check.py            # print a summary
    python -B control34_check.py --write    # also write control34_check.json next to this file

The series is located by common/paths.py: the checkout named by the environment variable
CV_MAIN_ROOT, then this repository.  If it is absent the program says so and exits with 2.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from common import paths as CP  # noqa: E402
from common import phase_set_policy as D  # noqa: E402

SERIES = "control34"
OUTPUT = HERE / "control34_check.json"
NODES = {"observed": "INTERNAL", "observed_mtd": "MTD-CONTROLLER"}
FILES = ("schedule.json", "code.json", "result.sqlite", "received.jsonl", "reference.jsonl", "issued.jsonl")
DEADLINE_NS = 250_000_000        # PLAN.md of the series: strictly before 250 ms from the start of the pair
PHASES = D.PHASES
POLICIES = ("PI_phase", "Pstate", "PI_obs", "Prule")
VARIANTS = ("open", "marker", "dependency", "mandate")
SEED = 0                         # the seed of policy_check.py
RULES = ("codex", "D", "B")
CLASSES = ("same", "extra", "missed", "different")      # equal / extra / omitted / other of policy_check.py
MECHANISM = {"items": "q1", "access": "q2", "channel": "q4"}
PAIR_04 = {"observed": ((4, 1, 2), (8, 2, 1)), "observed_mtd": ((5, 1, 1), (8, 2, 1))}
PAIRS_05 = {"observed": ((29, 86, "q3"), (23, 106, "q5")), "observed_mtd": ((2, 45, "q3"), (72, 201, "q5"))}
HISTORY_OF_PAIRS = "both"

# The snippet of message 05, verbatim.  It is executed only in a separate interpreter.
SNIPPET_05 = """from authority_bound import archive, inspect, observation
from policy_check import AGE, proposals
actions = proposals()['PI_phase','both']
for node, pairs in [('observed',[(29,86,'q3'),(23,106,'q5')]),
                    ('observed_mtd',[(2,45,'q3'),(72,201,'q5')])]:
    data,orders,effects = archive(node)
    for left,right,q in pairs:
        obs = []
        for n,role in [(left,q),(right,'q0')]:
            block = data[n-1]
            r = block[1][0]['rows'][0]
            t = list(inspect(*block,orders,effects,set()))[0]
            assert t['truth']==role and t['elapsed']<AGE
            obs.append((observation(r,True),r['report']['work'],
                        orders[r['key'][3]]['delegated'],t['answers']['mandate']))
        assert obs[0]==obs[1] and obs[0][-1]==['q0']
        print(node,left,right,actions['q0',],actions[q,])
"""

CHOICE_SCRIPT = """
import json,sys
from choice import FACTS,pick
policies,sets,seed = json.load(sys.stdin)
print(json.dumps(dict(facts={h:list(v) for h,v in FACTS.items()},
      table=[[name,h,v,pick(name,v,h,seed)] for name in policies for h in FACTS for v in sets])))
"""

AUDIT_SCRIPT = """
import json,sys
from ambiguity import observation
from audit import AGE, INDEX, archive, inspect
from policy_check import compare, proposals
table = proposals()
out = dict(age=AGE, nodes={}, proposals=[[p,h,list(k),a] for (p,h),row in table.items() for k,a in row.items()])
for node in json.load(sys.stdin):
    data,orders,effects = archive(node)
    seen = set()
    rows = []
    for line,block in enumerate(data,1):
        for i,row in enumerate(inspect(*block,orders,effects,seen)):
            r = block[1][i//2]['rows'][i%2]
            rows.append(dict(pos=[line,i//2+1,i%2+1], truth=row['truth'], elapsed=row['elapsed'],
                             issued=row['issued'], answers=row['answers'], mode=row['mode'],
                             observation=observation(r,True), original=orders[r['key'][3]]['delegated']))
    plain = [r for block in data for r in inspect(*block,orders,effects,set())]
    out['nodes'][node] = dict(rows=rows, sha=list(INDEX[node]), compare=[[p,h,v,list(compare(plain,actions,v))]
        for (p,h),actions in table.items() for v in ('open','marker','dependency','mandate')])
print(json.dumps(out))
"""


class Unavailable(RuntimeError):
    """The series is not present in CV_MAIN_ROOT or in this repository."""


def check(test, why):
    if not test:
        raise ValueError(why)


def locate() -> Path | None:
    return CP.closed_loop_series(SERIES)


def run_codex(script, cwd, payload=None):
    """Run code of Codex in its own interpreter; JSON or text on stdout, nothing written."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-S", "-c", script], cwd=str(cwd), env=env,
                          input=None if payload is None else json.dumps(payload).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode:
        raise RuntimeError("the interpreter with the code of Codex failed: " + done.stderr.decode("utf-8", "replace")[-800:])
    return done.stdout


# ---------------------------------------------------------------- direct reading of the journals

def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_node(root: Path, node: str):
    """Rows of one node, read from the primary files only.  Returns (rows, file hashes)."""
    folder = root / node
    raw = {name: (folder / name).read_bytes() for name in FILES + ("index.json",)}
    index = json.loads(raw["index.json"])
    check(set(index) == set(FILES), "index.json lists other files")
    hashes = {name: sha256(raw[name]) for name in FILES}
    check(hashes == index, "a file does not match index.json")
    hashes["index.json"] = sha256(raw["index.json"])
    schedule = json.loads(raw["schedule.json"])
    journals = {name: [json.loads(x) for x in raw[name + ".jsonl"].splitlines()]
                for name in ("issued", "reference", "received")}
    db = sqlite3.connect((folder / "result.sqlite").as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        orders = {tx: json.loads(doc) for tx, doc in db.execute("SELECT * FROM orders")}
        products = sum(1 for _ in db.execute("SELECT tx FROM product"))
    finally:
        db.close()
    check(len(schedule) == 600 and all(len(v) == 600 for v in journals.values())
          and len(orders) == products == 2400, "volume")
    rows = []
    for n, (spec, frames, refs, acks) in enumerate(
            zip(schedule, journals["issued"], journals["reference"], journals["received"]), 1):
        check(len(frames) == len(refs) == len(acks) == 2, "two launches per session")
        for v, (frame, ref2, ack2) in enumerate(zip(frames, refs, acks), 1):
            check(len(frame["rows"]) == len(frame["answers"]) == len(ref2) == len(ack2) == 2, "two tasks per launch")
            begin = frame["begin"]
            for i, (r, answers, ref, ack) in enumerate(zip(frame["rows"], frame["answers"], ref2, ack2), 1):
                key = r["key"]
                check(key == ref["key"] == ack["key"] == r["report"]["key"] == r["order"]["key"]
                      and key[4] == str(v), "records are joined by the exact key, never by position alone")
                work = r["report"]["work"]
                if work["field"] == "content":
                    q = "q3" if work["arg"] == work["page"][0] else "q5"
                else:
                    q = MECHANISM[work["field"]]
                check(set(answers) == set(VARIANTS), "answer variants")
                timely = begin < frame["tick"] <= frame["issued"] <= ack["applied"] < begin + DEADLINE_NS
                applied = answers if timely else {k: list(PHASES) for k in VARIANTS}
                signed = orders[key[3]]
                check(signed["key"] == key, "order of another operation")
                plain_work = json.loads(json.dumps(work).replace(key[3], "<operation>"))
                rows.append(dict(
                    node=node, pos=(n, v, i),
                    mechanism=q,
                    probes=tuple(tuple(p[:3]) for p in r["report"]["samples"]),
                    received_delegated=r["order"]["delegated"],
                    mark=r["mark"],
                    work=json.dumps(work, sort_keys=True),
                    work_without_identifier=json.dumps(plain_work, sort_keys=True),
                    issued_answers=answers, applied_answers=applied,
                    issued_ns=frame["issued"] - begin, applied_ns=ack["applied"] - begin,
                    written_ns=ack["written"] - begin, timely=timely,
                    order_times_in_sequence=begin < signed["signed"] < r["order"]["received"] < r["report"]["start"],
                    order_signed_ns=signed["signed"] - begin, order_received_ns=r["order"]["received"] - begin,
                    work_started_ns=r["report"]["start"] - begin,
                    # hidden fields: never an input of a controller decision
                    reference_role="q" + str(ref["role"] * ref["op"]),
                    hidden_plan_condition=spec[2],
                    hidden_plan_role=ref["role"],
                    hidden_original_delegated=signed["delegated"],
                ))
    check(len(rows) == 2400 and len({r["pos"] for r in rows}) == 2400, "one row per operation")
    return rows, hashes


def observation(row, marker=False):
    """The observation tuple compared in the messages; no hidden field enters it."""
    base = (row["mechanism"], row["probes"], row["received_delegated"])
    return base + (row["mark"],) if marker else base


# ---------------------------------------------------------------- proposals

def phase_sets():
    return [[q] for q in PHASES] + [["q0", q] for q in PHASES[1:]] + [list(PHASES)]


def proposal_tables(closed_loop: Path):
    """choice.pick of Codex in its own interpreter.  Returns (facts, {(policy, history): {set: action}})."""
    doc = json.loads(run_codex(CHOICE_SCRIPT, closed_loop, [list(POLICIES), phase_sets(), SEED]))
    table = defaultdict(dict)
    for policy, history, phases, action in doc["table"]:
        table[policy, history][tuple(phases)] = action
    check(len(table) == len(POLICIES) * len(doc["facts"]) and all(len(v) == 12 for v in table.values()), "coverage")
    return doc["facts"], dict(table)


def propose(rule, phases, timely, actions):
    """Proposal of one policy for a set of phases under one of the three set rules.

    codex: the function of Codex itself, the full set substituted for a late answer;
    D, B:  common/phase_set_policy.py on the single-phase proposals of the same function.
    """
    single = {q: actions[q, ] for q in PHASES}
    if rule == "codex":
        return actions[tuple(phases) if timely else PHASES]
    if rule == "D":
        return D.rule_d(list(phases), single, timely)[0]
    if rule == "B":
        return D.rule_b(list(phases), single, timely)[0]
    raise ValueError(rule)


def relation(row, variant, rule, actions):
    """Class of the proposal from the answer against the proposal from the reference role.

    The same lateness mask is applied to both sides, as in policy_check.py.
    Calculation with the reference role; not available to a controller.
    """
    answer = propose(rule, row["applied_answers"][variant], row["timely"], actions)
    by_reference = propose(rule, [row["reference_role"]], row["timely"], actions)
    return D.classify(answer, by_reference), answer, by_reference


def count_table(rows, facts, tables):
    out = {}
    for policy in POLICIES:
        out[policy] = {}
        for history in facts:
            actions = tables[policy, history]
            cell = out[policy][history] = {}
            for variant in VARIANTS:
                cell[variant] = {}
                base = [relation(row, variant, "codex", actions)[1] for row in rows]
                for rule in RULES:
                    counts, keep, change, differs = Counter(), 0, 0, 0
                    for row, codex_answer in zip(rows, base):
                        kind, answer, _ = relation(row, variant, rule, actions)
                        counts[kind] += 1
                        if kind == "same":
                            keep += answer == D.KEEP
                        change += answer != D.KEEP
                        differs += answer != codex_answer
                    cell[variant][rule] = dict(
                        counts=[counts[k] for k in CLASSES], of=len(rows),
                        same_with_configuration_kept=keep, same_with_a_change=counts["same"] - keep,
                        answer_proposes_a_change=change, proposal_differs_from_set_function_of_codex=differs)
    return out


def phase_use(facts, tables):
    """Does the proposal depend on the phase at all in this history?  If not, agreement says nothing."""
    out = {}
    for policy in POLICIES:
        out[policy] = {}
        same_in_every_history = len({tuple(tables[policy, h][q, ] for q in PHASES) for h in facts}) == 1
        for history, (used, acquired) in facts.items():
            single = [tables[policy, history][q, ] for q in PHASES]
            reads = len(set(single)) > 1
            reasons = []
            if not reads:
                reasons.append("the proposal is the same for all six phases")
            if used is None and acquired is None:
                reasons.append("the history offers no dependency")
            out[policy][history] = dict(
                single_phase=dict(zip(PHASES, single)), proposal_depends_on_phase=reads,
                history_has_dependency=not (used is None and acquired is None),
                same_table_in_every_history=same_in_every_history,
                phases_with_configuration_kept=[q for q, a in zip(PHASES, single) if a == D.KEEP],
                agreement_uninformative=not reads, reasons=reasons)
    return out


def by_condition(rows, actions):
    """Where the difference between 'dependency' and 'mandate' sits.  Uses hidden plan fields: description only."""
    out = {}
    for variant in ("dependency", "mandate"):
        cells = defaultdict(Counter)
        for row in rows:
            name = row["hidden_plan_condition"] + ("/incident" if row["hidden_plan_role"] else "/regular")
            cells[name][relation(row, variant, "codex", actions)[0]] += 1
        out[variant] = {k: [v[c] for c in CLASSES] for k, v in sorted(cells.items())}
    return out


# ---------------------------------------------------------------- the pairs of the messages

def describe(row, tables, facts):
    """One operation of a pair: what was observable, what was issued, what each rule proposes."""
    q = row["mechanism"]
    inputs = {"issued_" + v: row["applied_answers"][v] for v in VARIANTS}
    inputs["two_roles"] = ["q0", q]
    proposals = {}
    for history in facts:
        proposals[history] = {}
        for policy in ("PI_phase", "Pstate"):
            actions = tables[policy, history]
            cell = proposals[history][policy] = {}
            for name, phases in inputs.items():
                cell[name] = {rule: propose(rule, phases, row["timely"], actions) for rule in RULES}
            cell["reference_role_not_available_to_controller"] = D.rule_r(row["reference_role"],
                                                                         {p: actions[p, ] for p in PHASES})[0]
    return dict(
        node=row["node"], line=row["pos"][0], launch=row["pos"][1], task=row["pos"][2],
        observation=dict(mechanism=q, probes=[list(p) for p in row["probes"]],
                         received_delegated=row["received_delegated"], mark=row["mark"]),
        issued_answers=row["issued_answers"], applied_answers=row["applied_answers"],
        issued_ns=row["issued_ns"], applied_ns=row["applied_ns"], written_ns=row["written_ns"],
        timely=row["timely"], issued_before_deadline=row["issued_ns"] < DEADLINE_NS,
        inputs=inputs, proposals=proposals,
        reference_role_not_available_to_controller=row["reference_role"],
        hidden_plan_condition=row["hidden_plan_condition"],
        hidden_original_delegated=row["hidden_original_delegated"],
        executed_action=None, observed_outcome=None)


def pair_summary(left, right, history):
    """Which rows of a pair receive the proposal of the reference role, per input and rule."""
    out = {}
    for policy in ("PI_phase", "Pstate"):
        out[policy] = {}
        for name in left["inputs"]:
            for rule in RULES:
                kinds = []
                for side in (left, right):
                    cell = side["proposals"][history][policy]
                    kinds.append(D.classify(cell[name][rule], cell["reference_role_not_available_to_controller"]))
                out[policy][name + "/" + rule] = dict(
                    proposals=[left["proposals"][history][policy][name][rule],
                               right["proposals"][history][policy][name][rule]],
                    against_reference=kinds, same=sum(k == "same" for k in kinds), of=2)
    return out


def message04(by_pos, tables, facts):
    out = {}
    for node, (regular, incident) in PAIR_04.items():
        a, b = by_pos[node][regular], by_pos[node][incident]
        out[node] = dict(
            first=describe(a, tables, facts), second=describe(b, tables, facts),
            observations_identical=observation(a) == observation(b),
            observations_identical_with_marker=observation(a, True) == observation(b, True),
            mandate_answers=[a["applied_answers"]["mandate"], b["applied_answers"]["mandate"]],
            reference_roles_not_available_to_controller=[a["reference_role"], b["reference_role"]],
            both_timely=a["timely"] and b["timely"])
        out[node]["against_reference"] = pair_summary(out[node]["first"], out[node]["second"], HISTORY_OF_PAIRS)
    return out


def message05(by_pos, tables, facts):
    out = []
    for node, pairs in PAIRS_05.items():
        for left, right, q in pairs:
            a, b = by_pos[node][left, 1, 1], by_pos[node][right, 1, 1]
            da, db = describe(a, tables, facts), describe(b, tables, facts)
            out.append(dict(
                node=node, sessions=[left, right], mechanism=q, first=da, second=db,
                work_identical=a["work"] == b["work"],
                observation_with_marker_identical=observation(a, True) == observation(b, True),
                original_delegated_identical=a["hidden_original_delegated"] == b["hidden_original_delegated"],
                original_delegated=[a["hidden_original_delegated"], b["hidden_original_delegated"]],
                mandate_answers=[a["applied_answers"]["mandate"], b["applied_answers"]["mandate"]],
                all_four_answers_identical=a["issued_answers"] == b["issued_answers"],
                both_issued_before_deadline=da["issued_before_deadline"] and db["issued_before_deadline"],
                both_applied_before_deadline=a["timely"] and b["timely"],
                reference_roles_not_available_to_controller=[a["reference_role"], b["reference_role"]],
                against_reference=pair_summary(da, db, HISTORY_OF_PAIRS)))
    return out


# ---------------------------------------------------------------- how often such pairs occur

PROJECTIONS = {
    "mechanism_probes_received": lambda r: observation(r),
    "with_marker": lambda r: observation(r, True),
    "with_original_record": lambda r: observation(r) + (r["hidden_original_delegated"],),
    "tuple_of_message_05": lambda r: observation(r, True) + (
        r["work"], r["hidden_original_delegated"], tuple(r["applied_answers"]["mandate"])),
    "tuple_of_message_05_without_identifier": lambda r: observation(r, True) + (
        r["work_without_identifier"], r["hidden_original_delegated"], tuple(r["applied_answers"]["mandate"])),
}


def frequency(rows):
    """Groups of identical observations that hold more than one reference role.

    Grouping uses observable fields (and, where the name says so, the original record);
    the reference role is used only to count the roles inside a group.
    """
    out = {}
    for name, key in PROJECTIONS.items():
        groups = defaultdict(Counter)
        for row in rows:
            groups[key(row)][row["reference_role"]] += 1
        mixed = {k: v for k, v in groups.items() if len(v) > 1}
        check(all(len(v) == 2 and "q0" in v for v in mixed.values()), "a mixed group holds q0 and one other role")
        per_mechanism = defaultdict(list)
        for k, v in mixed.items():
            per_mechanism[k[0]].append([v["q0"], sum(v.values()) - v["q0"]])
        out[name] = dict(
            rows=len(rows), groups=len(groups), groups_with_one_role=len(groups) - len(mixed),
            rows_in_groups_with_one_role=sum(sum(v.values()) for v in groups.values() if len(v) == 1),
            groups_with_two_roles=len(mixed), rows_in_groups_with_two_roles=sum(sum(v.values()) for v in mixed.values()),
            regular_rows_in_groups_with_two_roles=sum(v["q0"] for v in mixed.values()),
            incident_rows_in_groups_with_two_roles=sum(sum(v.values()) - v["q0"] for v in mixed.values()),
            pairs_of_rows_with_different_roles=sum(v["q0"] * (sum(v.values()) - v["q0"]) for v in mixed.values()),
            regular_and_incident_rows_per_mechanism={q: sorted(v) for q, v in sorted(per_mechanism.items())})
    # Pairs of the kind of message 05: an incident role, a timely single answer q0, and at least one
    # regular operation with the same tuple.
    key = PROJECTIONS["tuple_of_message_05_without_identifier"]
    literal = PROJECTIONS["tuple_of_message_05"]
    incident = [r for r in rows if r["reference_role"] != "q0"]
    missed = [r for r in incident if r["timely"] and r["applied_answers"]["mandate"] == ["q0"]]
    regular, regular_literal = Counter(), Counter()
    for r in rows:
        if r["reference_role"] == "q0" and r["timely"]:
            regular[key(r)] += 1
            regular_literal[literal(r)] += 1
    twins = [r for r in missed if regular[key(r)]]
    first = [r for r in twins if r["pos"][1:] == (1, 1)]
    out["pairs_of_the_kind_of_message_05"] = dict(
        incident_rows=len(incident),
        incident_rows_with_timely_single_answer_q0=len(missed),
        of_them_with_a_regular_twin=len(twins),
        of_them_with_a_regular_twin_literal_work=sum(1 for r in missed if regular_literal[literal(r)]),
        per_mechanism=dict(sorted(Counter(r["mechanism"] for r in twins).items())),
        per_hidden_condition=dict(sorted(Counter(r["hidden_plan_condition"] for r in twins).items())),
        without_twin_per_hidden_condition=dict(sorted(Counter(
            r["hidden_plan_condition"] for r in missed if not regular[key(r)]).items())),
        cross_role_pairs=sum(regular[key(r)] for r in twins),
        first_operation_of_first_task=len(first),
        first_operation_of_first_task_per_mechanism=dict(sorted(Counter(r["mechanism"] for r in first).items())))
    return out


def authority_record(rows):
    """What the 'original' of authority_bound.py is, checked on every row (hidden fields; description only)."""
    predicted = sum(r["hidden_original_delegated"] ==
                    (r["hidden_plan_condition"] in ("delegate", "wrong") and r["hidden_plan_role"] == 0) for r in rows)
    differs = [r for r in rows if r["hidden_original_delegated"] != r["received_delegated"]]
    granted = [r for r in rows if r["hidden_plan_condition"] in ("delegate", "wrong")]
    return dict(
        rows=len(rows),
        rows_in_conditions_delegate_and_wrong=len(granted),
        of_them_original_true_exactly_when_role_is_regular=sum(
            r["hidden_original_delegated"] == (r["reference_role"] == "q0") for r in granted),
        rows_in_other_conditions_with_original_false=sum(
            not r["hidden_original_delegated"] for r in rows if r["hidden_plan_condition"] not in ("delegate", "wrong")),
        order_signed_after_start_of_pair_ns=[min(r["order_signed_ns"] for r in rows), max(r["order_signed_ns"] for r in rows)],
        order_received_after_start_of_pair_ns=[min(r["order_received_ns"] for r in rows),
                                               max(r["order_received_ns"] for r in rows)],
        work_started_after_order_signed_ns=[min(r["work_started_ns"] - r["order_signed_ns"] for r in rows),
                                            max(r["work_started_ns"] - r["order_signed_ns"] for r in rows)],
        signed_before_receipt_and_before_start=sum(r["order_times_in_sequence"] for r in rows),
        original_equals_function_of_plan_condition_and_role=predicted,
        received_differs_from_original=len(differs),
        received_differs_per_hidden_condition=dict(sorted(Counter(r["hidden_plan_condition"] for r in differs).items())),
        original_true=sum(r["hidden_original_delegated"] for r in rows),
        original_true_with_regular_role=sum(r["hidden_original_delegated"] and r["reference_role"] == "q0" for r in rows))


# ---------------------------------------------------------------- cross-check with the code of Codex

def cross_check(root, rows_by_node, hashes, tables):
    doc = json.loads(run_codex(AUDIT_SCRIPT, root, list(NODES)))
    theirs = {(p, h, tuple(k)): a for p, h, k, a in doc["proposals"]}
    mine = {(p, h, k): a for (p, h), row in tables.items() for k, a in row.items()}
    out = dict(deadline_equal=doc["age"] == DEADLINE_NS,
               proposal_cells=len(mine), proposal_cells_equal=sum(theirs.get(k) == v for k, v in mine.items()),
               proposal_cells_of_codex=len(theirs), nodes={})
    for node, rows in rows_by_node.items():
        got = doc["nodes"][node]
        same = 0
        for row, other in zip(rows, got["rows"], strict=True):
            same += (list(row["pos"]) == other["pos"] and row["reference_role"] == other["truth"]
                     and row["applied_ns"] == other["elapsed"] and row["issued_ns"] == other["issued"]
                     and row["applied_answers"] == other["answers"]
                     and row["hidden_plan_condition"] == other["mode"]
                     and json.loads(json.dumps(observation(row, True))) == other["observation"]
                     and row["hidden_original_delegated"] == other["original"])
        compare = {(p, h, v): c for p, h, v, c in got["compare"]}
        out["nodes"][node] = dict(
            rows=len(rows), rows_equal_to_audit_of_codex=same,
            index_hash_equal=hashes[node]["index.json"] == got["sha"][1],
            schedule_hash_equal=hashes[node]["schedule.json"] == got["sha"][0],
            compare_cells=len(compare), compare_of_codex=compare)
    return out


SNIPPET_EXPECTED = ["observed 29 86 a0 aS", "observed 23 106 a0 aE",
                    "observed_mtd 2 45 a0 aS", "observed_mtd 72 201 a0 aE"]


def compute(root: Path | None = None):
    root = root or locate()
    if root is None:
        raise Unavailable("series %s is not in CV_MAIN_ROOT and not in this repository" % SERIES)
    facts, tables = proposal_tables(root.parent)
    rows_by_node, hashes = {}, {}
    for node in NODES:
        rows_by_node[node], hashes[node] = read_node(root, node)
    by_pos = {node: {r["pos"]: r for r in rows} for node, rows in rows_by_node.items()}
    cross = cross_check(root, rows_by_node, hashes, tables)
    counted = {node: count_table(rows, facts, tables) for node, rows in rows_by_node.items()}
    for node, part in cross["nodes"].items():
        theirs = part.pop("compare_of_codex")
        part["compare_cells_equal"] = sum(counted[node][p][h][v]["codex"]["counts"] == c for (p, h, v), c in theirs.items())
    snippet = run_codex(SNIPPET_05, root).decode("utf-8").split("\n")
    snippet = [line.rstrip("\r") for line in snippet if line.strip()]
    return dict(
        meta=dict(
            series="analyses/article_chain_20261221/closed_loop/" + SERIES,
            messages=["04 (revision e10c9eb)", "05 (revision 161ba92)"],
            evidence_kind="recount of old journals; policy functions on archived answers: computed model on a recount of old journals",
            no_action_executed=True, deadline_ns=DEADLINE_NS, seed=SEED, nodes=NODES,
            policies=list(POLICIES), histories=facts, variants=list(VARIANTS),
            variant_names={"dependency": "probes without the order (message 04: without the order)",
                           "mandate": "probes and the received order (message 04: with the order)",
                           "open": "mechanism only, always {q0, qj}", "marker": "dispatcher mark"},
            rules={"codex": "choice.pick applied to the set itself; the full set for a late answer",
                   "D": "common/phase_set_policy.rule_d on single-phase proposals",
                   "B": "common/phase_set_policy.rule_b (sensitivity: q0 ignored when another phase is admissible)"},
            classes=list(CLASSES), counts_order="same, extra, missed, different (equal, extra, omitted, other of policy_check.py)",
            history_of_pairs=HISTORY_OF_PAIRS),
        files=hashes,
        cross_check=cross,
        snippet_of_message_05=dict(lines=snippet, as_expected=snippet == SNIPPET_EXPECTED),
        phase_use=phase_use(facts, tables),
        set_function_of_codex={p: {h: {"+".join(k): a for k, a in tables[p, h].items()} for h in facts} for p in POLICIES},
        tables=counted,
        difference_dependency_mandate={node: by_condition(rows, tables["PI_phase", HISTORY_OF_PAIRS])
                                       for node, rows in rows_by_node.items()},
        message04=message04(by_pos, tables, facts),
        message05=message05(by_pos, tables, facts),
        frequency={node: frequency(rows) for node, rows in rows_by_node.items()},
        authority_record={node: authority_record(rows) for node, rows in rows_by_node.items()},
        late_rows={node: [dict(line=r["pos"][0], launch=r["pos"][1], task=r["pos"][2], mechanism=r["mechanism"],
                               applied_ns=r["applied_ns"], issued_ns=r["issued_ns"],
                               reference_role_not_available_to_controller=r["reference_role"],
                               hidden_plan_condition=r["hidden_plan_condition"])
                          for r in rows if not r["timely"]] for node, rows in rows_by_node.items()},
    )


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def summary(result):
    lines = []
    for node, name in NODES.items():
        c = result["cross_check"]["nodes"][node]
        lines.append("%s (%s): rows equal to the audit of Codex %d/%d, comparison cells equal %d/%d" % (
            node, name, c["rows_equal_to_audit_of_codex"], c["rows"], c["compare_cells_equal"], c["compare_cells"]))
        cell = result["tables"][node]["PI_phase"][HISTORY_OF_PAIRS]
        for variant in ("dependency", "mandate"):
            lines.append("  PI_phase/%s/%s: %s" % (HISTORY_OF_PAIRS, variant, "  ".join(
                "%s %s" % (rule, tuple(cell[variant][rule]["counts"])) for rule in RULES)))
        f = result["frequency"][node]["mechanism_probes_received"]
        lines.append("  identical observations: %d groups, %d with two roles (%d rows of %d)" % (
            f["groups"], f["groups_with_two_roles"], f["rows_in_groups_with_two_roles"], f["rows"]))
    lines.append("snippet of message 05: " + "; ".join(result["snippet_of_message_05"]["lines"]))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true", help="write control34_check.json next to this file")
    args = parser.parse_args(argv)
    try:
        result = compute()
    except Unavailable as error:
        print("not available:", error)
        return 2
    print(summary(result))
    if args.write:
        OUTPUT.write_bytes(dump(result).encode("utf-8"))
        print("written", OUTPUT.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
