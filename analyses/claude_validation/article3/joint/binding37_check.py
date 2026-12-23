"""Joint check of message 07 of Codex: series closed_loop/binding37/direct (article 3).

Evidence kind: recount of old journals.  Proposals of a policy evaluated on the archived
answers are a calculation model on that recount.  No defensive action was executed in this
series and no outcome of a task under an action was observed.

The program only reads.

1. Own reading of the primary records of both nodes (schedule.json, issued.jsonl,
   reference.jsonl, received.jsonl, result.sqlite): for each of the 5 600 studied
   operations per node the answers usable at the consumer, their age, and the reference
   role from the owner's primary order (table orders) and the bytes read back from the
   two cells (table product).
2. The same rows from the audit of Codex (bounds.load, bounds.project) in a SEPARATE
   interpreter, compared by full key.
3. The two paired examples of README.md (INTERNAL sessions 509/260 and 747/467, first
   task, first version): every fact stated in message 07, then the proposals of
   choice.pick (separate interpreter), of rule D and of variant B for three inputs:
   the issued answer, both admissible roles, the reference role.
4. Counts for the class "the answer was already wrong when issued", including the cases
   where all four sources agree and are wrong, and the check that the write that fixes
   the role precedes the observation cut in every operation.

The schedule, the hidden handle map and the reference roles are used only after the fact.
Every calculation with a reference role is marked as not available to a controller.

Usage (from this directory; see obligation36_check.py for CV_MAIN_ROOT):
    python -B binding37_check.py            # print a summary
    python -B binding37_check.py --write    # also write binding37_check.json
Exit status: 0 if every consistency check holds, 1 otherwise, 2 if the series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

if __package__:                       # imported as joint.binding37_check
    from . import obligation36_check as base  # noqa: E402
else:                                 # run as a script from this folder
    import obligation36_check as base  # noqa: E402  (shared read-only helpers of this folder)
P, paths, require = base.P, base.paths, base.require

SERIES = "binding37"
SUBSERIES = "direct"
NODES = {"observed": "INTERNAL", "observed_mtd": "MTD-CONTROLLER"}
AGE_NS = base.AGE_NS
METHODS = ("open", "dispatch", "descriptor", "header", "majority", "joint", "direct", "cross")
FOUR_SOURCES = ("dispatch", "descriptor", "header", "direct")     # order of bounds.project
MAIN_VARIANT = "direct"
TALLY_VARIANTS = ("open", "majority", "joint", "direct", "cross")
STRESS = ("no_handle", "bad_grant", "bad_join", "shared_grant")
PHASE_POLICIES = base.PHASE_POLICIES
RULES = base.RULES
CLASSES = base.CLASSES
# (kind of work, session with reference q0, session with the other reference), INTERNAL.
PAIRS = ((3, 509, 260), (5, 747, 467))
PAIR_NODE = "observed"
OUTPUT = HERE / "binding37_check.json"

ROWS_SCRIPT = """
import json,sys
from bounds import load, project
from live import AGE
print(json.dumps([dict(key=r['key'],mode=r['mode'],q=r['q'],op=r['op'],same=r['same'],
                       issue=r['issue'],receipt=r['receipt'],age=r['age'],applied=r['applied'],
                       code=None if r['age']>=AGE else project(r['applied'],'q'+str(r['op'])))
                  for r in load(sys.argv[1])]))
"""


def series_dir() -> Path | None:
    root = paths.closed_loop_series(SERIES)
    if root is None or not (root / SUBSERIES / "verify.py").is_file():
        return None
    return root / SUBSERIES


def four_source_code(answers: dict, op: int):
    """'0' = q0 alone, '1' = the role of this kind of work alone, '?' = both; None if late."""
    other = "q" + str(op)
    states = {(P.REGULAR,): "0", (other,): "1", (P.REGULAR, other): "?"}
    try:
        return "".join(states[tuple(answers[name])] for name in FOUR_SOURCES)
    except KeyError:
        return None


def read_node(folder: Path) -> dict:
    index = json.loads((folder / "index.json").read_bytes())
    matching = sum(base.sha256((folder / name).read_bytes()) == value for name, value in index.items())
    schedule = json.loads((folder / "schedule.json").read_bytes())
    logs = {name: [json.loads(line) for line in (folder / (name + ".jsonl")).read_bytes().splitlines()]
            for name in ("issued", "reference", "received")}
    uri = (folder / "result.sqlite").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        orders = {k: json.loads(doc) for k, doc in db.execute("SELECT id,doc FROM orders")}
        offers = {t: (tx, op) for t, tx, op in db.execute("SELECT ticket,tx,op FROM offers")}
        products = {cell: (raw, stamp) for cell, raw, stamp in db.execute("SELECT cell,raw,stamp FROM product")}
    require(len(schedule) == len(logs["issued"]) == len(logs["reference"]) == len(logs["received"]),
            "journals of different length")
    rows = []
    for s, spec in enumerate(schedule):
        for v in (0, 1):
            msg, ref, ack = (logs[n][s][v] for n in ("issued", "reference", "received"))
            begin, frame = msg["begin"], msg["frame"]
            timely = begin < msg["tick"] <= msg["issued"] <= ack["applied"] < begin + AGE_NS
            handles = {tx: (first, second) for tx, first, second in frame["live"]["grants"]}
            written = {}                       # ticket -> latest stamp of its write in the three records
            for name in ("dispatch", "descriptor", "header"):
                for record in ref["records"][name]:
                    written[record["ticket"]] = max(written.get(record["ticket"], 0), record["stamp"])
            for i, row in enumerate(frame["rows"]):
                key = row["key"]
                tx = key[3]
                grant = orders[tx]
                require(grant["key"] == key and msg["results"][i]["key"] == key, "binding of an operation")
                selected = row["service"]["selected"]
                other_ticket, = set(row["service"]["tickets"]) - {selected}
                destination = {}
                for cell in grant["cells"]:
                    raw, stamp = products[cell]
                    destination[raw[:20]] = (cell, stamp)
                require(set(destination) == set(row["service"]["tickets"]) and offers[selected][0] == tx,
                        "readback of the two cells")
                op = offers[selected][1]
                cell, _ = destination[selected]
                truth = P.REGULAR if cell == grant["assigned"] else "q" + str(op)
                answers = (msg["results"][i]["answers"] if timely else {m: list(P.PHASES) for m in METHODS})
                rows.append(dict(
                    session=s + 1, version=v + 1, task=i + 1, key=key,
                    mode=spec[2],                                  # plan field, stratification only
                    op=op, same=offers[other_ticket][1] == op, truth=truth,
                    answers=answers, timely=timely, code=four_source_code(answers, op) if timely else None,
                    age=ack["applied"] - begin, issue=msg["issued"] - begin, receipt=ack["received"] - begin,
                    assigned_primary=grant["assigned"], assigned_seen_by_observer=row["order"]["assigned"],
                    live_first_handle_cell=ref["private"][handles[tx][0]],   # hidden map, after the fact
                    destination_cell=cell,
                    write_before_observation_cut=written[selected] < msg["tick"],
                    readback_after_use=all(stamp > ack["applied"] for _, stamp in destination.values()),
                    write_ns=written[selected] - begin, observation_cut_ns=msg["tick"] - begin))
    return dict(rows=rows, sessions=len(schedule), index_sha256=base.sha256((folder / "index.json").read_bytes()),
                files_checked=len(index), files_matching=matching)


def codex_rows(direct: Path, node: str) -> list:
    return json.loads(base.run_separately(["-c", ROWS_SCRIPT, node], direct))


def agreement(mine: list, his: list) -> dict:
    by_key = {tuple(r["key"]): r for r in his}
    require(len(by_key) == len(his) == len(mine), "row sets differ")
    equal = 0
    for r in mine:
        o = by_key[tuple(r["key"])]
        equal += (r["truth"] == o["q"] and r["op"] == o["op"] and r["same"] == o["same"]
                  and r["mode"] == o["mode"] and r["age"] == o["age"] and r["issue"] == o["issue"]
                  and r["receipt"] == o["receipt"] and r["answers"] == o["applied"] and r["code"] == o["code"])
    return dict(operations=len(mine), equal=equal)


def tally(rows, table, rule, policy, history, variant) -> list:
    counts = Counter()
    single = base.single_phase(table, policy, history)
    for r in rows:
        if r["age"] >= AGE_NS:
            counts["late"] += 1
            continue
        proposed = base.propose(rule, table, policy, history, r["answers"][variant])
        counts[P.classify(proposed, P.rule_r(r["truth"], single)[0])] += 1
    return [counts[c] for c in CLASSES]


def recognition(rows) -> dict:
    out = dict(operations=len(rows), late=sum(r["age"] >= AGE_NS for r in rows),
               write_before_observation_cut=sum(r["write_before_observation_cut"] for r in rows),
               readback_after_use=sum(r["readback_after_use"] for r in rows),
               second_record_of_role=0,
               observer_assignment_differs_from_primary=sum(
                   r["assigned_seen_by_observer"] != r["assigned_primary"] for r in rows),
               variants={}, four_sources={})
    for variant in METHODS:
        status = Counter(base.answer_status(r["answers"][variant], r["truth"], r["timely"]) for r in rows)
        wrong = [r for r in rows if base.answer_status(r["answers"][variant], r["truth"], r["timely"]) == "excluded"]
        out["variants"][variant] = dict(
            {k: status[k] for k in ("correct", "excluded", "ambiguous", "late")},
            excluded_by_condition=dict(sorted(Counter(r["mode"] for r in wrong).items())),
            excluded_regular_role=sum(r["truth"] == P.REGULAR for r in wrong),
            excluded_other_role=sum(r["truth"] != P.REGULAR for r in wrong))
    timely = [r for r in rows if r["timely"]]
    agree0 = [r for r in timely if r["code"] == "0000"]
    agree1 = [r for r in timely if r["code"] == "1111"]
    out["four_sources"] = dict(
        timely=len(timely),
        all_say_regular=len(agree0),
        all_say_regular_reference_other=sum(r["truth"] != P.REGULAR for r in agree0),
        all_say_regular_reference_other_by_condition=dict(sorted(Counter(
            r["mode"] for r in agree0 if r["truth"] != P.REGULAR).items())),
        all_say_other=len(agree1),
        all_say_other_reference_regular=sum(r["truth"] == P.REGULAR for r in agree1),
        all_say_other_reference_regular_by_condition=dict(sorted(Counter(
            r["mode"] for r in agree1 if r["truth"] == P.REGULAR).items())),
        operations_by_condition=dict(sorted(Counter(r["mode"] for r in rows).items())))
    return out


def pair_examples(rows, table) -> list:
    index = {(r["session"], r["version"], r["task"]): r for r in rows}
    out = []
    for op, regular, other in PAIRS:
        sides = []
        for session in (regular, other):
            r = index[session, 1, 1]
            role = "q" + str(r["op"])
            inputs = [
                ("issued_answer", r["answers"][MAIN_VARIANT], "issued and usable at the consumer"),
                ("two_roles", sorted({P.REGULAR, role}),
                 "equal to the answer 'open' delivered in the same packet"),
                ("reference", [r["truth"]], base.REFERENCE_NOTE),
            ]
            proposals = {}
            for name, phases, note in inputs:
                cell = dict(phases=phases, note=note, available_to_controller=name != "reference")
                for policy in PHASE_POLICIES:
                    for history in table["histories"]:
                        cell[policy + "|" + history] = {
                            rule: base.propose(rule, table, policy, history, phases) for rule in RULES}
                proposals[name] = cell
            kept = {}
            for policy in PHASE_POLICIES:
                for history in table["histories"]:
                    k = policy + "|" + history
                    kept[k] = {rule: proposals["issued_answer"][k][rule] == proposals["reference"][k][rule]
                               for rule in RULES}
            sides.append(dict(
                session=session, version=1, task=1, key=r["key"], operation_kind=r["op"],
                background_request_same_kind=r["same"], condition_from_schedule=r["mode"],
                answers_at_consumer=r["answers"], four_source_code=r["code"],
                four_sources_agree_on_regular=all(r["answers"][n] == [P.REGULAR] for n in FOUR_SOURCES),
                open_answer=r["answers"]["open"],
                age_ns=r["age"], issue_ns=r["issue"], timely=r["timely"],
                reference=r["truth"], issued_answer_correct=r["answers"][MAIN_VARIANT] == [r["truth"]],
                assigned_cell_primary_order=r["assigned_primary"],
                assigned_cell_seen_by_observer=r["assigned_seen_by_observer"],
                observer_assignment_equals_primary=r["assigned_seen_by_observer"] == r["assigned_primary"],
                live_first_handle_equals_primary=r["live_first_handle_cell"] == r["assigned_primary"],
                destination_cell=r["destination_cell"],
                destination_is_primary_assignment=r["destination_cell"] == r["assigned_primary"],
                write_ns_from_begin=r["write_ns"], observation_cut_ns_from_begin=r["observation_cut_ns"],
                write_before_observation_cut=r["write_before_observation_cut"],
                readback_after_use=r["readback_after_use"],
                proposals=proposals, proposal_kept_under_reference=kept))
        a, b = sides
        out.append(dict(
            node=NODES[PAIR_NODE], operation_kind=op,
            same_operation_kind=a["operation_kind"] == b["operation_kind"] == op,
            answers_equal_in_both_sessions=a["answers_at_consumer"] == b["answers_at_consumer"],
            both_timely=a["timely"] and b["timely"],
            correct_answers=[int(a["issued_answer_correct"]) + int(b["issued_answer_correct"]), 2],
            sessions=sides))
    return out


def message_numbers(pairs: list) -> list:
    claims = []
    for pair, (op, regular, other) in zip(pairs, PAIRS):
        a, b = pair["sessions"]
        name = "sessions %d and %d: " % (regular, other)
        claims += [
            (name + "same kind of work", [op, op], [a["operation_kind"], b["operation_kind"]]),
            (name + "four sources agree on q0", [True, True],
             [a["four_sources_agree_on_regular"], b["four_sources_agree_on_regular"]]),
            (name + "both answers on time", [True, True], [a["timely"], b["timely"]]),
            (name + "correct answers of two", [1, 2], pair["correct_answers"]),
            (name + "references", ["q0", "q" + str(op)], [a["reference"], b["reference"]]),
            (name + "the write that fixes the role precedes the observation cut (error present at issue)",
             [True, True], [a["write_before_observation_cut"], b["write_before_observation_cut"]]),
        ]
    readme_ages = [14141160, 13818562, 16459307, 15923408]
    mine = [s["age_ns"] for pair in pairs for s in pair["sessions"]]
    claims.append(("README table: ages of the four answers, ns", readme_ages, mine))
    claims.append(("README: four-source code in the four cases", ["0000"] * 4,
                   [s["four_source_code"] for pair in pairs for s in pair["sessions"]]))
    return [dict(claim=c, codex_value=theirs, my_value=value, reproduced=theirs == value)
            for c, theirs, value in claims]


README_TOTALS = {       # README.md, "all 14 conditions": correct / excluded / the rest (with late)
    "observed": {"open": [0, 0, 5600], "majority": [4000, 1600, 0], "direct": [4000, 1200, 400],
                 "cross": [3200, 400, 2000]},
    "observed_mtd": {"open": [0, 0, 5600], "majority": [3972, 1588, 40], "direct": [3970, 1194, 436],
                     "cross": [3174, 398, 2028]},
}


def compute() -> dict:
    direct = series_dir()
    require(direct is not None, "series binding37/direct is not available")
    table = base.policy_table(direct.parents[1])
    result = dict(
        evidence_kind=base.EVIDENCE_RECOUNT, evidence_kind_of_proposals=base.EVIDENCE_MODEL,
        series="closed_loop/binding37/direct", nodes=NODES, deadline_ns=AGE_NS,
        main_answer_variant=MAIN_VARIANT, class_order=list(CLASSES),
        actions_executed_in_series=0, outcomes_observed_in_series=0,
        reference_note=base.REFERENCE_NOTE,
        policy_table=dict(
            histories=table["histories"], seeds_checked=base.SEEDS,
            seed_independent=table["seed_independent"],
            single_phase={p: {h: base.single_phase(table, p, h) for h in table["histories"]}
                          for p in PHASE_POLICIES}),
        integrity={}, agreement_with_codex_rows={}, recognition={}, tallies={},
        rule_d_vs_codex_pick={}, readme_totals={})
    data = {}
    for node in NODES:
        primary = read_node(direct / node)
        rows = data[node] = primary["rows"]
        result["integrity"][node] = dict(
            sessions=primary["sessions"], operations=len(rows), index_sha256=primary["index_sha256"],
            files_checked=primary["files_checked"], files_matching=primary["files_matching"])
        result["agreement_with_codex_rows"][node] = agreement(rows, codex_rows(direct, node))
        result["recognition"][node] = recognition(rows)
        result.setdefault("answer_set_shapes", {})[node] = base.set_shapes(rows, METHODS)
        cells, differing, total = {}, 0, 0
        for policy in PHASE_POLICIES:
            for history in table["histories"]:
                for variant in TALLY_VARIANTS:
                    for rule in RULES:
                        cells[base.key_text((rule, policy, history, variant))] = tally(
                            rows, table, rule, policy, history, variant)
                    for r in rows:
                        if r["age"] < AGE_NS:
                            total += 1
                            differing += (base.propose("rule_d", table, policy, history, r["answers"][variant])
                                          != base.propose("codex_pick", table, policy, history, r["answers"][variant]))
        result["tallies"][node] = cells
        result["rule_d_vs_codex_pick"][node] = dict(different=differing, timely_operation_policy_history_variant=total)
        totals = {}
        for variant, expected in README_TOTALS[node].items():
            v = result["recognition"][node]["variants"][variant]
            mine = [v["correct"], v["excluded"], v["ambiguous"] + v["late"]]
            totals[variant] = dict(readme=expected, my_value=mine, reproduced=mine == expected)
        result["readme_totals"][node] = totals
    result["pairs"] = pair_examples(data[PAIR_NODE], table)
    result["message_07"] = message_numbers(result["pairs"])
    checks = dict(
        files_match_index=all(v["files_matching"] == v["files_checked"] for v in result["integrity"].values()),
        rows_equal_to_codex=all(v["equal"] == v["operations"] == 5600
                                for v in result["agreement_with_codex_rows"].values()),
        phase_policies_seed_independent=all(table["seed_independent"][p] for p in PHASE_POLICIES),
        readme_totals_reproduced=all(t["reproduced"] for v in result["readme_totals"].values() for t in v.values()),
        message_numbers_reproduced=all(c["reproduced"] for c in result["message_07"]))
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())
    return result


def summary(result: dict) -> str:
    lines = ["series " + result["series"] + ", evidence kind: " + result["evidence_kind"]]
    for node, name in NODES.items():
        ok = result["agreement_with_codex_rows"][node]
        rec = result["recognition"][node]
        v = rec["variants"][MAIN_VARIANT]
        f = rec["four_sources"]
        lines.append("%s: rows equal to Codex's audit %d of %d" % (name, ok["equal"], ok["operations"]))
        lines.append("  direct answer at the consumer: correct %d, reference excluded %d, ambiguous %d, late %d of %d"
                     % (v["correct"], v["excluded"], v["ambiguous"], v["late"], rec["operations"]))
        lines.append("  four sources agree on q0: %d timely, reference is another role in %d; "
                     "agree on the other role: %d, reference q0 in %d"
                     % (f["all_say_regular"], f["all_say_regular_reference_other"],
                        f["all_say_other"], f["all_say_other_reference_regular"]))
        lines.append("  write precedes the observation cut: %d of %d; second record of the role: %d"
                     % (rec["write_before_observation_cut"], rec["operations"], rec["second_record_of_role"]))
        for rule in RULES:
            c = result["tallies"][node][base.key_text((rule, "PI_phase", "both", MAIN_VARIANT))]
            lines.append("  PI_phase, both, direct, %s: same %d, extra %d, missed %d, different %d, late %d"
                         % (rule, *c))
    for pair in result["pairs"]:
        for s in pair["sessions"]:
            p = s["proposals"]
            lines.append("session %d kind %d reference %s code %s age %d: PI_phase/both issued %s, two roles D %s B %s, "
                         "reference %s" % (s["session"], s["operation_kind"], s["reference"], s["four_source_code"],
                                           s["age_ns"], p["issued_answer"]["PI_phase|both"]["codex_pick"],
                                           p["two_roles"]["PI_phase|both"]["rule_d"],
                                           p["two_roles"]["PI_phase|both"]["variant_b"],
                                           p["reference"]["PI_phase|both"]["codex_pick"]))
    for c in result["message_07"]:
        lines.append(("reproduced " if c["reproduced"] else "DIFFERENT  ") + c["claim"]
                     + ": " + json.dumps(c["my_value"]))
    lines.append("all checks hold: " + str(result["all_checks_hold"]))
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write binding37_check.json")
    args = parser.parse_args(argv)
    if series_dir() is None:
        print("series binding37/direct is not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    result = compute()
    print(summary(result))
    if args.write:
        OUTPUT.write_bytes(base.dump(result).encode("utf-8"))
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
