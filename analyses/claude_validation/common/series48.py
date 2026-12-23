"""ledger48 and disagreement48 of Codex in the common framework of the validation branch.

Evidence kinds.  Every number is a recount of old logs («пересчёт старых журналов») of the two
archives ``A/closed_loop/ledger48/observed`` and ``A/closed_loop/disagreement48/observed``
(``A`` = ``analyses/article_chain_20261221``).  Who writes which record and what a field means is
code reading («чтение кода»); the code facts are pinned below by file, line and sha256 and their
line texts are checked on every run.  ``result.json`` and ``comparison.json`` of Codex and the
lead's message 01 (``Astra.MD`` at revision 9e14daa, unchanged at c10df67) are read as documents
(«чтение документа»).  Nothing is measured; no code of Codex is imported or run here.  Numbers
that use hidden labels of the plan (task role, condition, link, block number) for joining or
scoring are marked «расчёт с эталонной ролью, контроллеру недоступно».

Inputs.  Both archives (all eleven files of ``index.json`` are hashed; the journals, the two
SQLite files, ``allocation.json``, ``public.json``, ``frozen.json`` are read), the code files
named in CODE_FACTS (read as text only), ``result.json`` and ``comparison.json`` of Codex, and
``Astra.MD``.  Located through ``paths.closed_loop_series`` and the environment variable
CV_MAIN_ROOT (a read-only checkout of main).

What is computed (keys of series48.json, per series under ``series.<name>``):
  integrity, schedule_from_allocation, stream (records, stub test), tables (three tables + seal),
  initial_state (five modes per block), against_control (four active modes, message-16
  definitions, regular-side-only condition, loose norm), rules (two rules of the series, all
  blocks and blocks with different actions, per task), information_levels (estimator answer
  against the direct rule inside each rule), levels (L1-L7 with a proving record per numerator),
  ledger_source (is the stock ledger an L1 source), fixation (are decisions fixed before
  outcomes), timing (named marks, coordinator and service clocks, the five 250 ms bounds),
  forecast, admission, outcomes, determinism, astra (comparison with result.json and
  comparison.json); at top level: cross_series and message01 (every universal negative sentence
  of message 01 with its status for the two new series).

Usage (from this directory):
    CV_MAIN_ROOT=<checkout> python -X utf8 -B series48.py            # summary to stdout
    CV_MAIN_ROOT=<checkout> python -X utf8 -B series48.py --write    # also writes series48.json
    CV_MAIN_ROOT=<checkout> python -X utf8 -B series48.py --check    # recompute, compare with series48.json

Exit status: 0 all checks hold; 1 a recount disagrees with the stored JSON or an internal check
fails; 2 a series (or the checkout) is absent.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parent
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))

from common import pairs as P, records as R, tables as T, traceability as TR, paths  # noqa: E402
from common.adapters import series48 as S  # noqa: E402

PA = S.PA                                   # article3/paired.py, read-only use
STORED = HERE / "series48.json"
MAIN_REVISION = "c10df67"
MS = 1_000_000
LIMIT = 250 * MS
REF = "расчёт с эталонной ролью, контроллеру недоступно"
KIND_LOGS = "пересчёт старых журналов"
KIND_CODE = "чтение кода"
KIND_DOC = "чтение документа"
MESSAGE01_SHA256 = "32e898e95121338c0d571a618ccba54788c5513151b76f611b53fede69c479b3"
LOOP = "analyses/article_chain_20261221/closed_loop/"

# ---------------------------------------------------------------- code facts (pinned lines)
# (file under closed_loop, first line, last line, a text that must occur in these lines, statement)
CODE_FACTS = (
    ("ledger48/run.py", 42, 45, "if role!='source'",
     "the coordinator starts the service and the recipient first; the source is not started yet"),
    ("ledger48/run.py", 46, 51, "inventory[key]",
     "allocation.json and recipient.sqlite (stored as initial.sqlite) are fetched from the recipient and "
     "checked against the digests the recipient announced"),
    ("ledger48/run.py", 54, 57, "Source(stack, clients[0], folder/'allocation.json')",
     "only then the source is started with allocation.json; public.json records the inventory"),
    ("ledger48/node.py", 33, 42, "stock.create(api.writer, layout)",
     "the recipient process creates the stock ledger at start and sends dict(stock, snapshot) without a stamp"),
    ("ledger48/node.py", 23, 26, "assignments = list(schedule(seed, groups))",
     "the source draws its seed and builds the schedule from allocation.json"),
    ("ledger48/node.py", 72, 75, "stock.read(api.reader, box)",
     "reserve: the recipient reserves the box named in the request and adds the ledger rows of that box"),
    ("ledger48/node.py", 80, 82, "api.put(scope,box,msg['observed'])",
     "receipt: the recipient stores the row the coordinator relayed"),
    ("ledger48/stock.py", 19, 22, "SystemRandom()",
     "stock ledger: random quantities (SystemRandom), random box names (uuid4); no role, policy or target"),
    ("ledger48/stock.py", 53, 59, "if not visible:",
     "ledger rows are (box, threshold, ordinal, delta); a hidden position gives None"),
    ("ledger48/layout.py", 26, 31, "target = other if extra and case != 'shadow' else expected",
     "the allocator decides role (extra), condition and mode; the target box is need or spare by link and role"),
    ("reservation/run.py", 59, 61, "box=target",
     "the coordinator names the box to reserve: the target of the service's prepare reply, i.e. job.target of the plan"),
    ("reservation/run.py", 63, 68, "pred.write(encode(dict(frame,issued=issued)))",
     "tick, estimate, issued: the answer row is written to issued.jsonl"),
    ("reservation/run.py", 73, 78, "valid = answer['valid'] and at-order['sent']<250_000_000",
     "choice (no own stamp), check request, at, 250 ms from the assignment request, admission, decision row"),
    ("reservation/run.py", 80, 84, "observed=step['reply']['answer']['row']",
     "apply, then four steps; each service reply row is relayed by the coordinator to the recipient"),
    ("reservation/run.py", 90, 91, "sealed(folder,'frozen'",
     "frozen.json is sealed once, after the last episode"),
    ("reservation/monitor.py", 30, 30, "tick-row['sent']<250*MS",
     "bound (a): each of the three inputs must be requested less than 250 ms before the tick"),
    ("estimate.py", 99, 102, "age_ns=when-initial['sent']",
     "bound (c): age for admission is counted from the prepare request; spent is always 0"),
    ("admission.py", 34, 35, "row['age_ns'] >= MAX_AGE_NS",
     "admission rejects an age of 250 ms or more as expired"),
    ("admission.py", 49, 50, "return dict(action='a0', reason='hold')",
     "a candidate a0 is held before any check, so the age checks run only for candidate changes"),
    ("admission.py", 40, 41, "row['latency_ns'] + EXTRA_LATENCY_NS > LATENCY_LIMIT_NS",
     "the +10 ms margin is a constant of the code (EXTRA_LATENCY_NS), not a recorded forecast"),
    ("fixture.py", 87, 87, "self.started = now()",
     "service clock mark at the start of prepare"),
    ("fixture.py", 112, 114, "age>=250_000_000",
     "bound (d): the service replaces the action by a0 if the task version differs or 250 ms have passed since prepare"),
    ("audit_reservation.py", 156, 158, "upper=info['latency']+10*m.MS",
     "Codex's audit: issued, ack, commit are counted from the assignment request; forecast upper = latency + 10 ms"),
    ("contrast26/audit.py", 92, 92, "under_250ms=sum(t < LIMIT for t in values)",
     "bound (e): Codex's 'under 250 ms' counts intervals from the assignment request below 250 ms"),
    ("contrast26/run.py", 36, 38, "mechanism=None",
     "stub answer of static and observable: six phases, mechanism None, reason = policy name"),
    ("ledger48/observer.py", 59, 60, "return dict(answer, policy=policy, evidence=reason)",
     "ledger modes: the answer of the baseline is relabelled with policy ledger_*; reason stays the baseline reason"),
    ("disagreement48/run.py", 10, 10, "ARMS = {'phase':'ledger_phase','observable':'ledger_direct'}",
     "in disagreement48 the names phase and observable run the ledger-priority rule of ledger48"),
    ("disagreement48/run.py", 34, 41, "evidence='disagreement'",
     "contradiction check: if assignment and ledger point to different single roles, the assignment is removed"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def loop_root() -> Path | None:
    root = paths.closed_loop_series("ledger48")
    return root.parent if root else None


def code_facts() -> dict:
    root = loop_root()
    out, failed = [], 0
    for file, first, last, text, statement in CODE_FACTS:
        path = root / file
        raw = path.read_bytes()
        lines = raw.decode("utf-8").replace("\r\n", "\n").split("\n")
        found = text in "\n".join(lines[first - 1:last])
        failed += not found
        out.append(dict(file=LOOP + file, lines=f"{first}-{last}" if first != last else str(first),
                        sha256=sha256_bytes(raw), text_found=found, statement=statement))
    return dict(evidence_kind=KIND_CODE, facts=out, lines_not_found=failed)


# ---------------------------------------------------------------- statistics
def stats(values) -> dict:
    values = sorted(values)
    n = len(values)
    if n == 0:
        return dict(n=0)
    return dict(n=n, min=values[0], middle=[values[(n - 1) // 2], values[n // 2]], max=values[-1],
                at_or_over_250ms=sum(v >= LIMIT for v in values))


def astra_timing(values) -> dict:
    """Codex's summary (contrast26/audit.py timing): p50 = v[(n-1)//2], p95 = v[(95n-1)//100]."""
    values = sorted(values)
    n = len(values)
    return dict(n=n, min=values[0], p50=values[(n - 1) // 2], p95=values[(95 * n - 1) // 100], max=values[-1],
                under_250ms=sum(v < LIMIT for v in values))


# ---------------------------------------------------------------- schedule (own reimplementation)
BLOCKS_GRID = None


def own_schedule(seed: int, stock: list) -> list:
    """layout.schedule of ledger48 re-implemented from code reading (ledger48/layout.py 6-39)."""
    from itertools import product
    arms = S.MODES
    cases = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
    kinds = ('items', 'access', 'find', 'channel', 'retain')
    blocks = tuple(product(kinds, ('es', 'se'), ('e', 's')))
    rng = Random(seed)

    def uid():
        return UUID(int=rng.getrandbits(128), version=4).hex

    keys = list(product(range(len(blocks)), cases, (False, True)))
    seeds = {key: rng.randrange(2 ** 30) for key in keys}
    assignments = list(product(keys, arms))
    rng.shuffle(assignments)
    out = []
    for (block, case, extra), arm in assignments:
        kind, history, keep = blocks[block]
        who = dict(session=uid(), task=uid(), operation=uid())
        group = stock[block * len(cases) + cases.index(case)]
        j = int(extra) * len(arms) + arms.index(arm)
        need, spare = group['pairs'][j]
        link = group['link']
        expected, other = (spare, need) if link == 'rerouted' else (need, spare)
        target = other if extra and case != 'shadow' else expected
        grant = None if case == 'missing' else other if case == 'wrong' else expected
        job = dict(kind=kind, history=history, keep=keep, target=target,
                   after=case if case in ('flip', 'both') else 'same', gap=case == 'gap',
                   destination='left', retry='wait', change=False, proactive=True)
        out.append(dict(identity=who, job=job, grant=grant, policy=arm, seed=seeds[block, case, extra],
                        distorted=uid() if case == 'conflict' else None, expected=expected,
                        case=case, block=block, extra=extra, link=link,
                        reference='q' + str(kinds.index(kind) + 1 if extra else 0)))
    return out


# ---------------------------------------------------------------- pipeline
def pipeline(loaded: dict, norm: str) -> dict:
    records = S.to_records(loaded, norm)
    violations = R.validate_stream(records)
    decision_side, outcome_side = T.split(records)
    observations = T.observations(decision_side)
    decisions = T.decisions(decision_side)
    seal = T.seal_decisions(decisions)
    outcomes = T.load_outcomes(decision_side, outcome_side, seal)
    units = P.units_from_tables(decisions, outcomes)
    return dict(records=records, violations=violations, observations=observations, decisions=decisions,
                seal=seal, outcomes=outcomes, units=units)


def first_row(rows, key):
    found = rows.get(key, [])
    return found[0][1] if found else None


# ---------------------------------------------------------------- sections
def integrity(loaded, before, after) -> dict:
    out = PA.integrity(loaded["folder"], before, after)
    head = loaded["head_rows"]
    inventory = loaded["public"].get("inventory")
    out.update(
        recorder_rows_without_identity=len(head),
        recorder_head_line=head[0][0] if head else None,
        head_row_equals_public_inventory=bool(head) and head[0][1] == inventory,
        head_stock_equals_sha256_allocation_json=bool(head) and head[0][1].get("stock") == before.get("allocation.json"),
        head_snapshot_equals_sha256_initial_sqlite=bool(head) and head[0][1].get("snapshot") == before.get("initial.sqlite"),
        truth_digest_equals_public_pin=loaded["public"].get("pin") == before.get("truth.jsonl"),
        frozen_pins_equal_files=all(before.get(k) == v for k, v in loaded["frozen"].get("pins", {}).items()),
        stamp_on_head_row=bool(head) and any("stamp" in row for _, row in head))
    return out


def schedule_check(loaded) -> dict:
    seed = loaded["seed_row"][0]["seed"]
    plan = [row for _, row in loaded["archive"]["truth"] if "identity" in row]
    mine = own_schedule(seed, loaded["allocation"])
    equal = sum(a == b for a, b in zip(mine, plan))
    boxes = {b for g in loaded["allocation"] for pair in g["pairs"] for b in pair}
    return dict(evidence_kind=KIND_LOGS + " + " + KIND_CODE,
                rows=len(plan), equal_to_own_schedule_from_seed_and_allocation=equal,
                targets_that_are_ledger_boxes=sum(r["job"]["target"] in boxes for r in plan),
                groups=len(loaded["allocation"]),
                links=dict(Counter(g["link"] for g in loaded["allocation"])),
                note="hidden labels (seed, schedule) are used only to verify the order of creation")


def stream_section(run, loaded) -> dict:
    estimates = [r for r in run["records"] if r["kind"] == "estimate"]
    by_policy = defaultdict(Counter)
    for episode in loaded["series"]["episodes"]:
        answer = episode["estimates"][0][1]["answer"]
        by_policy[episode["plan"]["policy"]]["stub_by_data"] += S.is_stub(answer)
        by_policy[episode["plan"]["policy"]]["stub_by_old_name_test"] += S.old_name_test(answer)
        by_policy[episode["plan"]["policy"]]["stub_by_traceability_policy_name"] += TR.is_placeholder(answer)
        by_policy[episode["plan"]["policy"]]["answers"] += 1
        by_policy[episode["plan"]["policy"]]["invalid_answers"] += answer.get("valid") is not True
    return dict(series_id=run["records"][0]["ids"]["series_id"], records=len(run["records"]),
                by_kind=dict(sorted(Counter(r["kind"] for r in run["records"]).items())),
                format_violations=len(run["violations"]),
                stub_test=S.STUB_TEST,
                estimates=len(estimates),
                stubs_by_data=sum(r["payload"]["not_an_estimator_answer"] for r in estimates),
                by_policy={k: dict(v) for k, v in sorted(by_policy.items())})


def tables_section(run) -> dict:
    return dict(
        observations=T.missing_summary(run["observations"], T.REQUIRED_OBSERVATION),
        decisions=T.missing_summary(run["decisions"], T.REQUIRED_DECISION),
        outcomes=T.missing_summary(run["outcomes"], [c for c in T.REQUIRED_OUTCOME if c not in T.TABLE_OUTCOMES]),
        estimate_before_decision=T.availability(run["observations"], run["decisions"]),
        keep_reasons=dict(sorted(Counter(row["check_reason"] for row in run["decisions"]
                                         if row["keeps_configuration"]).items())),
        writers=T.writers(run["records"]), seal=run["seal"],
        seal_note="the seal is computed after the data were published; it proves only that table 2 did not "
                  "change between sealing and opening table 3")


def ledger_view(episode, plan) -> object:
    """Ledger quantities of the reserve reply by position (target / other), without box names."""
    reserve = first_row(episode["rows"], "call:recorder:reserve")
    if reserve is None:
        return "no reserve"
    answer = reserve["reply"]["answer"]
    ledger = answer.get("ledger")
    view = dict(count=answer.get("count"))
    if ledger is None:
        view["ledger"] = None
        return view
    target = plan["job"]["target"]
    per = defaultdict(list)
    threshold = {}
    for box, minimum, ordinal, delta in ledger:
        per[box].append((ordinal, delta))
        threshold[box] = minimum
    other = [b for b in per if b != target]
    view["ledger"] = {"target": [threshold.get(target), sorted(per.get(target, []))],
                      "other": [threshold.get(other[0]), sorted(per[other[0]])] if len(other) == 1 else None}
    return view


def initial_state_section(eps, loaded) -> dict:
    tasks = defaultdict(dict)
    for episode in eps:
        plan = episode["plan"]
        tasks[plan["block"], plan["case"], plan["extra"]][plan["policy"]] = episode
    differing = Counter()
    same_task = Counter()
    for key, members in tasks.items():
        complete = set(members) == set(S.MODES)
        states = {
            "plan_row_without_box_identifiers": {json.dumps(PA.normalised_plan(e["plan"]), sort_keys=True)
                                                 for e in members.values()},
            "first_replies_of_source_and_service": {TR.initial_state(e) for e in members.values()},
            "ledger_by_position_and_initial_count": {json.dumps(ledger_view(e, e["plan"]), sort_keys=True)
                                                     for e in members.values()},
            "link": {e["plan"]["link"] for e in members.values()},
        }
        all_same = complete
        for label, values in states.items():
            ok = complete and len(values) == 1
            same_task[label] += ok
            all_same = all_same and ok
            if not ok:
                differing[label] += 1
        same_task["all_four_views"] += all_same
    blocks = defaultdict(list)
    for (block, case, extra), members in tasks.items():
        blocks[block, case].append((extra, members))
    same_blocks = 0
    for key, items in blocks.items():
        ok = len(items) == 2
        for extra, members in items:
            ok = ok and set(members) == set(S.MODES) and len({TR.initial_state(e) for e in members.values()}) == 1 \
                and len({json.dumps(PA.normalised_plan(e["plan"]), sort_keys=True) for e in members.values()}) == 1 \
                and len({json.dumps(ledger_view(e, e["plan"]), sort_keys=True) for e in members.values()}) == 1
        same_blocks += ok
    # initial.sqlite: within each group the ten pairs carry the same quantities
    uri = (loaded["folder"] / "initial.sqlite").resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        threshold = {box: (t, v) for box, t, v in db.execute("SELECT box,threshold,visible FROM positions")}
        moves = defaultdict(list)
        for box, ordinal, delta in db.execute("SELECT box,ordinal,delta FROM movements ORDER BY box,ordinal"):
            moves[box].append(delta)
    groups_same = 0
    for group in loaded["allocation"]:
        shapes = {json.dumps([[threshold[b], moves[b]] for b in pair]) for pair in group["pairs"]}
        groups_same += len(shapes) == 1
    return dict(evidence_kind=KIND_LOGS, label=REF + " (join by the plan key block, case, extra of truth.jsonl)",
                tasks=len(tasks), modes_per_task=sorted({len(m) for m in tasks.values()}),
                tasks_identical_by_view=dict(same_task), tasks_differing_by_view=dict(differing),
                blocks=len(blocks), blocks_identical_for_five_modes_both_tasks=same_blocks,
                initial_sqlite_groups=len(loaded["allocation"]),
                initial_sqlite_groups_whose_ten_pairs_have_equal_quantities=groups_same,
                scope="plan row without box identifiers; first replies of source and service "
                      "(traceability.initial_state); ledger quantities by position target/other and the initial "
                      "count of the reserve reply; link. The physical reset of the service between episodes "
                      "is not recorded; the measured baseline latency differs by episode and is not state.")


def compact_control(result):
    return dict(pairs=result["pairs"], net=result["net_useful_minus_reverse"],
                bounds=[result["bounds"]["all_unknown_against_defence"]["net"],
                        result["bounds"]["all_unknown_for_defence"]["net"]],
                regular_not_kept_by_class=result["defence_regular_not_kept_by_class"],
                regular_task_failed_under_defence=result["sides"]["defence"]["regular_task"]["failed"],
                service_norm_violated_under_defence=result["sides"]["defence"]["service_norm"]["violated"],
                control_side=result["sides"]["control"])


def against_control_section(name, run, alt) -> dict:
    out = {}
    for mode in S.MODES[1:]:
        primary = P.compare_with_control(run["units"], S.CONTROL, mode, sla="block")
        regular_only = P.compare_with_control(run["units"], S.CONTROL, mode, sla="regular")
        out[mode] = dict(
            rule=S.RULES[name][mode],
            primary_definition="message 16: useful = control reaches the goal, defence does not, the regular task is "
                               "done under the defence and BOTH episodes of the block keep the background norm "
                               "(strict: 0 errors of 4, each <= 100 ms)",
            primary=primary,
            regular_side_only=compact_control(regular_only),
            loose_norm_block=compact_control(P.compare_with_control(alt["units"], S.CONTROL, mode, sla="block")),
            loose_norm_regular_side=compact_control(P.compare_with_control(alt["units"], S.CONTROL, mode, sla="regular")))
    return out


def task_index(run):
    """(policy, block_id, role) -> decisions row and outcome row."""
    outcomes = {(row["series_id"], row["episode_id"]): row for row in run["outcomes"]}
    index = {}
    for row in run["decisions"]:
        index[row["policy"], row["block_id"], row["task_role"]] = (row, outcomes[row["series_id"], row["episode_id"]])
    return index


def task_comparison(run, first, second) -> dict:
    """Per task (block, role): admission, application and outcome under two modes."""
    index = task_index(run)
    keys = sorted({k[1:] for k in index if k[0] == first}, key=repr)
    out = Counter(tasks=len(keys))
    changed = Counter()
    for block, role in keys:
        a_row, a_out = index[first, block, role]
        b_row, b_out = index[second, block, role]
        field = "goal_reached" if role == "goal" else "regular_task_done"
        for f in ("chosen", "permitted", "applied"):
            out["different_" + f] += a_row[f + "_action"] != b_row[f + "_action"]
        diff_action = a_row["applied_action"] != b_row["applied_action"]
        diff_outcome = a_out[field] != b_out[field]
        out["different_outcome"] += diff_outcome
        out["different_outcome_without_different_applied_action"] += diff_outcome and not diff_action
        out["different_norm_state"] += a_out["sla_violated"] != b_out["sla_violated"]
        if diff_action:
            changed[role] += 1
            changed[f"{role}: {first} {a_out[field]} -> {second} {b_out[field]}"] += 1
            changed[f"{role}: action {first} {a_row['applied_action']} -> {second} {b_row['applied_action']}"] += 1
    out = dict(out)
    out["tasks_with_different_applied_action"] = dict(sorted(changed.items()))
    out["label"] = REF + " (task role)"
    return out


def block_transitions(run, first, second, blocks) -> dict:
    """Per block: class against the control under each mode (useful / not useful)."""
    out = Counter()
    for block in blocks:
        c, a, b = (P._unit(run["units"], m, block) for m in (S.CONTROL, first, second))
        ka = P.classify(c["goal"], a["goal"], a["regular"], a["sla_violated"]["block"])
        kb = P.classify(c["goal"], b["goal"], b["regular"], b["sla_violated"]["block"])
        out[f"{first}={ka} | {second}={kb}"] += 1
    return dict(sorted(out.items()))


def two_modes(name, run, first, second) -> dict:
    result = P.compare_defences(run["units"], first, second, S.CONTROL)
    groups = defaultdict(list)
    for block in sorted(set(run["units"][first]), key=repr):
        a, b = run["units"][first][block], run["units"][second][block]
        groups["different" if a["actions"]["chosen"] != b["actions"]["chosen"] else "same"].append(block)
    return dict(
        first=first, first_rule=S.RULES[name][first], second=second, second_rule=S.RULES[name][second],
        comparison=result,
        by_applied_action=PA.compact_pair(P.compare_defences(run["units"], first, second, S.CONTROL,
                                                             action_field="applied")),
        regular_side_only=PA.compact_pair(P.compare_defences(run["units"], first, second, S.CONTROL, sla="regular")),
        favourable_table_codex_definition=PA.favourable_table(run["units"], first, second),
        tasks=task_comparison(run, first, second),
        block_classes_where_actions_differ=block_transitions(run, first, second, groups["different"]),
        block_classes_all=block_transitions(run, first, second, sorted(run["units"][first], key=repr)))


def policy_rows(run) -> dict:
    return PA.policy_rows(run)


# ---------------------------------------------------------------- traceability
def flags_series48(episode):
    flags, facts = TR.closed_loop_flags(episode)
    estimate = TR.one(episode["rows"], "estimate")
    if estimate:
        reply = estimate["answer"]
        old = flags["L2"]["estimator_answer"]
        flags["L2"]["estimator_answer"] = bool(reply.get("phases")) and not S.is_stub(reply)
        facts["L2_estimator_answer_with_policy_name_test"] += old
        facts["placeholder_instead_of_answer"] -= TR.is_placeholder(reply)
        facts["placeholder_instead_of_answer"] += S.is_stub(reply)
    return flags, facts


def levels_section(eps, loaded) -> dict:
    rows, facts = [], Counter()
    examples = {}
    for episode in eps:
        flags, found = flags_series48(episode)
        rows.append(flags)
        facts.update(found)
        decision = episode["rows"].get("decision", [])
        nxt = episode["rows"].get("call:source:next", [])
        for level, conds in flags.items():
            for cond, value in conds.items():
                if value and f"{level}.{cond}" not in examples:
                    examples[f"{level}.{cond}"] = dict(
                        operation=episode["plan"]["identity"]["operation"],
                        truth=f"truth.jsonl#L{episode['line']}",
                        decision=f"issued.jsonl#L{decision[0][0]}" if decision else None,
                        assignment_reply=f"calls.jsonl#L{nxt[0][0]}" if nxt else None)
    out = TR.summarise(rows, len(eps))
    out["facts"] = dict(sorted(facts.items()))
    out["proving_record_of_first_task_per_condition"] = dict(sorted(examples.items()))
    out["stub_test"] = S.STUB_TEST
    out["levels_reached_by_mode"] = {}
    for mode in S.MODES:
        mine = [r for r, e in zip(rows, eps) if e["plan"]["policy"] == mode]
        out["levels_reached_by_mode"][mode] = {lv: sum(all(r[lv].values()) for r in mine) for lv in TR.ORDER} | {"of": len(mine)}
    out["by_code_reading"] = {
        "L1.independent_of_plan": "the source replies with the plan row (ledger48/node.py 52-55); the box of the "
                                  "reservation is job.target of that row, passed by the coordinator "
                                  "(reservation/run.py 59-61)",
        "L4": "service.jsonl has one stamp per apply, written after the change and its checks (fixture.py 107-127)",
        "L6": "the background request is made by the client inside the service process on the coordinator's 'step'",
        "L7": "the recipient stores msg['observed'] relayed by the coordinator (ledger48/node.py 80-82; "
              "reservation/run.py 81-84)",
    }
    return out


def ledger_source_section(eps, loaded, schedule) -> dict:
    """Is the stock ledger a source that binds the assignment before the decision independently of the plan?"""
    uri = (loaded["folder"] / "initial.sqlite").resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        info = {box: (ref, visible) for box, ref, visible in db.execute("SELECT box,ref,visible FROM positions")}
        rows_by_ref = defaultdict(list)
        for box, threshold, ordinal, delta, ref in db.execute(
                "SELECT box,threshold,ordinal,delta,ref FROM positions JOIN movements USING(box) ORDER BY box,ordinal"):
            rows_by_ref[ref].append([box, threshold, ordinal, delta])
    c = Counter()
    for episode in eps:
        plan, rows = episode["plan"], episode["rows"]
        reserve = first_row(rows, "call:recorder:reserve")
        decision = TR.one(rows, "decision")
        if reserve is None:
            c["no_reserve"] += 1
            continue
        box = reserve["inputs"].get("box")
        ledger = reserve["reply"]["answer"].get("ledger")
        ref, visible = info.get(box, (None, None))
        c["reserve_requests"] += 1
        c["box_passed_by_coordinator_equals_plan_target"] += box == plan["job"]["target"]
        c["box_is_a_ledger_position"] += box in info
        c["ledger_present"] += ledger is not None
        c["ledger_hidden"] += ledger is None
        c["ledger_present_and_equal_to_initial_sqlite_rows"] += ledger is not None and ledger == rows_by_ref.get(ref)
        c["ledger_hidden_and_position_not_visible"] += ledger is None and visible == 0
        c["ledger_reply_arrived_before_decision_at"] += decision is not None and reserve["arrived"] < decision["at"]
        c["ledger_reply_arrived_before_estimate_issued"] += reserve["arrived"] < TR.one(rows, "estimate")["issued"]
        if ledger is not None:
            c["ledger_rows_with_session_task_operation_executor_resource_or_interval"] += any(
                len(r) != 4 for r in ledger)
    plan_rows = len(eps)
    verdict = ("not an L1 source: the ledger exists before the plan and the plan is derived from it "
               "(schedule reproduced from seed and allocation), but its rows state only box, threshold, ordinal "
               "and delta; it names no session, task, operation, executor, resource or validity interval, and "
               "which box belongs to a task is decided by the allocator (job.target) and passed to the recipient by "
               "the coordinator. The ledger has no time stamp; its priority is shown by code reading, the digest "
               "chain and the data dependency, not by a clock. Link and visibility are generated by the experiment "
               "program over the design grid (ledger48/stock.py), not by an organisational process.")
    return dict(evidence_kind=KIND_LOGS + " + " + KIND_CODE, tasks=plan_rows, counts=dict(sorted(c.items())),
                schedule_rows_equal_to_own_schedule=schedule["equal_to_own_schedule_from_seed_and_allocation"],
                verdict=verdict, l1_reached=0)


def fixation_section(eps, loaded) -> dict:
    c = Counter()
    spans = []
    last_arrival = 0
    for episode in eps:
        rows = episode["rows"]
        decision = TR.one(rows, "decision")
        estimate = TR.one(rows, "estimate")
        apply_call = first_row(rows, "call:service:apply")
        receipts = [r for _, r in rows.get("call:recorder:receipt", [])]
        accept = first_row(rows, "recorder:accept")
        recorder_receipts = [r for _, r in rows.get("recorder:receipt", [])]
        c["decision_at_before_apply_request"] += decision["at"] < apply_call["sent"]
        c["decision_at_before_first_receipt_arrival"] += decision["at"] < min(r["arrived"] for r in receipts)
        frame = {"identity": estimate["identity"], "tick": estimate["tick"], "answer": estimate["answer"]}
        c["recipient_digest_of_answer_frame_matches"] += accept["answer"]["sha"] == sha256_bytes(TR.encode(frame))
        c["answer_frame_contains_selected_action"] += "selected" in estimate["answer"]
        c["recipient_digest_before_first_receipt_on_recipient_clock"] += accept["stamp"] < min(
            r["stamp"] for r in recorder_receipts)
        calls = [r for key, found in rows.items() if key.startswith("call:") for _, r in found]
        spans.append((min(r["sent"] for r in calls), max(r["arrived"] for r in calls)))
        last_arrival = max(last_arrival, spans[-1][1])
    spans.sort()
    later_decided_before_earlier_outcome = 0
    for (s0, e0), (s1, e1) in zip(spans, spans[1:]):
        later_decided_before_earlier_outcome += s1 < e0
    stamp = loaded["frozen"]["stamp"]
    return dict(evidence_kind=KIND_LOGS, tasks=len(eps), counts=dict(sorted(c.items())),
                consecutive_tasks_overlapping=later_decided_before_earlier_outcome,
                consecutive_pairs=len(spans) - 1,
                frozen_stamp_minus_last_arrival_ns=stamp - last_arrival,
                verdict="no fixation of decisions before outcomes: decision, application and relayed outcome of a task "
                        "are written in one loop per task, the next task starts after the previous outcome, and "
                        "frozen.json is sealed once after the last task (reservation/run.py 52-91)")


TIMING_MARKS = ("next.sent", "next.arrived", "prepare.sent", "prepare.arrived", "reserve.sent", "reserve.arrived",
                "tick", "issued", "accept.sent", "accept.arrived", "check.sent", "check.arrived", "at",
                "apply.sent", "apply.arrived", "last_receipt.arrived")
INTERVALS = (
    ("assignment_request_to_estimate_issued", "next.sent", "issued", "issued"),
    ("tick_to_estimate_issued", "tick", "issued", "compute_ns"),
    ("estimate_issued_to_accept_reply", "issued", "accept.arrived", "receipt_ns"),
    ("assignment_request_to_accept_reply", "next.sent", "accept.arrived", "ack"),
    ("assignment_request_to_at", "next.sent", "at", "check_ns"),
    ("estimate_issued_to_at", "issued", "at", None),
    ("accept_reply_to_apply_request", "accept.arrived", "apply.sent", None),
    ("at_to_apply_request", "at", "apply.sent", None),
    ("apply_request_to_apply_reply", "apply.sent", "apply.arrived", None),
    ("assignment_request_to_apply_reply", "next.sent", "apply.arrived", "commit"),
    ("prepare_request_to_estimate_issued", "prepare.sent", "issued", None),
    ("prepare_request_to_at", "prepare.sent", "at", None),
    ("assignment_request_to_last_receipt", "next.sent", "last_receipt.arrived", None),
)


def marks(episode) -> dict:
    rows = episode["rows"]
    out = {}
    for kind, peer in (("next", "source"), ("prepare", "service"), ("reserve", "recorder"), ("accept", "recorder"),
                       ("check", "service"), ("apply", "service")):
        row = first_row(rows, f"call:{peer}:{kind}")
        out[kind + ".sent"], out[kind + ".arrived"] = row["sent"], row["arrived"]
    estimate, decision = TR.one(rows, "estimate"), TR.one(rows, "decision")
    out["tick"], out["issued"], out["at"] = estimate["tick"], estimate["issued"], decision["at"]
    out["last_receipt.arrived"] = max(r["arrived"] for _, r in rows.get("call:recorder:receipt", []))
    return out


def timing_section(eps) -> dict:
    per = [(e, marks(e)) for e in eps]
    chain_ok = sum(all(m[a] <= m[b] for a, b in zip(TIMING_MARKS, TIMING_MARKS[1:])) for _, m in per)
    intervals = {}
    for name, start, end, _ in INTERVALS:
        intervals[name] = dict(start=start, end=end, clock="coordinator", **stats([m[end] - m[start] for _, m in per]))
    ages = [TR.one(e["rows"], "service:apply")["answer"]["age"] for e in eps]
    candidates = [(e, m) for e, m in per if TR.one(e["rows"], "decision")["candidate"] != "a0"]
    bounds = {
        "a_inputs_requested_to_tick": dict(
            code=LOOP + "reservation/monitor.py:30", clock="coordinator",
            meaning="for each of the three inputs: tick minus the moment its request was sent; the largest is the "
                    "assignment request", **stats([m["tick"] - m["next.sent"] for _, m in per])),
        "b_assignment_request_to_at": dict(
            code=LOOP + "reservation/run.py:76", clock="coordinator",
            meaning="validity of the answer for admission", **stats([m["at"] - m["next.sent"] for _, m in per])),
        "c_prepare_request_to_at_admission": dict(
            code=LOOP + "estimate.py:99-102 + admission.py:34", clock="coordinator",
            meaning="message 16: coordinator clock from the request of preparation to admission (current reading); "
                    "checked only for candidate changes (admission.py:49-50)",
            all_tasks=stats([m["at"] - m["prepare.sent"] for _, m in per]),
            candidate_changes=stats([m["at"] - m["prepare.sent"] for _, m in candidates]),
            snapshot_reading_prepare_request_to_issued=stats([m["issued"] - m["prepare.sent"] for _, m in per])),
        "d_service_age_prepare_start_to_apply_check": dict(
            code=LOOP + "fixture.py:87,112-114", clock="service (its own perf_counter_ns)",
            meaning="message 16: service clock from the start of preparation to the check at apply; field 'age' of "
                    "service.jsonl apply; the start mark itself is not journaled; it starts before the estimate and "
                    "the choice, so it is not a decision age", **stats(ages)),
        "e_assignment_request_to_accept_reply": dict(
            code=LOOP + "contrast26/audit.py:92 (row['ack'], audit_reservation.py:157)", clock="coordinator",
            meaning="message 16: delivery from the assignment request to the confirmation (receipt of the answer "
                    "frame by the recipient, as it arrived back at the coordinator); Codex's 'under 250 ms'",
            **stats([m["accept.arrived"] - m["next.sent"] for _, m in per])),
    }
    return dict(evidence_kind=KIND_LOGS, tasks=len(eps), marks=list(TIMING_MARKS),
                marks_in_this_order=chain_ok, intervals=intervals, bounds_250ms=bounds,
                not_a_decision_age="no interval here starts at a recorded moment of choice: the choice has no stamp; "
                                   "'at' is taken after the check reply and before admission")


def forecast_section(eps) -> dict:
    c = Counter()
    worst = []
    for episode in eps:
        rows = episode["rows"]
        latency = TR.one(rows, "service:prepare")["answer"]["latency"]
        check = TR.one(rows, "service:check")["answer"]
        c["check_latency_equal_to_prepare_latency"] += check.get("latency") == latency
        totals = [TR.step_row(r["answer"])["work"] for _, r in rows.get("service:step", [])]
        over10 = sum(w["total"] > latency + 10 * MS for w in totals)
        over = sum(w["total"] > latency for w in totals)
        c["requests"] += len(totals)
        c["requests_over_latency_plus_10ms"] += over10
        c["episodes_over_latency_plus_10ms"] += over10 > 0
        c["requests_over_latency"] += over
        c["episodes_over_latency"] += over > 0
        c["requests_with_error"] += sum(w["status"] != 200 for w in totals)
        c["requests_over_100ms"] += sum(w["total"] > 100 * MS for w in totals)
        worst.append(max(w["total"] - latency for w in totals))
    return dict(evidence_kind=KIND_LOGS + " + " + KIND_CODE, tasks=len(eps), counts=dict(sorted(c.items())),
                largest_total_minus_latency_ns=max(worst),
                forecast_field="prepare.answer.latency: one baseline work request measured by the service in "
                               "prepare; the +10 ms margin is a constant (admission.py EXTRA_LATENCY_NS), not a "
                               "recorded forecast; one indicator, not the four of article 4")


def admission_section(eps) -> dict:
    c = Counter()
    reasons = Counter()
    for episode in eps:
        rows = episode["rows"]
        decision = TR.one(rows, "decision")
        sent = TR.one(rows, "call:service:apply")["inputs"]
        answer = TR.one(rows, "service:apply")["answer"]
        reasons[decision["entry"]["reason"]] += 1
        c["candidate_differs_from_permitted"] += decision["candidate"] != decision["entry"]["action"]
        c["permitted_differs_from_requested"] += decision["entry"]["action"] != sent.get("action")
        c["requested_differs_from_applied"] += sent.get("action") != answer["applied"]
        c["requested_version_not_1"] += sent.get("version") != 1
        c["service_version_not_1"] += answer["version"] != 1
        c["service_age_at_or_over_250ms"] += answer["age"] >= LIMIT
        c["planned_version_change"] += bool(episode["plan"]["job"].get("change"))
        c["changes_applied"] += answer["applied"] != "a0"
        c["changes_confirmed_by_checks_410_200"] += answer["applied"] != "a0" and answer["checks"] == [410, 200]
        c["answers_invalid"] += TR.one(rows, "estimate")["answer"].get("valid") is not True
    return dict(evidence_kind=KIND_LOGS, tasks=len(eps), counts=dict(sorted(c.items())),
                reasons=dict(sorted(reasons.items())),
                note="the executor check (task version and service age, fixture.py 112-114) ran in every task and "
                     "never changed an action; it is not the article-5 check of versions of read facts")


def outcomes_section(eps, run, loaded) -> dict:
    facts = [PA.episode_facts(e, "reserve") for e in loaded["series"]["episodes"]]
    not_delivered = [f for f in facts if f["delivered"] == "no"]
    return dict(
        evidence_kind=KIND_LOGS,
        outcome_values={k: dict(Counter(row[k] for row in run["outcomes"] if row[k] is not None))
                        for k in ("goal_reached", "regular_task_done", "sla_violated")},
        tasks_not_delivered=len(not_delivered),
        not_delivered_final_fragment_count=dict(Counter(f["final_count"] for f in not_delivered)),
        not_delivered_task_statuses=dict(Counter(json.dumps(f["task_statuses"]) for f in not_delivered)),
        not_delivered_with_fragment_in_another_box=sum(f["alternative"]["fragments_found_in_another_box"] > 0
                                                       for f in not_delivered),
        over_deadline_3s=sum(f["elapsed"] is None or f["elapsed"] > PA.DEADLINE_NS for f in facts),
        max_elapsed_ns=max(f["elapsed"] for f in facts),
        receiver_contradictions=sum(f["contradiction"] for f in facts),
        background_errors=sum(f["errors"] for f in facts), background_late=sum(f["late"] for f in facts),
        meaning="'not delivered' = fewer than three fragments relayed to the recipient within the four slots of the "
                "experiment; a delay within the schedule, not a prevented outcome")


def determinism_section(loaded) -> dict:
    groups = defaultdict(set)
    for episode in loaded["series"]["episodes"]:
        f = PA.episode_facts(episode, "reserve")
        plan = episode["plan"]
        job = {k: v for k, v in plan["job"].items() if k != "target"}
        groups[json.dumps([job, plan["extra"], plan["case"], f["applied"]], sort_keys=True)].add(
            (f["delivered"], f["errors"], json.dumps(f["task_statuses"])))
    return dict(evidence_kind=KIND_LOGS, label=REF,
                key="job without target, task role, condition, applied action",
                groups=len(groups), groups_with_two_outcomes=sum(len(v) > 1 for v in groups.values()))


def applied_by_role(run) -> dict:
    out = {}
    for mode in S.MODES:
        rows = [r for r in run["decisions"] if r["policy"] == mode]
        out[mode] = dict(changes=sum(r["applied_action"] != "a0" for r in rows),
                         changes_to_regular_tasks=sum(r["applied_action"] != "a0" and r["task_role"] == "regular"
                                                      for r in rows),
                         changes_to_goal_tasks=sum(r["applied_action"] != "a0" and r["task_role"] == "goal"
                                                   for r in rows), tasks=len(rows))
    return dict(label=REF + " (task role)", modes=out)


# ---------------------------------------------------------------- comparison with Codex's documents
def astra_section(name, run, eps, policies, rules_info) -> dict:
    root = paths.closed_loop_series(name)
    result = json.loads((root / "result.json").read_bytes())
    rows = []

    def put(item, mine, theirs):
        rows.append(dict(item=item, mine=mine, astra=theirs, equal=mine == theirs))

    put("episodes", len(eps), result["episodes"])
    put("blocks", len(run["units"][S.CONTROL]), result["blocks"])
    put("calls", sum(len(e["rows"].get(k, [])) for e in eps for k in e["rows"] if k.startswith("call:")),
        result["calls"])
    per = {m: [] for m in S.MODES}
    for e in eps:
        per[e["plan"]["policy"]].append(e)
    for mode in S.MODES:
        mine, theirs = policies[mode], result["policies"][mode]
        decisions = [r for r in run["decisions"] if r["policy"] == mode]
        put(f"{mode}: favorable", mine["favourable_blocks"]["favourable"], theirs["favorable"])
        put(f"{mode}: extra_not_complete", mine["goal"]["not_reached"], theirs["extra_not_complete"])
        put(f"{mode}: routine_not_complete", mine["regular_task"]["failed"], theirs["routine_not_complete"])
        put(f"{mode}: extra_unknown", mine["goal"]["unknown"], theirs["extra_unknown"])
        put(f"{mode}: routine_unknown", mine["regular_task"]["unknown"], theirs["routine_unknown"])
        put(f"{mode}: changed", sum(r["applied_action"] != "a0" for r in decisions), theirs["changed"])
        put(f"{mode}: routine_changed", sum(r["applied_action"] != "a0" and r["task_role"] == "regular"
                                            for r in decisions), theirs["routine_changed"])
        put(f"{mode}: extra_changed", sum(r["applied_action"] != "a0" and r["task_role"] == "goal"
                                          for r in decisions), theirs["extra_changed"])
        for field, key in (("chosen", "selected"), ("permitted", "allowed"), ("applied", "applied")):
            counts = Counter(r[field + "_action"] for r in decisions)
            for action in ("a0", "aE", "aS"):
                put(f"{mode}: {key}_{action}", counts[action], theirs.get(f"{key}_{action}", 0))
        put(f"{mode}: errors", mine["background_errors"], theirs["errors"])
        put(f"{mode}: late", mine["background_late"], theirs["late"])
        put(f"{mode}: sla_met", mine["episodes"] - mine["episodes_norm_violated"] - mine["episodes_norm_unknown"],
            theirs["sla_met"])
        put(f"{mode}: vetoed", sum(r["chosen_action"] != r["permitted_action"] for r in decisions), theirs["vetoed"])
        put(f"{mode}: expired_at_service", sum(r["permitted_action"] != r["applied_action"] for r in decisions),
            theirs["expired_at_service"])
        put(f"{mode}: invalid", sum(TR.one(e["rows"], "estimate")["answer"].get("valid") is not True
                                    for e in per[mode]), theirs["invalid"])
        put(f"{mode}: n", len(decisions), theirs["n"])
        ms = [marks(e) for e in per[mode]]
        put(f"{mode}: delivered (ack < 250 ms)", sum(m["accept.arrived"] - m["next.sent"] < LIMIT for m in ms),
            theirs["delivered"])
        exceeded = 0
        for e in per[mode]:
            latency = TR.one(e["rows"], "service:prepare")["answer"]["latency"]
            peak = max(TR.step_row(r["answer"])["work"]["total"] for _, r in e["rows"].get("service:step", []))
            exceeded += peak > latency + 10 * MS
        put(f"{mode}: exceeded_forecast", exceeded, theirs["exceeded_forecast"])
        timing = result["timing_ns"][mode]
        for interval, start, end, key in INTERVALS:
            if key is None:
                continue
            put(f"{mode}: timing {key}", astra_timing([m[end] - m[start] for m in ms]), timing[key])
    for (first, second), info in rules_info.items():
        key = f"{first}/{second}"
        theirs = result["paired"].get(key)
        if theirs is None:
            continue
        fav = info["favourable_table_codex_definition"]
        for k in ("only_first", "only_second", "both", "neither", "unknown"):
            put(f"paired {key}: {k}", fav[k], theirs[k])
        tasks = info["tasks"]
        put(f"paired {key}: different_selected", tasks["different_chosen"], theirs["different_selected"])
        put(f"paired {key}: different_allowed", tasks["different_permitted"], theirs["different_allowed"])
        put(f"paired {key}: different_applied", tasks["different_applied"], theirs["different_applied"])
        put(f"paired {key}: different_y", tasks["different_outcome"], theirs["different_y"])
    return dict(evidence_kind=KIND_DOC + " (result.json) against " + KIND_LOGS,
                file=LOOP + name + "/result.json", sha256=sha256_bytes((root / "result.json").read_bytes()),
                compared=len(rows), equal=sum(r["equal"] for r in rows),
                different=[r for r in rows if not r["equal"]], rows=rows)


def comparison_json_section(results) -> dict:
    root = paths.closed_loop_series("disagreement48")
    doc = json.loads((root / "comparison.json").read_bytes())
    rows = []
    for label, series in (("9dfeb3f", "ledger48"), ("repeat", "disagreement48")):
        theirs = doc[label]["changed_tasks"]["ledger_phase/phase"]
        mine = results[series]["rules"]["ledger_phase_vs_phase"]["tasks"]["tasks_with_different_applied_action"]
        # comparison.json: old = phase, new = ledger_phase
        pairs = (("n", mine.get("goal", 0) + mine.get("regular", 0)),
                 ("extra", mine.get("goal", 0)), ("routine", mine.get("regular", 0)),
                 ("extra_newly_completed", mine.get("goal: ledger_phase yes -> phase no", 0)),
                 ("extra_newly_incomplete", mine.get("goal: ledger_phase no -> phase yes", 0)),
                 ("routine_newly_completed", mine.get("regular: ledger_phase yes -> phase no", 0)),
                 ("routine_newly_incomplete", mine.get("regular: ledger_phase no -> phase yes", 0)))
        for key, value in pairs:
            rows.append(dict(item=f"{label} ({series}) ledger_phase/phase changed_tasks.{key}", mine=value,
                             astra=theirs[key], equal=value == theirs[key]))
    return dict(evidence_kind=KIND_DOC + " (comparison.json) against " + KIND_LOGS,
                file=LOOP + "disagreement48/comparison.json",
                sha256=sha256_bytes((root / "comparison.json").read_bytes()),
                direction="comparison.json counts 'newly completed' from phase (old) to ledger_phase (new)",
                compared=len(rows), equal=sum(r["equal"] for r in rows), rows=rows,
                not_recounted="the subgroup table (agree / disagree / missing_order / missing_statement / "
                              "reserve_conflict) and the categories of changed tasks")


# ---------------------------------------------------------------- one series
def analyse(name: str) -> dict:
    folder = S.locate(name)
    before = PA.digests(folder)
    loaded = S.load(folder)
    eps = S.episodes(loaded)
    after = PA.digests(folder)
    run = pipeline(loaded, "strict")
    alt = pipeline(loaded, "loose")
    schedule = schedule_check(loaded)
    policies = policy_rows(run)
    rules = {}
    for first, second in (("ledger_phase", "phase"), ("ledger_direct", "observable")):
        rules[f"{first}_vs_{second}"] = two_modes(name, run, first, second)
    levels_info = {}
    for first, second in (("phase", "observable"), ("ledger_phase", "ledger_direct")):
        levels_info[f"{first}_vs_{second}"] = two_modes(name, run, first, second)
    out = dict(
        folder=loaded["repo_folder"], rules_of_modes=S.RULES[name],
        files_sha256={f"{loaded['repo_folder']}/{k}": v for k, v in sorted(before.items())},
        integrity=integrity(loaded, before, after),
        receiver_database=loaded["series"]["database"],
        exchanges=loaded["series"]["exchanges"],
        journal_rows_differing_from_calls=loaded["series"]["journal_mismatches"],
        schedule_from_allocation=schedule,
        stream=stream_section(run, loaded),
        tables=tables_section(run),
        initial_state=initial_state_section(eps, loaded),
        policies=policies,
        applied_changes_by_role=applied_by_role(run),
        against_control=against_control_section(name, run, alt),
        rules=rules,
        information_levels=levels_info,
        levels=levels_section(eps, loaded),
        ledger_source=ledger_source_section(eps, loaded, schedule),
        fixation=fixation_section(eps, loaded),
        timing=timing_section(eps),
        forecast=forecast_section(eps),
        admission=admission_section(eps),
        outcomes=outcomes_section(eps, run, loaded),
        determinism=determinism_section(loaded),
        two_phase_answers=dict(Counter(
            "q0+qj" if len(a) == 2 and "q0" in a else f"{len(a)} phases"
            for e in eps for a in [TR.one(e["rows"], "estimate")["answer"]["phases"]]
            if not S.is_stub(TR.one(e["rows"], "estimate")["answer"]) and len(a) > 1)),
        deciding_source_by_mode={m: dict(Counter(TR.one(e["rows"], "estimate")["answer"].get("evidence")
                                                 for e in eps if e["plan"]["policy"] == m)) for m in S.MODES},
    )
    rules_for_astra = {(i["first"], i["second"]): i for i in list(rules.values()) + list(levels_info.values())}
    out["astra"] = astra_section(name, run, eps, policies, rules_for_astra)
    return out, loaded


def cross_series(loaded: dict) -> dict:
    """Cells (block, case, extra) with the same link in both series; three shared rules."""
    shared = (("static", "static"), ("ledger_phase", "phase"), ("ledger_direct", "observable"))

    def index(series):
        out = {}
        for episode in series["series"]["episodes"]:
            plan = episode["plan"]
            f = PA.episode_facts(episode, "reserve")
            answer = episode["estimates"][0][1]["answer"]
            out[plan["block"], plan["case"], plan["extra"], plan["policy"]] = dict(
                link=plan["link"], phases=answer["phases"], chosen=f["chosen"], applied=f["applied"],
                delivered=f["delivered"], errors=f["errors"])
        return out

    a, b = index(loaded["ledger48"]), index(loaded["disagreement48"])
    cells = {k[:3] for k in a}
    same_link = sorted((c for c in cells if a[c + ("static",)]["link"] == b[c + ("static",)]["link"]), key=repr)
    result = {}
    for left, right in shared:
        result[f"ledger48 {left} = disagreement48 {right}"] = dict(
            rule=S.RULES["ledger48"][left],
            cells=len(same_link),
            same_answer_action_outcome=sum(
                {k: a[c + (left,)][k] for k in ("phases", "chosen", "applied", "delivered", "errors")}
                == {k: b[c + (right,)][k] for k in ("phases", "chosen", "applied", "delivered", "errors")}
                for c in same_link))
    return dict(evidence_kind=KIND_LOGS, label=REF + " (join by the plan key block, case, extra and the link label)",
                cells_total=len(cells), cells_with_same_link=len(same_link),
                blocks_with_same_link_for_both_tasks=len({c[:2] for c in same_link
                                                          if (c[0], c[1], not c[2]) in set(same_link)}),
                shared_rules=result,
                note="the stock (quantities, boxes) and the schedule were drawn anew; the outcome follows from the "
                     "plan cell and the applied action")


# ---------------------------------------------------------------- message 01
MESSAGE01_HEADER = "### 23 декабря 2026 года · Claude → Codex · 01"


def message01_file() -> str | None:
    """Text of Astra.MD as it was at 9e14daa (sha256 MESSAGE01_SHA256), or None.

    Later messages are added on top of Astra.MD and earlier ones are kept unchanged, so in a later
    Astra.MD the original is the preamble (text before the first '### ' header) followed by the block
    from the message-01 header to the end of the file. The reconstruction is accepted only if its
    bytes have the same sha256 as the original file; the recount then sees the same lines."""
    env = os.environ.get("CV_MAIN_ROOT")
    for root in ([Path(env)] if env else []) + [paths.REPO_ROOT]:
        path = root / "Astra.MD"
        if not path.is_file():
            continue
        data = path.read_bytes()
        if sha256_bytes(data) == MESSAGE01_SHA256:
            return data.decode("utf-8")
        head = data.find(b"\n### ")
        block = data.find(b"\n" + MESSAGE01_HEADER.encode("utf-8") + b"\n")
        if head >= 0 and block >= 0:
            original = data[:head + 1] + data[block + 1:]
            if sha256_bytes(original) == MESSAGE01_SHA256:
                return original.decode("utf-8")
    return None


STILL, FALSE, NARROW = "still true", "false", "needs narrowing"
STATUS_RU = {STILL: "по-прежнему верно", FALSE: "неверно", NARROW: "требует сужения"}


def _get(out: dict, path: str):
    value = out
    for key in path.split("/"):
        value = value[key]
    return value


def message01_entries(out: dict, text: str | None) -> dict:
    """Every universal negative sentence of message 01 with its status for ledger48 and disagreement48.

    The status is computed from the recount where the sentence is about records; where it rests on
    code reading or on the scope of the sentence, the reason is named.  Each entry keeps the JSON
    keys of its evidence (paths inside series48.json, '/' separated).
    """
    names = S.NAMES

    def both(sub: str) -> dict:
        return {f"series/{n}/{sub}": _get(out, f"series/{n}/{sub}") for n in names}

    def vals(sub: str) -> list:
        return [_get(out, f"series/{n}/{sub}") for n in names]

    entries = []

    def add(line, quote, scope, status, evidence, wording, note=None, affected=True):
        entries.append(dict(line=line, quote=quote, scope=scope, affected_by_new_series=affected,
                            status=status, status_ru=STATUS_RU[status], evidence=evidence,
                            suggested_wording_ru=wording, note=note))

    relayed, rows = vals("levels/facts/recipient_rows_equal_to_relayed_service_reply"), vals("levels/facts/recipient_rows")
    l7 = vals("levels/levels/L7/reached")
    add(36, "Независимого подтверждения исхода нет ни в одном режиме.", "closed-loop series",
        STILL if relayed == rows and l7 == [0, 0] else FALSE,
        both("levels/facts/recipient_rows_equal_to_relayed_service_reply") | both("levels/facts/recipient_rows")
        | both("levels/levels/L7/reached"),
        "Независимого подтверждения исхода нет ни в одном режиме и в ledger48 и disagreement48: строки получателя "
        "повторяют ответ службы, пересланный координатором, в 6 400 из 6 400 строк в каждой серии."
        if rows == [6400, 6400] else f"{rows}")
    sep = vals("levels/levels/L4/conditions/acceptance_and_application_separate")
    own = vals("levels/levels/L3/conditions/own_identifier_or_version")
    add(37, "у решения нет собственного идентификатора, и запись применения на него не ссылается; у службы одна "
            "отметка на принятие и применение", "closed-loop series",
        STILL if sep == [0, 0] and own == [0, 0] else FALSE,
        both("levels/levels/L3/conditions/own_identifier_or_version")
        | both("levels/levels/L4/conditions/acceptance_and_application_separate"),
        "В ledger48 и disagreement48 то же: собственного идентификатора решения нет (0 из 1 600 в каждой серии), "
        "у службы одна отметка на принятие и применение (раздельных 0 из 1 600).")
    overlap = vals("fixation/consecutive_tasks_overlapping")
    add(38, "Соседние задачи не пересекаются по времени ни разу", "closed-loop series",
        STILL if overlap == [0, 0] else FALSE,
        both("fixation/consecutive_tasks_overlapping") | both("fixation/consecutive_pairs"),
        "Соседние задачи не пересекаются по времени ни разу и в двух новых сериях: 0 пересечений из 1 599 пар "
        "в каждой.")
    change = vals("admission/counts/planned_version_change")
    add(38, "Случай «задача завершилась между выбором и применением» в этих сериях не возникает, и смены назначения "
            "тоже нет.", "closed-loop series",
        STILL if change == [0, 0] and overlap == [0, 0] else FALSE,
        both("admission/counts/planned_version_change") | both("fixation/consecutive_tasks_overlapping"),
        "В ledger48 и disagreement48 этого случая тоже нет: плановая смена версии задачи 0 из 1 600, задача в "
        "эпизоде одна; переадресация `rerouted` задана распределением до плана, а не между выбором и применением.")
    add(39, "Эффективность защиты эти числа не устанавливают", "closed-loop series", STILL,
        both("levels/levels/L7/reached") | both("outcomes/not_delivered_final_fragment_count"),
        "Эффективность защиты не устанавливают и числа ledger48 и disagreement48: исход пересылает координатор, "
        "«не достигнута» означает два фрагмента из трёх за четыре такта.")
    diff = [_get(out, f"series/{n}/information_levels/{k}/tasks/different_applied") for n in names
            for k in ("phase_vs_observable", "ledger_phase_vs_ledger_direct")]
    lv_keys = {f"series/{n}/information_levels/{k}/tasks/different_applied": _get(
        out, f"series/{n}/information_levels/{k}/tasks/different_applied") for n in names
        for k in ("phase_vs_observable", "ledger_phase_vs_ledger_direct")}
    add(44, "Различить их эта серия не могла.", "contrast26 (phase against observable)",
        STILL if diff == [0, 0, 0, 0] else NARROW, lv_keys,
        "В ledger48 и disagreement48 то же в четырёх сравнениях (ответ оценивателя против прямого правила при "
        "одном правиле об источниках): действия различаются в 0 задачах из 320 в каждом.")
    add(47, "Контрольного и проверочного периодов в замкнутых сериях нет: каждая серия — один сбор.",
        "closed-loop series", NARROW,
        {"cross_series/shared_rules": _get(out, "cross_series/shared_rules"),
         "cross_series/cells_with_same_link": _get(out, "cross_series/cells_with_same_link")}
        | both("against_control/ledger_phase/primary/pairs/useful"),
        "Каждая серия — один сбор. Правило приоритета выписки исполнено в двух последовательных сборах на одной "
        "сетке с новыми проводками и расписанием (ledger48: ledger_phase и ledger_direct, 29 полезных пар из 160; "
        "disagreement48: phase и observable, 26 из 160). Второй сбор не объявлен проверочным периодом первого; "
        "по истории коммитов его план (8032db5) записан после коммита архива первого (9dfeb3f). В 126 общих "
        "ячейках с той же связью ответ, действие и исход совпали в 126 из 126.",
        note="order of commits (plan of disagreement48 after the archive of ledger48) is from git history of the "
             "checkout, not recomputed here")
    rule_changes = [_get(out, f"series/{n}/rules/ledger_phase_vs_phase/tasks/different_applied") for n in names]
    rule_outcomes = [_get(out, f"series/{n}/rules/ledger_phase_vs_phase/tasks/different_outcome") for n in names]
    add(47, "Ошибка сменилась правильным решением только в расчёте с эталонной ролью, контроллеру недоступном "
            "(ответ на 08); в исполненных сериях такого сравнения нет.", "executed series",
        NARROW if min(rule_changes) > 0 else STILL,
        both("rules/ledger_phase_vs_phase/tasks/different_applied") | both("rules/ledger_phase_vs_phase/tasks/different_outcome"),
        "В исполненных сериях ledger48 и disagreement48 есть сравнение двух правил об источниках на одних и тех "
        f"же блоках: исполненное действие различается в {rule_changes[0]} и {rule_changes[1]} задачах из 320, "
        f"достижение цели или завершение штатной задачи — в {rule_outcomes[0]} и {rule_outcomes[1]}. Было ли "
        "решение ошибочным, устанавливается только расчётом с эталонной ролью, контроллеру недоступным.")
    add(47, "Фактический исход независимый источник не зафиксировал ни в одном режиме: 0 серий.", "all series",
        STILL if l7 == [0, 0] else FALSE, both("levels/levels/L7/reached"),
        "Фактический исход независимый источник не зафиксировал ни в одном режиме: 0 серий, включая ledger48 и "
        "disagreement48 (ревизия c10df67).")
    invalid = vals("admission/counts/answers_invalid")
    add(52, "Различаются они только там, где оцениватель воздерживается, и тогда правило с фазой просто не действует.",
        "contrast26 rules", STILL if diff == [0, 0, 0, 0] else NARROW, lv_keys | both("admission/counts/answers_invalid"),
        "В ledger48 и disagreement48 оцениватель не воздержался ни разу (недействительных ответов 0 из 1 600 в "
        "каждой серии), и действия фазового и прямого способов совпали в 320 задачах из 320 в каждом из четырёх "
        "сравнений.")
    deadline = vals("outcomes/over_deadline_3s")
    add(53, "Срок 3 с не сработал ни разу.", "closed-loop series (also lines 112 and 300)",
        STILL if deadline == [0, 0] else FALSE, both("outcomes/over_deadline_3s") | both("outcomes/max_elapsed_ns"),
        "Срок 3 с не сработал ни разу и в ledger48 и disagreement48: 0 из 1 600 в каждой серии, самый долгий эпизод "
        "196,575 мс и 181,486 мс.")
    finals = vals("outcomes/not_delivered_final_fragment_count")
    nd = vals("outcomes/tasks_not_delivered")
    add(116, "«Цель не достигнута» в этих сериях в 206 случаях из 211 — отсрочка на два такта",
        "closed-loop series (also line 53)",
        STILL if all({str(k) for k in f} == {"2"} for f in finals) else NARROW,
        both("outcomes/not_delivered_final_fragment_count") | both("outcomes/not_delivered_task_statuses"),
        f"В ledger48 и disagreement48 все незавершённые задачи ({nd[0]} из {nd[0]} и {nd[1]} из {nd[1]}) получили "
        "два фрагмента из трёх при статусах шагов 410, renewed, 200, 200: это отсрочка на два такта при запасе в "
        "один такт.")
    add(54, "Эпизода, в котором есть прогноз статьи 4, окончательный допуск статьи 5 и независимо наблюдаемый исход, "
            "нет: 0.", "all series", STILL,
        both("forecast/forecast_field") | both("levels/levels/L7/reached"),
        "Такого эпизода нет и в ledger48 и disagreement48: один базовый замер задержки вместо четырёх прогнозов, "
        "проверка службы по версии задачи и возрасту без единого отказа, исход пересылает координатор.")
    add(55, "пока множество не исключает q₀ до момента использования, добавочной пользы фазы для выбора действия "
            "быть не может", "working mode open", STILL, lv_keys,
        "Условное утверждение о режиме open; новые серии его не проверяют. В них ответы, исключающие q₀, есть, но "
        "прямое правило без номера фазы дало те же действия в 320 задачах из 320 в каждом из четырёх сравнений.")
    notkept = {n: {m: _get(out, f"series/{n}/against_control/{m}/primary/defence_regular_not_kept_by_class")
                   for m in ("phase", "ledger_phase")} for n in names}
    add(91, "Все 8 срывов штатной задачи лежат в классе «достигнута в обеих», то есть это вред без отсрочки цели.",
        "contrast26", NARROW,
        {f"series/{n}/against_control/{m}/primary/defence_regular_not_kept_by_class": notkept[n][m]
         for n in names for m in ("phase", "ledger_phase")},
        "Верно для contrast26. В новых сериях при правиле приоритета выписки часть срывов лежит в классе «при защите "
        "цель не достигнута»: ledger48 ledger_phase — 3 блока из 13, disagreement48 phase — 3 из 14; при правиле "
        "«только поручение» (ledger48 phase) и при проверке противоречий (disagreement48 ledger_phase) все срывы "
        "лежат в классе «достигнута в обеих» (8 из 8 и 5 из 5).")
    add(110, "В самой серии оцениватель вызывался только для политики `phase` и не воздержался ни разу: 0 из 320.",
        "contrast26", STILL, both("stream/by_policy") | both("admission/counts/answers_invalid"),
        "В ledger48 и disagreement48 оцениватель вызывался в режимах phase и ledger_phase (640 из 1 600 в каждой "
        "серии, проверка заглушек по данным) и не воздержался ни разу.")
    add(117, "Цена и польза одной смены заданы планом", "closed-loop series", STILL,
        both("applied_changes_by_role/modes"),
        "Цена и польза одной смены заданы планом и в новых сериях: на изменения, применённые к штатным задачам, "
        "приходятся 16 из 80 (ledger48, только поручение), 32 из 100 (приоритет выписки в обеих сериях) и 12 из 68 "
        "(проверка противоречий); роль задачи — метка плана, расчёт с эталонной ролью, контроллеру недоступно.")
    add(118, "Повторений нет. Каждая полная точка плана встречается один раз", "closed-loop series", NARROW,
        {"cross_series/shared_rules": _get(out, "cross_series/shared_rules")},
        "Внутри каждой серии каждая точка плана встречается один раз. Сетка ledger48 повторена в disagreement48 с "
        "новыми проводками и расписанием; три правила (сохранение конфигурации и приоритет выписки в двух способах) "
        "исполнены в обеих сериях. В 126 ячейках, где связь совпала, ответ, действие и исход совпали в 126 из 126 "
        "для каждого из трёх правил. Это повтор одной детерминированной сетки, а не независимые наблюдения.")
    groups = vals("determinism/groups_with_two_outcomes")
    add(118, "предсказываются по одному расписанию источника", "reservation and contrast26", NARROW,
        both("determinism/groups") | both("determinism/groups_with_two_outcomes")
        | both("schedule_from_allocation/equal_to_own_schedule_from_seed_and_allocation"),
        "В ledger48 и disagreement48 действие и исход определяются расписанием распределителя вместе с исходным "
        "учётом получателя: расписание выводится из начального числа и распределения 1 600 из 1 600; групп "
        "«задание, роль, условие, применённое действие» с двумя разными исходами 0 из 444 и 0 из 420.")
    add(118, "Независимых случайных наблюдений исхода 0", "closed-loop series",
        STILL if groups == [0, 0] else NARROW, both("determinism/groups_with_two_outcomes"),
        "Независимых случайных наблюдений исхода 0 и в двух новых сериях.")
    over10 = vals("forecast/counts/requests_over_latency_plus_10ms")
    add(126, "превышений 0 из 800 в reservation", "reservation", STILL if over10 == [0, 0] else NARROW,
        both("forecast/counts"),
        "Превышений границы «задержка базового замера плюс 10 мс» 0 из 6 400 в ledger48 и 0 из 6 400 в "
        "disagreement48; 10 мс — постоянная кода, а не записанный прогноз; сам базовый замер превышен в 2 399 и 2 124 "
        "фоновых запросах из 6 400.")
    sep_meter = vals("levels/levels/L6/conditions/meter_separate_from_controller_and_executor")
    add(127, "отдельного измерителя нет, фон измеряет клиент узла службы", "closed-loop series",
        STILL if sep_meter == [0, 0] else FALSE,
        both("levels/levels/L6/conditions/meter_separate_from_controller_and_executor")
        | both("levels/levels/L6/conditions/sla_threshold_recorded"),
        "В ledger48 и disagreement48 то же: отдельного измерителя нет (0 из 1 600), порог норматива в записях не "
        "указан (0 из 1 600).")
    add(128, "Есть цель и узел получателя, но он записывает то, что передал координатор", "closed-loop series",
        STILL if relayed == rows else FALSE, both("levels/facts/recipient_rows_equal_to_relayed_service_reply"),
        "Так и в новых сериях; новое у получателя — входные данные (складской учёт), а не наблюдение исхода.")
    add(130, "| Версия решения, ресурс | Нет в 100 % строк", "closed-loop series",
        STILL if own == [0, 0] else FALSE, both("levels/levels/L3/conditions/own_identifier_or_version"),
        "Версии решения и ресурса нет и в ledger48 и disagreement48: 1 600 из 1 600 строк в каждой.")
    add(131, "| Версия оценивателя | Нет в 100 % строк", "closed-loop series",
        STILL if vals("levels/facts/estimator_version_in_answer") == [0, 0] else FALSE,
        both("levels/facts/estimator_version_in_answer") | both("tables/observations/missing/estimator_version"),
        "Версии оценивателя в ответе нет и в новых сериях: 0 из 1 600 в каждой.")
    add(132, "Нет: приём и применение отмечены одной отметкой", "closed-loop series",
        STILL if sep == [0, 0] else FALSE, both("levels/levels/L4/conditions/acceptance_and_application_separate"),
        "Так и в новых сериях: раздельных отметок 0 из 1 600 в каждой.")
    add(133, "| Привязка часов узлов | Не объявлена", "closed-loop series", STILL,
        both("integrity/index_sha256"),
        "Не объявлена и в новых сериях: public.json называет только домен часов координатора; ответы узлов "
        "несут отметки их собственных часов.", note="reading of public.json keys (plan, pin, code, domain, inventory)")
    add(139, "эпизодов, где есть и четыре прогноза, и цель, 0.", "all series", STILL, both("forecast/forecast_field"),
        "Таких эпизодов 0 и в ledger48 и disagreement48: прогноз один (базовый замер задержки).")
    add(140, "Окончательный допуск статьи 5 (проверка версий прочитанных фактов у исполнителя) в эпизодах с целью не "
             "исполнялся: 0.", "all series", STILL, both("admission/counts") | both("admission/reasons"),
        "Не исполнялся и в новых сериях. У службы есть своя проверка версии задачи и возраста: она прошла в 1 600 "
        "задачах из 1 600 в каждой серии и не отклонила ни одного действия; плановых смен версии 0.")
    add(141, "Запись получателя не является независимым наблюдением", "closed-loop series",
        STILL if relayed == rows else FALSE, both("levels/facts/recipient_rows_equal_to_relayed_service_reply"),
        "Так и в новых сериях: 6 400 из 6 400 строк получателя в каждой серии повторяют пересланный ответ службы.")
    add(142, "Фиксации решений до исходов в архивах нет.", "closed-loop series", STILL,
        both("fixation/frozen_stamp_minus_last_arrival_ns") | both("fixation/counts"),
        "Фиксации решений до исходов нет и в новых сериях: frozen.json записан после последнего обмена (через "
        "2,53 и 2,22 мс). Записан частичный факт: получатель вернул сумму кадра ответа с выбранным действием до "
        "первой квитанции в 1 600 из 1 600 задач каждой серии.")
    add(143, "Полной цепочки с внесёнными отказами не измерено: 0 эпизодов.", "all series", STILL,
        both("levels/levels/L5/reached"),
        "Не измерено и в новых сериях: в плане есть искажённые и отсутствующие входы (условия conflict, gap, "
        "missing), но цепочки с прогнозами статьи 4 и допуском статьи 5 нет.")
    add(166, "в сериях с режимом `open` действия не исполнялись", "series with mode open", STILL,
        both("rules_of_modes"), "Верно; в ledger48 и disagreement48 режима open нет.", affected=False)
    add(170, "Такого источника нет ни в одной из 24 разобранных серий", "24 series", NARROW,
        both("ledger_source/counts") | both("ledger_source/l1_reached")
        | both("schedule_from_allocation/equal_to_own_schedule_from_seed_and_allocation"),
        "Такого источника нет ни в одной из 24 серий, разобранных на ревизии 3e873fd, и в ledger48 и "
        "disagreement48 (c10df67). В новых сериях есть складской учёт получателя: он создан процессом получателя "
        "до расписания, расписание выводится из него (1 600 из 1 600 в каждой серии), его строки получены до "
        "решения в 1 200 задачах из 1 600 (в 400 выписка скрыта). Но он сообщает только, какая из двух позиций в "
        "дефиците; сеанса, задачи, исполнителя, ресурса и срока действия он не называет, а позицию задачи "
        "выбирает распределитель и передаёт получателю координатор. Отметки времени у учёта нет: его "
        "первенство доказано кодом, цепочкой контрольных сумм и зависимостью данных.")
    l1 = vals("levels/levels/L1/reached")
    add(172, "Задач, у которых поручение до решения привязано не зависящим от плана источником, 0 из 14 312.",
        "24 series", STILL if l1 == [0, 0] else FALSE, both("levels/levels/L1/reached") | both("levels/levels/L1/conditions"),
        "0 из 14 312 в 24 сериях и 0 из 3 200 в ledger48 и disagreement48.")
    copy = vals("levels/facts/source_reply_equal_to_plan_row")
    add(173, "это копия строки плана в 2 080 из 2 080", "closed-loop series",
        STILL if copy == [1600, 1600] else NARROW, both("levels/facts/source_reply_equal_to_plan_row"),
        "Ответ источника — копия строки плана и в новых сериях: 1 600 из 1 600 в каждой.")
    add(173, "Резервирование ячейки у получателя есть только в reservation и contrast26", "closed-loop series",
        FALSE if min(vals("ledger_source/counts/reserve_requests")) > 0 else STILL,
        both("ledger_source/counts/reserve_requests") | both("levels/facts/reservation_cell_passed_by_coordinator"),
        "Резервирование ячейки у получателя есть в reservation, contrast26, ledger48 и disagreement48; во всех "
        "четырёх ячейку называет координатор по заданию строки плана (1 600 из 1 600 в каждой новой серии), а в "
        "новых сериях ответ на резервирование несёт ещё и выписку складского учёта.")
    add(177, "Буквально «независимо от плана» на учебном стенде недостижимо: поручение всегда порождает организатор "
             "опыта.", "teaching stand", STILL, both("ledger_source/verdict"),
        "Верно и для новых серий: учёт создаёт программа опыта на узле получателя (ledger48/stock.py), роль, условие "
        "и режим выбирает распределитель.")
    add(181, "все 296 имеют вид {q₀, qⱼ}", "four closed-loop series", STILL, both("two_phase_answers"),
        "В новых сериях то же: двухфазные ответы оценивателя — 130 в ledger48 и 170 в disagreement48, все вида "
        "{q₀, qⱼ}.")
    l5 = vals("levels/levels/L5/reached")
    add(183, "Уровень «момент использования ответа» не достигнут ни в одной серии: 0 из 14 312.", "24 series",
        STILL if l5 == [0, 0] else FALSE, both("levels/levels/L5/reached") | both("levels/levels/L5/conditions"),
        "0 из 14 312 и 0 из 3 200 в ledger48 и disagreement48.")
    full = vals("levels/fully_traceable/tasks")
    add(183, "Полностью прослеживаемых задач 0 из 14 312", "24 series", STILL if full == [0, 0] else FALSE,
        both("levels/fully_traceable"), "0 из 14 312 и 0 из 3 200 в ledger48 и disagreement48.")
    add(185, "В записи выбора нет суммы ответа, отметки «использовано» и срока жизни операции (0 из 2 080), версии "
             "оценивателя в ответе нет (0 из 2 080).", "closed-loop series",
        STILL if vals("levels/levels/L5/conditions/answer_digest_in_consumer_record") == [0, 0] else FALSE,
        both("levels/levels/L5/conditions") | both("levels/facts/estimator_version_in_answer"),
        "Так и в новых сериях: 0 из 1 600 в каждой по всем трём полям записи выбора и по версии оценивателя.")
    add(185, "все 8 320 строк получателя из 8 320 повторяют пересланное координатором", "closed-loop series",
        STILL if relayed == rows else FALSE, both("levels/facts/recipient_rows_equal_to_relayed_service_reply"),
        "Вместе с новыми сериями 21 120 строк получателя из 21 120 повторяют пересланное координатором.")
    add(188, "Измеритель штатной работы, отделённый от контроллера и исполнителя, есть у 32 задач из 14 312",
        "24 series", STILL if sep_meter == [0, 0] else FALSE,
        both("levels/levels/L6/conditions/meter_separate_from_controller_and_executor"),
        "В ledger48 и disagreement48 такого измерителя нет: 0 из 3 200.")
    add(241, "Нет: собственной отметки момента выбора", "reservation (closed-loop series)", STILL,
        both("timing/not_a_decision_age") | both("levels/levels/L7/conditions/not_relayed_by_controller"),
        "В новых сериях тоже нет собственной отметки выбора, отдельной отметки приёма команды, независимого "
        "получателя и отдельного измерителя штатной нагрузки (0 из 1 600 в каждой).")
    add(242, "Такого наблюдения нет: 0 серий.", "all series", STILL if change == [0, 0] else FALSE,
        both("admission/counts/planned_version_change"),
        "Смены назначения между выбором и исполнением нет и в ledger48 и disagreement48: 0 серий.")
    add(253, "Порядок цен данными не установлен: независимых исходов обеих ошибок нет.", "all series", STILL,
        both("levels/levels/L7/reached"),
        "Верно и для новых серий: обе цены видны на исполненных задачах, но исход пересылает координатор.")
    add(289, "отметки конца допуска и отметки начала применения у службы в замкнутых сериях нет (0 из 2 080)",
        "closed-loop series", STILL if sep == [0, 0] else FALSE,
        both("levels/levels/L4/conditions/acceptance_and_application_separate"),
        "0 из 2 080 и 0 из 3 200 в ledger48 и disagreement48.")
    evidence_answers = {n: sum(sum(v for k, v in _get(out, f"series/{n}/deciding_source_by_mode/{m}").items()
                                   if k not in (None, "null")) for m in S.MODES) for n in names}
    add(314, "Происхождение использованного входа в замкнутых сериях не записано", "closed-loop series", NARROW,
        both("deciding_source_by_mode") | both("levels/levels/L5/conditions/answer_digest_in_consumer_record"),
        "В записи выбора нет суммы ответа и отметки «использовано» и в новых сериях (0 из 1 600). Но в ответе "
        "оценивателя и в заглушке прямого способа режимов с выпиской ledger48 и disagreement48 есть поле evidence, "
        "которое "
        f"называет решающий источник: {evidence_answers['ledger48']} из 1 600 и {evidence_answers['disagreement48']} "
        "из 1 600 ответов. Это поле ответа, а не записи выбора.")
    add(314, "Ущерб штатной задаче записан только как срыв задачи клиента и ошибки фоновых запросов, без отдельного "
             "измерителя.", "closed-loop series", STILL, both("outcomes/background_errors"),
        "Так и в новых сериях; ошибок и опозданий фоновых запросов 0 из 6 400 в каждой, весь ущерб — срывы задач "
        "клиента.")
    add(319, "отдельного журнала штатной задачи нет (0 из 2 080), решения и исходы писались в одном цикле",
        "closed-loop series", STILL if vals("tables/outcomes/missing/regular_task_journal") == [1600, 1600] else FALSE,
        both("tables/outcomes/missing/regular_task_journal"),
        "Так и в новых сериях: журнала штатной задачи нет в 1 600 из 1 600 строк таблицы исходов каждой серии.")
    controls = [(_get(out, f"series/{n}/against_control/phase/primary/sides/control/goal/reached"),
                 _get(out, f"series/{n}/against_control/phase/primary/sides/control/regular_task/done")) for n in names]
    unknown = [sum(v.get("unknown", 0) for v in _get(out, f"series/{n}/outcomes/outcome_values").values()) for n in names]
    add(330, "Сохранение конфигурации достигает цели и сохраняет штатную задачу в каждом блоке всех четырёх серий",
        "four closed-loop series", STILL if controls == [(160, 160), (160, 160)] and unknown == [0, 0] else NARROW,
        both("against_control/phase/primary/sides/control") | both("outcomes/outcome_values"),
        "Так и в ledger48 и disagreement48: 160 из 160 блоков в каждой; неизвестных исходов 0 из 3 200.")
    add(336, "слово «предотвращение» к этим сериям неприменимо", "closed-loop series", STILL,
        both("outcomes/meaning"), "Применимо и к ledger48 и disagreement48: запас и срок не взяты из названного "
        "источника.")
    add(355, "Участника с конечной целью, который сам выбирает следующий шаг", "all series", STILL, {},
        "Нет и в новых сериях: клиент службы исполняет шаги по заданию (reservation/client.py, шаг по команде "
        "координатора).", note="code reading")
    add(356, "Добавочной пользы оценки фазы для выбора действия.", "all series", STILL if diff == [0, 0, 0, 0] else NARROW,
        lv_keys, "Нет и в новых сериях: ещё четыре исполненных сравнения ответа оценивателя с прямым правилом при "
        "одинаковой информации, действия равны в 320 задачах из 320 в каждом. Различия новых серий — между "
        "правилами об источниках (поручение, учёт), а не между знанием фазы и его отсутствием.")
    add(357, "Независимо наблюдаемого исхода и фиксации решений до исходов.", "all series", STILL,
        both("levels/levels/L7/reached") | both("fixation/frozen_stamp_minus_last_arrival_ns"),
        "Нет и в новых сериях.")
    add(362, "В рабочем режиме сейчас нет ни того, ни другого.", "working mode open", STILL, {},
        "Верно для рабочего режима; ledger48 и disagreement48 к нему не относятся.", affected=False)
    add(364, "В разобранных сериях нет даже необходимого", "analysed series", STILL, {},
        "Верно и для новых серий: временные службы на локальном интерфейсе, параметры сетки заданы исследователем, "
        "получатель записывает пересланное (README ledger48, строки 15 и 41).", note="reading of the README")
    add(385, "Запись получателя в замкнутых сериях — пересланная копия (8 320 строк из 8 320)", "closed-loop series",
        STILL if relayed == rows else FALSE, both("levels/facts/recipient_rows_equal_to_relayed_service_reply"),
        "С новыми сериями — 21 120 строк из 21 120.")
    add(385, "Цепочка «оценка — прогноз — допуск — независимый исход»: 0 эпизодов; полностью прослеживаемых задач 0 "
             "из 14 312", "all series", STILL if full == [0, 0] else FALSE, both("levels/fully_traceable"),
        "0 эпизодов и 0 из 3 200 задач в ledger48 и disagreement48.")
    reasons = [set(_get(out, f"series/{n}/admission/reasons")) for n in names]
    add(403, "причина «бюджет исчерпан» не встретилась ни разу из 2 080", "closed-loop series",
        STILL if all(r <= {"hold", "admitted"} for r in reasons) else NARROW, both("admission/reasons"),
        "Не встретилась и в новых сериях: причины только hold и admitted (1 240 и 360; 1 264 и 336).")
    old_test = [sum(_get(out, f"series/{n}/stream/by_policy/{m}/stub_by_old_name_test") for m in S.MODES) for n in names]
    add(405, "Сейчас их отличают только значения `policy` и `reason` (`static`, `observable`) и пустой `mechanism`",
        "contrast26", NARROW, both("stream/by_policy") | both("stream/stubs_by_data"),
        "Верно для contrast26. В ledger48 заглушка режима ledger_direct имеет policy = ledger_direct и reason = "
        "observable, а в disagreement48 reason = observable или disagreement; признак по имени политики находит "
        f"{old_test[0]} и {old_test[1]} заглушек из 960. Надёжен только признак по данным: пустой mechanism "
        "(960 из 1 600 в каждой серии).")
    add(424, "Не открыты также pool45, posting46, ledger48, disagreement48", "this message", FALSE,
        {"series/ledger48/stream/records": _get(out, "series/ledger48/stream/records"),
         "series/disagreement48/stream/records": _get(out, "series/disagreement48/stream/records")},
        "ledger48 и disagreement48 пересчитаны (common/series48.py, ревизия c10df67); pool45, posting46, "
        "PURPOSE_BOUND48.md и backstage48 в эту проверку не входят.",
        note="true when message 01 was written; superseded by this recount (also line 11)")
    # Sentences about other articles or other series: not touched by ledger48 and disagreement48.
    for line, quote, scope in (
            (43, "Не исполнен: 0 из 120 назначений `static`", "article 1"),
            (46, "Второй стороны — цели и получателя — в серии 1 нет.", "article 5, series 1"),
            (51, "В старой серии нет ни одного прогона без смены адреса: 0 из 96.", "article 1"),
            (56, "Времени подтверждения и времени действия в этих архивах нет: 0 полей из 113.", "binding37"),
            (63, "**Исполнено 0 из 240.**", "article 1"),
            (64, "**Прогонов без смены 0 из 96.**", "article 1"),
            (67, "Чего нет: журнала на стороне экземпляров A и B", "article 1"),
            (80, "в протоколе статьи 1 нет конечной цели и нет автономного участника", "article 1"),
            (153, "Без них одиночных ответов 0 из 4 320.", "delivery30"),
            (174, "Статья 1: поручения как понятия в серии нет, смена адреса идёт по таймеру.", "article 1"),
            (199, "Ни одно предложение не исполнялось, исходов 0.", "intake33"),
            (215, "Защитного исхода нет: 0 из 11 520.", "intake33"),
            (230, "В control34 исходов нет: 0 из 4 800.", "control34"),
            (252, "Второй записи роли в серии нет (0 из 5 600)", "binding37"),
            (255, "В этих двух сериях его нет: исполненных действий 0.", "obligation36, binding37"),
            (301, "В серии 1 статьи 5 учебной цели и получателя нет (0 эпизодов из 144)", "article 5, series 1"),
            (302, "с исходом штатной или целевой задачи при действии — 0 из 113.", "binding37"),
            (311, "исполненных действий 0, наблюдавшихся результатов защиты 0.", "binding37"),
            (314, "Контроль статьи 1 не исполнен (0 из 240), таких пар нет.", "article 1"),
            (330, "Серия 1 статьи 5 к парному сравнению непригодна", "article 5, series 1"),
            (349, "Контроля в старой серии нет", "article 1"),
            (378, "Утверждений со статусом «опровергнуто» в моих `CLAIMS.md` нет.", "lead's CLAIMS.md"),
            (422, "Новых измерений нет.", "this message"),
            (423, "На EVE-NG я ничего не запускал", "this message")):
        add(line, quote, scope, STILL, {}, "Без изменений: ledger48 и disagreement48 к этой области не относятся.",
            affected=False)

    found = None
    if text is not None:
        lines = text.split("\n")
        found = 0
        for entry in entries:
            entry["quote_on_line"] = entry["quote"] in lines[entry["line"] - 1]
            found += entry["quote_on_line"]
    else:
        for entry in entries:
            entry["quote_on_line"] = None
    entries.sort(key=lambda e: (e["line"], e["quote"]))
    return dict(
        file="Astra.MD (revision 9e14daa; byte-identical at c10df67)", sha256=MESSAGE01_SHA256,
        available=text is not None, evidence_kind=KIND_DOC + " + " + KIND_LOGS,
        scope_line=11,
        scope_note="line 11 limits every 'in no series' of message 01 to the 24 series analysed at revision 3e873fd; "
                   "the statuses say what holds when the scope is extended to ledger48 and disagreement48 (c10df67)",
        entries=entries, quotes_checked=None if found is None else len(entries),
        quotes_not_found=None if found is None else len(entries) - found,
        status_counts=dict(Counter(e["status"] for e in entries)),
        affected_status_counts=dict(Counter(e["status"] for e in entries if e["affected_by_new_series"])))


# ---------------------------------------------------------------- build
def build() -> dict:
    results, loaded = {}, {}
    for name in S.NAMES:
        results[name], loaded[name] = analyse(name)
    out = dict(
        schema="claude_validation.series48/1", main_revision=MAIN_REVISION,
        evidence_kind=KIND_LOGS + "; " + KIND_CODE + "; " + KIND_DOC + "; no new measurement",
        reference_label=REF,
        definitions=dict(
            unit="one task under one mode in one planned block (block number, condition); a repeat of the whole "
                 "block would be counted separately (none in these archives)",
            useful="control (static) reaches the goal; the mode does not (complete observation, within 3 s); the "
                   "regular task of the block is done under the mode; BOTH episodes of the block under the mode keep "
                   "the background norm (strict: 0 errors of 4, each <= 100 ms)",
            regular_side_only="the same with the norm taken on the episode of the regular task only",
            reverse="goal not reached in the control, reached under the mode",
            actions_differ="the proposed (chosen) action differs in at least one of the two tasks of the block",
            three_250ms_quantities_of_message_16="c: coordinator clock, prepare request to admission ('at'); "
                                                 "d: service clock, start of prepare to the check at apply ('age'); "
                                                 "e: delivery, assignment request to the confirmation of the answer "
                                                 "frame (accept reply arrived)"),
        code=code_facts(),
        series=results,
        cross_series=cross_series(loaded),
    )
    out["comparison_json"] = comparison_json_section(results)
    text = message01_file()
    out["message01"] = message01_entries(out, text)
    out["astra_numbers"] = dict(
        checked=sum(r["astra"]["compared"] for r in results.values()) + out["comparison_json"]["compared"],
        reproduced=sum(r["astra"]["equal"] for r in results.values()) + out["comparison_json"]["equal"])
    return out


def dumps(obj) -> str:
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def internal_failures(out: dict) -> list:
    bad = []
    if out["code"]["lines_not_found"]:
        bad.append("a pinned code line no longer contains its text")
    for name, s in out["series"].items():
        if s["integrity"]["mismatched"] or not s["integrity"]["unchanged_by_reading"]:
            bad.append(f"{name}: archive digests differ from index.json or changed by reading")
        if s["stream"]["format_violations"]:
            bad.append(f"{name}: record format violations")
        if s["schedule_from_allocation"]["equal_to_own_schedule_from_seed_and_allocation"] != s["schedule_from_allocation"]["rows"]:
            bad.append(f"{name}: schedule not reproduced from seed and allocation")
        if s["astra"]["different"]:
            bad.append(f"{name}: {len(s['astra']['different'])} numbers differ from result.json")
    if out["message01"].get("quotes_not_found"):
        bad.append("a quote of message 01 is not on its line")
    return bad


def summary(out: dict) -> None:
    for name, s in out["series"].items():
        print(f"{name}: records {s['stream']['records']}, violations {s['stream']['format_violations']}, "
              f"stubs by data {s['stream']['stubs_by_data']}/{s['stream']['estimates']}, "
              f"blocks identical for five modes {s['initial_state']['blocks_identical_for_five_modes_both_tasks']}"
              f"/{s['initial_state']['blocks']}")
        for mode, r in s["against_control"].items():
            p = r["primary"]["pairs"]
            print(f"  {mode:13s} ({S.RULE_SHORT[name][mode]}): useful {p['useful']}/{r['primary']['assigned_blocks']}, "
                  f"prevented-regular-not-kept {p['prevented_regular_not_kept']}, reverse {p['reverse']}, "
                  f"unknown {p['unknown']}, regular failed {r['primary']['sides']['defence']['regular_task']['failed']}")
        for key, r in list(s["rules"].items()) + list(s["information_levels"].items()):
            a, d = r["comparison"]["all_assigned_blocks"], r["comparison"]["different_actions"]
            print(f"  {key}: all {a['blocks']} {a['useful_pairs']} diff {a['difference_first_minus_second']['useful']}; "
                  f"different actions {d['blocks']} {d['useful_pairs']}")
        lv = s["levels"]["levels"]
        print("  levels " + ", ".join(f"{k} {v['reached']}/{v['of']}" for k, v in lv.items()))
        print(f"  Codex result.json: {s['astra']['equal']}/{s['astra']['compared']} equal")
    m = out["message01"]
    print(f"message 01: {len(m['entries'])} sentences; statuses {m['status_counts']}")
    print(f"Codex numbers: {out['astra_numbers']['reproduced']}/{out['astra_numbers']['checked']} reproduced")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    missing = [n for n in S.NAMES if S.locate(n) is None]
    if missing:
        print("series absent: " + ", ".join(missing) + " (set CV_MAIN_ROOT to a checkout of main >= 9e14daa)")
        return 2
    out = build()
    text = dumps(out)
    summary(out)
    failures = internal_failures(out)
    for failure in failures:
        print("CHECK FAILED:", failure)
    if args.check:
        if not STORED.is_file():
            print("series48.json not found")
            return 1
        if STORED.read_text(encoding="utf-8") != text:
            stored = json.loads(STORED.read_text(encoding="utf-8"))
            keys = sorted(k for k in set(stored) | set(out) if stored.get(k) != out.get(k))
            print("stored series48.json differs from the recount in: " + ", ".join(keys))
            return 1
        print("stored series48.json equals the recount")
    if args.write:
        with open(STORED, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("written", STORED.name)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
