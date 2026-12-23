"""Joint check of message 08 of Codex: closed_loop/binding37/direct/NEED.md (article 3).

Evidence kinds.  Counts taken from the archives are a recount of old journals.  A rule or
a policy evaluated on the recorded inputs is a calculation model on that recount.  There
are no new measurements: no confirmation service was run, no defensive action was executed
or timed, no outcome of a regular or a goal task was observed.  The bounds of the grid
below are assumptions of the calculation.  Computed moments are written only into the
JSON of this program, under names that start with ``computed_``; no journal is changed.

The program only reads.  It does six things.

1. Reruns the tests and ``check_need.py`` of Codex unchanged, each in a SEPARATE
   interpreter started exactly as ``python -B -S ...`` from his directory.
2. Recounts his numbers with its own code: the rows come from the own reader of the
   primary records (binding37_check.read_node), the selection rule and the verifier are
   written here.  His ``route`` is asked for all 3 x 5 x 81 inputs in a separate
   interpreter and compared with the own selection function.
3. Applies the declared rule T (common/phase_set_policy.rule_t) to every operation of
   both nodes for the policies PI_phase and Pstate: the set is the one returned by the
   selection rule, the moment is the recorded age of the answer at the consumer.
4. In a separate block marked "reference role, not available to a controller": assumes
   an ideal confirmation that returns the reference role exactly at now + confirm bound
   (the idealisation of Codex), applies after_confirmation and classifies the proposal
   against the proposal under the reference role.  The recount of the tables of NEED.md
   that need the reference role or the planned condition is kept in the same block.
5. Prints what rule T does in the four sessions of message 07.
6. Lists the field names of the journals and counts the fields that would be needed for
   the questions of message 08 and are absent.

A proposal is not an executed action; a changed proposal is not a prevented outcome.

Usage (from this directory; the series is searched by common/paths.py, set CV_MAIN_ROOT
to a checkout of main while this branch is behind it):
    python -X utf8 -B need38_check.py            # print the JSON
    python -X utf8 -B need38_check.py --write    # also store need38_check.json
Exit status: 0 if every check holds, 1 if a recount disagrees with a number of Codex or
another check fails, 2 if the series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

if __package__:                       # imported as joint.need38_check
    from . import binding37_check as B  # noqa: E402
else:                                 # run as a script from this folder
    import binding37_check as B  # noqa: E402  (own reader of the same series)
base, P, require = B.base, B.P, B.require

NODES = B.NODES
AGE_NS = B.AGE_NS                     # deadline of the consumer, strictly less
OUTPUT = HERE / "need38_check.json"
POLICY_HISTORIES = (("PI_phase", "both"), ("Pstate", "both"), ("PI_phase", "none"))
CONFIRM_BOUNDS_NS = (None, 0, 1_000_000, 5_000_000, 20_000_000, 50_000_000, 100_000_000, 200_000_000)
ACTION_BOUNDS_NS = (0, 500_000, 20_000_000)
PAIR_CONFIRM_BOUNDS_NS = (1_000_000, 200_000_000)
PAIR_ACTION_BOUND_NS = 500_000
CLASS_ORDER = ("same", "extra", "missed", "different")
STEP_ORDER = ("act_without_request", "keep_single_phase", "keep_same_action_for_every_phase",
              "keep_late_or_full_set", "keep_no_confirmation_source", "keep_invalid_answer",
              "request_made", "kept_no_time_to_confirm", "kept_no_time_to_act")
STRATA = ("all", "common_error", "reference_regular", "reference_other")
RECORDED_VARIANTS = ("dispatch", "descriptor", "header", "direct", "majority", "joint", "cross", "open")
REQUEST_CODES = ("0000", "0001", "1110", "1111")      # stated by NEED.md; verified on the data below
CODEX_TESTS = ("-m", "unittest", "test_check_need", "test_live", "test_verify")
CODEX_PROGRAM = ("check_need.py",)

EVIDENCE_RECOUNT = base.EVIDENCE_RECOUNT
EVIDENCE_MODEL = base.EVIDENCE_MODEL
EVIDENCE_CODE = "чтение кода"
EVIDENCE_DOCUMENT = "чтение документа"
REFERENCE_NOTE = base.REFERENCE_NOTE

ROUTE_SCRIPT = """
import itertools,json
from check_need import route
out=[]
for rule in ('selective','conflict','all'):
    for j in range(1,6):
        for c in itertools.product('01?',repeat=4):
            d=route('q%d'%j,''.join(c),rule)
            out.append([rule,j,''.join(c),d.query,list(d.roles)])
print(json.dumps(out))
"""

# Numbers of NEED.md and of message 08 (document reading), [INTERNAL, MTD-CONTROLLER].
DOCUMENT = {
    "operations": [5600, 5600],
    "already_late": [0, 40],
    "requests_selective": [2400, 2388],
    "max_equal_delay_without_new_lateness_ns": [204_500_886, 1_105_265],
    "groups_with_request": [20, 20],
    "conflict_only_ideal_source_excluded": [[400, 5600], [398, 5600]],
    "selective_no_source_correct_excluded_unresolved": [[3200, 0, 2400], [3172, 0, 2428]],
    "selective_no_source_pairs": [[320, 560], [311, 560]],
    "selective_max_delay_for_thresholds_ns": [233_688_835, 230_742_830],
    "selective_correct_at_limit": [[5242, 5600], [5290, 5600]],
    "selective_pairs_at_limit": [[504, 560], [499, 560]],
    "selective_limiting_cell": ["shared_grant/q5", "shared_grant/q2"],
    "selective_limiting_cell_at_limit_and_after": [[[32, 40], [31, 40]], [[32, 40], [31, 40]]],
    "all_timely_max_delay_ns": [233_304_296, 230_563_324],
    "all_timely_pairs_at_limit_and_after": [[[448, 560], [447, 560]], [[448, 560], [447, 560]]],
    "all_timely_requirements_held_after": [[90, 90], [90, 90]],
    "mixed_groups": [20, 20],
    "replacements_violating_a_requirement": [[60, 60], [60, 60]],
    "example_kind3_code0000_clean_regular_and_shared_other": [[40, 200, 40, 40], None],
}
CONTROLLER_SIDE = ("operations", "already_late", "requests_selective",
                   "max_equal_delay_without_new_lateness_ns", "groups_with_request")


def series_dir() -> Path | None:
    direct = B.series_dir()
    if direct is None or not (direct / "check_need.py").is_file():
        return None
    return direct


# ---------------------------------------------------------------- selection rule (own code)

def selection(op: int, code: str, rule: str = "selective") -> tuple:
    """(request, roles) from the kind of work and the four symbols only.

    Own statement of the rule of CHECK_PLAN.md.  Symbols: dispatch, descriptor, header,
    direct; '0' = q0, '1' = the role of this kind of work, '?' = both.
    """
    if op not in (1, 2, 3, 4, 5) or not isinstance(code, str) or not re.fullmatch("[01?]{4}", code):
        raise ValueError("invalid observations")
    if rule not in ("selective", "conflict", "all"):
        raise ValueError("unknown rule")
    other = "q" + str(op)
    three, direct = code[:3], code[3]
    lost = code.count("?")
    if rule == "all" or lost > 1:
        answer = None
    elif direct == "?":                         # the direct answer is lost: three must agree
        answer = three[0] if three in ("000", "111") else None
    elif lost == 1:                             # one of the three is lost: the rest must agree
        answer = direct if len(set(code) - {"?"}) == 1 else None
    elif three in ("000", "111"):               # three agree and the direct answer is present
        answer = direct if rule == "conflict" and three[0] == direct else None
    else:
        answer = direct
    if answer is None:
        return True, (P.REGULAR, other)
    return False, ((P.REGULAR,) if answer == "0" else (other,))


def phase_set(row: dict, rule: str = "selective") -> tuple:
    """(request, phases, timely) for one operation; a late answer keeps every role."""
    if row["age"] >= AGE_NS:
        return False, list(P.PHASES), False
    ask, roles = selection(row["op"], row["code"], rule)
    return ask, list(roles), True


def is_common_error(row: dict) -> bool:
    """All four sources agree on one role and the reference role is the other one."""
    return (row["age"] < AGE_NS and row["code"] in ("0000", "1111")
            and (row["code"] == "0000") != (row["truth"] == P.REGULAR))


# ---------------------------------------------------------------- verifier (reference role)

def evaluate(rows, choose, delay=None) -> dict:
    """Verifier of the thresholds of NEED.md.  Uses the reference role and the condition.

    ``choose(row)`` returns (request, phases, timely).  ``delay`` None: no source.
    An integer: every requested confirmation is exact and arrives ``delay`` ns after the
    recorded age; at age + delay >= deadline the operation stays unresolved.
    """
    require(delay is None or (type(delay) is int and delay >= 0), "delay must be a non-negative integer")
    cells = defaultdict(lambda: [0, 0, 0])            # correct, excluded, unresolved
    good, tasks = {}, defaultdict(dict)
    for r in rows:
        ask, phases, timely = choose(r)
        truth = r["truth"]
        if truth not in phases:
            status = 1
        elif ask:
            status = 0 if delay is not None and r["age"] + delay < AGE_NS else 2
        else:
            status = 0 if timely and phases == [truth] else 2
        key = tuple(r["key"])
        require(key not in good, "operation key repeated")
        good[key] = status == 0
        tasks[key[:3]][key[4]] = r
        for name in ("total", truth, r["mode"] + "/" + truth):
            cells[name][status] += 1
    names = sorted(n for n in cells if n != "total")
    failed = [n for n in names if not (5 * cells[n][0] >= 4 * sum(cells[n]) and 20 * cells[n][1] <= sum(cells[n]))]
    hits = pairs = 0
    for versions in tasks.values():                   # the two versions of one task, joined by key
        require(sorted(versions) == ["1", "2"], "a task without its two versions")
        a, b = versions["1"], versions["2"]
        if a["truth"] != b["truth"] and P.REGULAR not in (a["truth"], b["truth"]):
            pairs += 1
            hits += good[tuple(a["key"])] and good[tuple(b["key"])]
    return dict(total=list(cells["total"]), pairs=[hits, pairs], requirements=len(names), failed=failed,
                failed_counts={n: [cells[n][0], sum(cells[n])] for n in failed},
                cells={n: list(cells[n]) for n in names},
                feasible=not failed and pairs > 0 and 5 * hits >= 4 * pairs)


def max_delay(rows, choose):
    """Largest equal added delay (integer ns) that keeps every threshold; None if there is none."""
    if not evaluate(rows, choose, 0)["feasible"] or evaluate(rows, choose, AGE_NS)["feasible"]:
        return None
    low, high = 0, AGE_NS                              # feasible at low, not feasible at high
    while high - low > 1:
        middle = (low + high) // 2
        if evaluate(rows, choose, middle)["feasible"]:
            low = middle
        else:
            high = middle
    return low


def threshold_block(rows, rule: str) -> dict:
    choose = lambda r: phase_set(r, rule)             # noqa: E731
    out = dict(no_source=_brief(evaluate(rows, choose)), ideal_zero_delay=_brief(evaluate(rows, choose, 0)))
    limit = max_delay(rows, choose)
    out["max_delay_for_thresholds_ns"] = limit
    if limit is not None:
        at, after = evaluate(rows, choose, limit), evaluate(rows, choose, limit + 1)
        out["at_limit"], out["one_ns_after"] = _brief(at), _brief(after)
        out["limiting_cells"] = {n: [[at["cells"][n][0], sum(at["cells"][n])], after["failed_counts"][n]]
                                 for n in after["failed"]}
    return out


def _brief(result: dict) -> dict:
    return dict(total=result["total"], pairs=result["pairs"], requirements=result["requirements"],
                requirements_failed=len(result["failed"]), feasible=result["feasible"])


def groups(rows) -> dict:
    """Timely operations grouped by (kind of work, code): reference roles and request flag."""
    counts = defaultdict(Counter)
    for r in rows:
        if r["age"] < AGE_NS:
            counts[r["op"], r["code"]][(r["mode"], r["truth"])] += 1
    out = {}
    for (op, code), c in sorted(counts.items()):
        regular = sum(n for (_, q), n in c.items() if q == P.REGULAR)
        out["q%d/%s" % (op, code)] = dict(
            operations=sum(c.values()), reference_regular=regular, reference_other=sum(c.values()) - regular,
            request=selection(op, code)[0],
            by_condition_and_reference={m + "/" + q: n for (m, q), n in sorted(c.items())})
    return out


def replacements(rows, table: dict) -> list:
    """Each requested group answered without a request in three ways, the rest ideal at zero delay."""
    violating = total = 0
    for name, g in table.items():
        if not g["request"]:
            continue
        op, code = int(name[1]), name[3:]
        for roles in ([P.REGULAR], ["q%d" % op], [P.REGULAR, "q%d" % op]):
            def choose(r, op=op, code=code, roles=roles):
                if r["age"] < AGE_NS and r["op"] == op and r["code"] == code:
                    return False, roles, True
                return phase_set(r)
            result = evaluate(rows, choose, 0)
            total += 1
            violating += any("/" in n for n in result["failed"])
    return [violating, total]


# ---------------------------------------------------------------- rule T (controller side)

def step_class(step: str, reason: str) -> str:
    if step == P.STEP_ACT:
        return "act_without_request"
    if step == P.STEP_REQUEST:
        return "request_made"
    return {P.REASON_NO_TIME_TO_CONFIRM: "kept_no_time_to_confirm", P.REASON_NO_TIME_TO_ACT: "kept_no_time_to_act",
            P.REASON_SINGLE: "keep_single_phase", P.REASON_UNANIMOUS: "keep_same_action_for_every_phase",
            P.REASON_LATE: "keep_late_or_full_set", P.REASON_NO_SOURCE: "keep_no_confirmation_source",
            P.REASON_INVALID: "keep_invalid_answer"}[reason]


def first_step(row, single, confirm, action, rule="selective") -> tuple:
    """Rule T at the recorded age of the answer: (step, action, reason, phases)."""
    _, phases, timely = phase_set(row, rule)
    step, proposed, reason = P.rule_t(phases, single, now_ns=row["age"], deadline_ns=AGE_NS,
                                      action_bound_ns=action, confirm_bound_ns=confirm, timely=timely)
    return step, proposed, reason, phases


def rule_t_cell(rows, single, confirm, action) -> dict:
    steps = Counter()
    for r in rows:
        step, _, reason, _ = first_step(r, single, confirm, action)
        steps[step_class(step, reason)] += 1
    return dict(confirm_bound_ns=confirm, action_bound_ns=action, steps=[steps[k] for k in STEP_ORDER])


def dependence(rows, single) -> dict:
    """Where the action depends on the confirmation (no clock): the requests rule T can make."""
    out = Counter()
    kinds = Counter()
    for r in rows:
        ask, phases, timely = phase_set(r)
        if not timely:
            out["late"] += 1
        elif not ask:
            out["single_answer"] += 1
        elif len({single[p] for p in phases}) > 1:
            out["two_roles_action_depends"] += 1
            kinds[r["op"]] += 1
        else:
            out["two_roles_same_action"] += 1
    result = {k: out[k] for k in ("single_answer", "two_roles_action_depends", "two_roles_same_action", "late")}
    result["selection_requests"] = result["two_roles_action_depends"] + result["two_roles_same_action"]
    result["action_depends_by_kind_of_work"] = {str(k): kinds[k] for k in (1, 2, 3, 4, 5)}
    return result


# ---------------------------------------------------------------- reference role block

def strata_of(row) -> tuple:
    names = ["all", "reference_regular" if row["truth"] == P.REGULAR else "reference_other"]
    if is_common_error(row):
        names.append("common_error")
    return tuple(names)


def classify_rows(rows, single, proposer) -> dict:
    """Classes of proposals against the proposal under the reference role, by stratum."""
    counts = {s: Counter() for s in STRATA}
    late, causes = Counter(), Counter()
    for r in rows:
        proposed, cause = proposer(r)
        name = P.classify(proposed, P.rule_r(r["truth"], single)[0])
        for s in strata_of(r):
            counts[s][name] += 1
        if r["age"] >= AGE_NS:
            late[name] += 1
        if name != "same":
            causes[name + "|" + cause] += 1
    out = {s: [counts[s][c] for c in CLASS_ORDER] for s in STRATA}
    out["late_within_all"] = [late[c] for c in CLASS_ORDER]
    out["not_same_by_cause"] = dict(sorted(causes.items()))
    return out


def with_ideal_source(row, single, confirm, action, rule="selective") -> tuple:
    """(proposal, cause): rule T, then an exact confirmation at age + confirm bound."""
    step, proposed, reason, phases = first_step(row, single, confirm, action, rule)
    cause = step_class(step, reason)
    if step == P.STEP_REQUEST:
        _, proposed, after = P.after_confirmation(
            row["truth"], phases, single, now_ns=row["age"] + confirm, deadline_ns=AGE_NS, action_bound_ns=action)
        if after != P.REASON_CONFIRMED:
            cause = after
    return proposed, cause


def reference_grid(rows, single) -> list:
    cells = []
    for confirm in CONFIRM_BOUNDS_NS:
        for action in ACTION_BOUNDS_NS:
            cell = classify_rows(rows, single, lambda r: with_ideal_source(r, single, confirm, action))
            cell.update(confirm_bound_ns=confirm, action_bound_ns=action)
            cells.append(cell)
    return cells


def baselines(rows, single) -> dict:
    def on_set(rule):
        def proposer(r):
            _, phases, timely = phase_set(r)
            action, reason = rule(phases, single, timely)
            return action, reason
        return proposer

    def recorded(variant):
        return lambda r: P.rule_d(sorted(r["answers"][variant]), single, r["age"] < AGE_NS)

    out = dict(rule_d_on_selection_set_no_source=classify_rows(rows, single, on_set(P.rule_d)),
               variant_b_on_selection_set_no_source=classify_rows(rows, single, on_set(P.rule_b)),
               conflict_only_selection_ideal_source_zero_bounds=classify_rows(
                   rows, single, lambda r: with_ideal_source(r, single, 0, 0, "conflict")))
    if all("answers" in r for r in rows):
        for variant in RECORDED_VARIANTS:
            out["rule_d_on_recorded_answer_" + variant] = classify_rows(rows, single, recorded(variant))
    return out


# ---------------------------------------------------------------- pairs of message 07

def pair_examples(rows, singles: dict) -> tuple:
    """Controller side and reference side of the four sessions, kept apart."""
    index = {(r["session"], r["version"], r["task"]): r for r in rows}
    controller, reference = [], []
    for op, regular, other in B.PAIRS:
        for session in (regular, other):
            r = index[session, 1, 1]
            ask, phases, timely = phase_set(r)
            side = dict(session=session, version=1, task=1, key=r["key"], operation_kind=r["op"],
                        four_source_code=r["code"], age_ns=r["age"], timely=timely,
                        selection_request=ask, phases_given_to_rule=phases, deadline_ns=AGE_NS, cells=[])
            ref = dict(session=session, reference=r["truth"], condition_from_schedule=r["mode"], cells=[])
            for name, single in singles.items():
                for confirm in PAIR_CONFIRM_BOUNDS_NS:
                    step, proposed, reason, _ = first_step(r, single, confirm, PAIR_ACTION_BOUND_NS)
                    side["cells"].append(dict(
                        policy_history=name, confirm_bound_ns=confirm, action_bound_ns=PAIR_ACTION_BOUND_NS,
                        step=step, action_until_confirmation=proposed, reason=reason,
                        computed_latest_confirmation_ns=r["age"] + confirm,
                        computed_latest_end_of_action_ns=r["age"] + confirm + PAIR_ACTION_BOUND_NS,
                        computed_margin_to_deadline_ns=AGE_NS - r["age"] - confirm - PAIR_ACTION_BOUND_NS))
                    final, cause = with_ideal_source(r, single, confirm, PAIR_ACTION_BOUND_NS)
                    by_reference = P.rule_r(r["truth"], single)[0]
                    ref["cells"].append(dict(
                        policy_history=name, confirm_bound_ns=confirm, action_bound_ns=PAIR_ACTION_BOUND_NS,
                        proposal_after_ideal_confirmation=final, cause=cause,
                        proposal_under_reference_role=by_reference, relation=P.classify(final, by_reference)))
            controller.append(side)
            reference.append(ref)
    return controller, reference


# ---------------------------------------------------------------- Codex in separate interpreters

def run_codex(args, cwd: Path) -> tuple:
    """His code in its own interpreter, exactly ``python -B -S <args>`` from his directory."""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-S", *args], cwd=str(cwd),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    return done.returncode, done.stdout, done.stderr


def codex_run(direct: Path) -> dict:
    code, _, err = run_codex(CODEX_TESTS, direct)
    text = err.decode("utf-8", "replace")
    ran = re.search(r"Ran (\d+) tests?", text)
    tests = dict(command="python -B -S " + " ".join(CODEX_TESTS), return_code=code,
                 tests_run=int(ran.group(1)) if ran else None,
                 ok=code == 0 and text.strip().endswith("OK"))
    code, out, _ = run_codex(CODEX_PROGRAM, direct)
    require(code == 0, "check_need.py of Codex failed")
    lf = out.replace(b"\r\n", b"\n")
    program = dict(command="python -B -S " + " ".join(CODEX_PROGRAM), return_code=code,
                   stdout_lines=len(lf.splitlines()), stdout_bytes_lf=len(lf), stdout_sha256_lf=base.sha256(lf))
    return dict(unittest=tests, check_need=program, numbers=codex_numbers(lf))


def codex_numbers(stdout: bytes) -> dict:
    """The numbers his program prints, under the names of DOCUMENT (None: not printed)."""
    out = {}
    for line in stdout.decode("utf-8").splitlines():
        node, doc = line.split(" ", 1)
        data = json.loads(doc)
        sel, con, every = (data["rules"][k] for k in ("selective", "conflict", "all"))
        n = sum(sel["absent"]["total"])
        limiting, = sel["next_ns"]["failed_counts"].items()
        out[node] = {
            "operations": n,
            "already_late": n - every["absent"]["calls"],
            "requests_selective": sel["absent"]["calls"],
            "max_equal_delay_without_new_lateness_ns": sel["absent"]["min_slack_ns"] - 1,
            "groups_with_request": len(data["forced"]),
            "conflict_only_ideal_source_excluded": [con["ideal_zero"]["total"][1], n],
            "selective_no_source_correct_excluded_unresolved": sel["absent"]["total"],
            "selective_no_source_pairs": sel["absent"]["changes"],
            "selective_max_delay_for_thresholds_ns": sel["max_delay_ns"],
            "selective_correct_at_limit": [sel["at_limit"]["total"][0], n],
            "selective_pairs_at_limit": sel["at_limit"]["changes"],
            "selective_limiting_cell": limiting[0],
            "selective_limiting_cell_at_limit_and_after": [None, [limiting[1]["correct"], sum(limiting[1].values())]],
            "all_timely_max_delay_ns": every["max_delay_ns"],
            "all_timely_pairs_at_limit_and_after": [every["at_limit"]["changes"], every["next_ns"]["changes"]],
            "all_timely_requirements_held_after": [every["next_ns"]["passed"],
                                                   every["next_ns"]["passed"] + len(every["next_ns"]["fail"])],
            "mixed_groups": len(data["forced"]),
            "replacements_violating_a_requirement": None,
            "example_kind3_code0000_clean_regular_and_shared_other": None,
            "requests_conflict_only": con["absent"]["calls"],
        }
    return out


def route_agreement(direct: Path) -> dict:
    code, out, err = run_codex(["-c", ROUTE_SCRIPT], direct)
    require(code == 0, "route of Codex failed: " + err.decode("utf-8", "replace")[-300:])
    table = json.loads(out)
    equal = sum(selection(op, c, rule) == (query, tuple(roles)) for rule, op, c, query, roles in table)
    return dict(inputs=len(table), equal=equal)


# ---------------------------------------------------------------- own recount

def own_numbers(rows) -> tuple:
    """(numbers under the names of DOCUMENT, details).  Reference role is used where marked."""
    table = groups(rows)
    asked = [r for r in rows if phase_set(r)[0]]
    ages = sorted(r["age"] for r in asked)
    sel, con, every = (threshold_block(rows, k) for k in ("selective", "conflict", "all"))
    limiting, = sel["limiting_cells"].items()
    requested = sorted(n for n, g in table.items() if g["request"])
    mixed = sorted(n for n, g in table.items() if g["reference_regular"] and g["reference_other"])
    held = every["one_ns_after"]["requirements"] - every["one_ns_after"]["requirements_failed"]
    example = table.get("q3/0000", {}).get("by_condition_and_reference", {})
    totals = Counter((r["mode"], r["truth"]) for r in rows)
    numbers = {
        "operations": len(rows),
        "already_late": sum(r["age"] >= AGE_NS for r in rows),
        "requests_selective": len(asked),
        "max_equal_delay_without_new_lateness_ns": AGE_NS - ages[-1] - 1,
        "groups_with_request": len(requested),
        "conflict_only_ideal_source_excluded": [con["ideal_zero_delay"]["total"][1], len(rows)],
        "selective_no_source_correct_excluded_unresolved": sel["no_source"]["total"],
        "selective_no_source_pairs": sel["no_source"]["pairs"],
        "selective_max_delay_for_thresholds_ns": sel["max_delay_for_thresholds_ns"],
        "selective_correct_at_limit": [sel["at_limit"]["total"][0], len(rows)],
        "selective_pairs_at_limit": sel["at_limit"]["pairs"],
        "selective_limiting_cell": limiting[0],
        "selective_limiting_cell_at_limit_and_after": limiting[1],
        "all_timely_max_delay_ns": every["max_delay_for_thresholds_ns"],
        "all_timely_pairs_at_limit_and_after": [every["at_limit"]["pairs"], every["one_ns_after"]["pairs"]],
        "all_timely_requirements_held_after": [held, every["one_ns_after"]["requirements"]],
        "mixed_groups": len(mixed),
        "replacements_violating_a_requirement": replacements(rows, table),
        "example_kind3_code0000_clean_regular_and_shared_other": [
            example.get("clean/q0", 0), totals["clean", "q0"],
            example.get("shared_grant/q3", 0), totals["shared_grant", "q3"]],
        "requests_conflict_only": sum(phase_set(r, "conflict")[0] for r in rows),
    }
    controller = dict(
        operations=len(rows), late=numbers["already_late"], timely=len(rows) - numbers["already_late"],
        requests=len(asked),
        requests_by_kind_of_work={str(k): sum(r["op"] == k for r in asked) for k in (1, 2, 3, 4, 5)},
        requests_by_code={c: sum(r["code"] == c for r in asked) for c in sorted({r["code"] for r in asked})},
        requests_already_late=sum(r["age"] >= AGE_NS for r in asked),
        age_of_requested_ns=dict(minimum=ages[0], lower_median=ages[(len(ages) - 1) // 2], maximum=ages[-1]),
        smallest_margin_of_requested_ns=AGE_NS - ages[-1],
        groups_observed=len(table), groups_with_request=requested,
        groups_with_request_outside_the_four_codes=[n for n in requested if n[3:] not in REQUEST_CODES],
        operations_with_the_four_codes_without_request=sum(
            r["age"] < AGE_NS and r["code"] in REQUEST_CODES and not phase_set(r)[0] for r in rows),
        single_answers=sum(not phase_set(r)[0] and r["age"] < AGE_NS for r in rows))
    reference = dict(
        groups={n: g for n, g in table.items() if g["request"]},
        mixed_groups=mixed, mixed_groups_equal_groups_with_request=mixed == requested,
        groups_without_request=len(table) - len(requested),
        groups_without_request_with_one_reference_role=sum(
            not g["request"] and not (g["reference_regular"] and g["reference_other"]) for g in table.values()),
        common_error_operations=sum(is_common_error(r) for r in rows),
        common_error_by_condition=dict(sorted(Counter(r["mode"] for r in rows if is_common_error(r)).items())),
        common_error_by_reference=dict(sorted(Counter(r["truth"] for r in rows if is_common_error(r)).items())),
        operations_of_condition_shared_grant=sum(r["mode"] == "shared_grant" for r in rows),
        late_of_condition_shared_grant=sum(r["mode"] == "shared_grant" and r["age"] >= AGE_NS for r in rows),
        late_by_reference=dict(sorted(Counter(r["truth"] for r in rows if r["age"] >= AGE_NS).items())),
        thresholds=dict(selective=sel, conflict=con, all=every))
    return numbers, controller, reference


def comparison(names, codex: dict, mine: dict) -> list:
    out = []
    for name in names:
        for i, node in enumerate(NODES):
            document = DOCUMENT[name][i] if name in DOCUMENT else None
            printed = codex[node].get(name)
            value = mine[node][name]
            checks = [document == value] if document is not None else []
            if printed is not None:
                if isinstance(printed, list) and None in printed:   # partly printed
                    checks += [p == v for p, v in zip(printed, value) if p is not None]
                else:
                    checks.append(printed == value)
            if not checks:
                continue
            out.append(dict(claim=name, node=NODES[node], document_value=document, codex_stdout_value=printed,
                            my_value=value, reproduced=all(checks)))
    return out


# ---------------------------------------------------------------- gaps: what the journals contain

def field_names(folder: Path) -> dict:
    def walk(item, prefix, out):
        if isinstance(item, dict):
            for k, v in item.items():
                name = "*" if re.fullmatch("[0-9a-f]{12,}", k) else k
                out.add(prefix + name)
                walk(v, prefix + name + ".", out)
        elif isinstance(item, list):
            for v in item:
                walk(v, prefix, out)

    names = {}
    for journal in ("issued", "reference", "received"):
        found = set()
        for line in (folder / (journal + ".jsonl")).read_bytes().splitlines():
            walk(json.loads(line), "", found)
        names[journal + ".jsonl"] = sorted(found)
    uri = (folder / "result.sqlite").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        for table, in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
            columns = [c[1] for c in db.execute("PRAGMA table_info(%s)" % table)]
            if table == "orders":
                found = set()
                for doc, in db.execute("SELECT doc FROM orders"):
                    walk(json.loads(doc), "doc.", found)
                columns += sorted(found)
            names["result.sqlite:" + table] = columns
    return names


GAP_QUESTIONS = (
    ("time of an external confirmation", ("confirm", "extern", "independent", "second_source")),
    ("time of a defensive action", ("action", "mutat", "defen", "reconfig")),
    ("an executed defensive action", ("action", "mutat", "executed", "reconfig")),
    ("an outcome of a regular task under an action", ("outcome", "sla", "regular", "background")),
    ("an outcome of a goal task under an action", ("outcome", "goal", "attack", "target")),
)


def gaps(names: dict) -> list:
    flat = [source + ":" + n for source, fields in names.items() for n in fields]
    out = []
    for quantity, words in GAP_QUESTIONS:
        found = [n for n in flat if any(w in n.lower() for w in words)]
        out.append(dict(quantity=quantity, words_searched=list(words), matching_field_names=found,
                        fields_found=len(found), field_names_searched=len(flat)))
    return out


# ---------------------------------------------------------------- everything together

def compute() -> dict:
    direct = series_dir()
    require(direct is not None, "series binding37/direct with check_need.py is not available")
    table = base.policy_table(direct.parents[1])
    singles = {p + "|" + h: base.single_phase(table, p, h) for p, h in POLICY_HISTORIES}
    pstate_tables = [base.single_phase(table, "Pstate", h) for h in table["histories"]]
    codex = codex_run(direct)
    printed = codex.pop("numbers")
    side = CONTROLLER_SIDE + ("requests_conflict_only",)
    codex["numbers_controller_side"] = {node: {k: v[k] for k in side} for node, v in printed.items()}
    result = dict(
        message="08", document="closed_loop/binding37/direct/NEED.md", series="closed_loop/binding37/direct",
        nodes=NODES, deadline_ns=AGE_NS,
        not_in_this_task_or_series=dict(
            evidence_kind=EVIDENCE_CODE + " и " + EVIDENCE_DOCUMENT, new_measurements=0,
            confirmation_requests_executed=0, defensive_actions_executed=0, outcomes_under_an_action_observed=0),
        evidence_kinds=dict(
            codex_run=EVIDENCE_RECOUNT + " (программа Codex запущена без изменений)",
            document_numbers=EVIDENCE_DOCUMENT, controller_side_recount=EVIDENCE_RECOUNT,
            rule_t=EVIDENCE_MODEL, reference_role_block=EVIDENCE_MODEL + "; " + REFERENCE_NOTE,
            selection_rule=EVIDENCE_CODE + " и " + EVIDENCE_DOCUMENT, gaps=EVIDENCE_RECOUNT + " (имена полей)"),
        class_order=list(CLASS_ORDER), step_order=list(STEP_ORDER), strata=list(STRATA),
        grid=dict(confirm_bound_ns=list(CONFIRM_BOUNDS_NS), action_bound_ns=list(ACTION_BOUNDS_NS),
                  note="assumed bounds of the calculation; null means that no source exists; no confirmation "
                       "service and no defensive action was run or timed"),
        policy_single_phase=singles,
        pstate_same_for_every_history=all(t == pstate_tables[0] for t in pstate_tables),
        age_field="received.jsonl applied minus issued.jsonl begin (the age used by Codex)",
        codex_run=codex, selection_vs_codex_route=route_agreement(direct),
        integrity={}, agreement_with_codex_rows={}, controller_side={}, rule_t={}, field_names={}, gaps={})
    block = dict(note=REFERENCE_NOTE, evidence_kind=EVIDENCE_MODEL,
                 idealisation="every requested confirmation returns the reference role exactly at the recorded "
                              "age plus the confirm bound and never fails (the idealisation of NEED.md); a "
                              "confirmation that exceeds its bound is not modelled",
                 codex_printed_numbers={node: {k: n for k, n in v.items() if k not in side}
                                        for node, v in printed.items()},
                 recount={}, classification={}, baselines={})
    data, mine = {}, {}
    for node in NODES:
        primary = B.read_node(direct / node)
        rows = data[node] = primary["rows"]
        result["integrity"][node] = dict(
            sessions=primary["sessions"], operations=len(rows), index_sha256=primary["index_sha256"],
            files_checked=primary["files_checked"], files_matching=primary["files_matching"],
            timely_rows_with_code=sum((r["age"] < AGE_NS) == (r["code"] is not None) for r in rows))
        result["agreement_with_codex_rows"][node] = B.agreement(rows, B.codex_rows(direct, node))
        mine[node], result["controller_side"][node], block["recount"][node] = own_numbers(rows)
        result["rule_t"][node], block["classification"][node], block["baselines"][node] = {}, {}, {}
        for name, single in singles.items():
            result["rule_t"][node][name] = dict(
                requests_possible=dependence(rows, single),
                cells=[rule_t_cell(rows, single, c, a) for c in CONFIRM_BOUNDS_NS for a in ACTION_BOUNDS_NS])
            block["classification"][node][name] = reference_grid(rows, single)
            block["baselines"][node][name] = baselines(rows, single)
        names = field_names(direct / node)
        result["field_names"][node] = names
        result["gaps"][node] = gaps(names)
    result["comparison_controller_side"] = comparison(side, printed, mine)
    block["comparison"] = comparison([n for n in DOCUMENT if n not in side], printed, mine)
    controller_pairs, reference_pairs = pair_examples(data[B.PAIR_NODE], singles)
    result["pairs_message_07"] = dict(node=NODES[B.PAIR_NODE], sessions=controller_pairs)
    block["pairs_message_07"] = dict(node=NODES[B.PAIR_NODE], sessions=reference_pairs)
    result["reference_role_block"] = block

    cells = [c for node in NODES for g in result["rule_t"][node].values() for c in g["cells"]]
    classes = [c for node in NODES for g in block["classification"][node].values() for c in g] + \
              [c for node in NODES for g in block["baselines"][node].values() for c in g.values()]
    checks = dict(
        files_match_index=all(v["files_matching"] == v["files_checked"] for v in result["integrity"].values()),
        rows_equal_to_codex=all(v["equal"] == v["operations"] == 5600
                                for v in result["agreement_with_codex_rows"].values()),
        codex_tests_pass=bool(codex["unittest"]["ok"]),
        selection_equal_to_codex_route=(result["selection_vs_codex_route"]["equal"]
                                        == result["selection_vs_codex_route"]["inputs"] == 3 * 5 * 81),
        controller_side_numbers_reproduced=all(c["reproduced"] for c in result["comparison_controller_side"]),
        numbers_needing_the_reference_role_reproduced=all(c["reproduced"] for c in block["comparison"]),
        requests_only_on_the_four_codes=all(
            not v["groups_with_request_outside_the_four_codes"] and not v["operations_with_the_four_codes_without_request"]
            for v in result["controller_side"].values()),
        groups_with_request_are_the_mixed_groups=all(
            v["mixed_groups_equal_groups_with_request"] for v in block["recount"].values()),
        phase_policies_seed_independent=all(table["seed_independent"][p] for p in B.PHASE_POLICIES),
        rule_t_cells_cover_every_operation=all(sum(c["steps"]) == 5600 for c in cells),
        classes_cover_every_operation=all(sum(c["all"]) == 5600 for c in classes),
        no_field_for_the_five_questions=all(not g["matching_field_names"]
                                            for v in result["gaps"].values() for g in v))
    result["checks"] = checks
    result["all_checks_hold"] = all(checks.values())
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="store need38_check.json next to the program")
    args = parser.parse_args(argv)
    if series_dir() is None:
        print("series binding37/direct with check_need.py is not available (set CV_MAIN_ROOT)", file=sys.stderr)
        return 2
    result = compute()
    text = base.dump(result)
    sys.stdout.write(text)
    if args.write:
        OUTPUT.write_bytes(text.encode("utf-8"))
    return 0 if result["all_checks_hold"] else 1


if __name__ == "__main__":
    sys.exit(main())
