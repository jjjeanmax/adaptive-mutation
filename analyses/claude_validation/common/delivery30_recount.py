"""Independent recount of the numbers of closed_loop/delivery30/README.md.

Evidence kind: recount of old logs. Own code only: delivery30/audit.py and the
estimator are neither imported nor called. The archive is opened read-only.

Run from analyses/claude_validation/common:

    python -B delivery30_recount.py            # prints JSON
    python -B delivery30_recount.py --write    # also writes delivery30_recount.json next to this file

The README values are typed in below by hand from README.md of revision dbced49.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.adapters import delivery30 as D  # noqa: E402

README = {
    "sessions": 1080, "operations": 4320,
    "variants": {"bound": (2520, 720, 1080, 900), "plain": (2040, 600, 1680, 600),
                 "no_context": (0, 0, 4320, 0), "no_case": (120, 1200, 3000, 0)},
    "conditions_main": {"correct": (720, 0, 0, 300), "missing": (600, 0, 120, 200),
                        "swapped": (600, 0, 120, 200), "stale": (600, 0, 120, 200),
                        "wrong": (0, 0, 720, 0), "common": (0, 720, 0, 0)},
    "roles_main": {"q0": (120, 120, 480), **{q: (480, 120, 120) for q in D.PHASES[1:]}},
    "changes_main": {"changes": 1800, "both_right": 900, "new_right": 1050, "carried_over_matches": 60,
                     "kept": 360, "kept_both_right": 210},
    "deadline": {"observed": {"late": 0, "median_ns": 14068422, "max_ns": 112072491},
                 "observed_mtd": {"late": 0, "median_ns": 14797187.5, "max_ns": 33535764}},
    "routine_redirects_fault_free": {"observed": (69, 69), "observed_mtd": (50, 50)},
    "marker_two_classes_fault_free": (720, 720),
    "direct_rule_fault_free": (720, 720),
    "direct_rule_all": {"right": 3600, "excluded": 720},
    "signatures_correct_plus_common": {"groups": 10, "sizes": [24, 120], "min_errors": 240, "of": 1440},
}


def verdict(mine, readme):
    return {"mine": mine, "readme": readme, "status": "confirmed" if mine == readme else "different"}


def recount(folder: Path) -> dict:
    archive = D.load(folder)
    reference = D.load_scoring_reference(folder, archive)
    out: dict = {"folder": folder.name, "node_per_readme": archive["node"], "index_sha256": archive["index_sha256"]}

    ops = list(D.operations(archive))
    out["sessions"] = verdict(len(archive["issued"]), README["sessions"])
    out["distinct_sessions"] = len({op["session"] for op in ops})
    out["tasks"] = len({op["task"] for op in ops})
    out["operations"] = verdict(len({op["operation"] for op in ops}), README["operations"])
    out["reference_sources_disagree"] = len(reference.disagreements)
    out["packet_sha256_matches_recomputed"] = [sum(op["packet_sha256_matches"] for op in ops), len(ops)]

    # --- order of the stamps on the node clock, all operations
    def ordered(op):
        r, a = op["row"], op["ack"]
        return (op["begin"] < r["sent"] < r["started"] <= r["start"] < r["verified"] < op["cut"] < op["tick"]
                < op["issued"] < a["accepted"] <= a["checked"] <= a["applied"] < a["written"])
    out["stamps_in_expected_order"] = [sum(map(ordered, ops)), len(ops)]
    out["order_end_minus_begin_equals_limit"] = [
        sum(op["row"]["order"]["end"] - op["begin"] == D.AGE_NS for op in ops if op["row"]["order"] is not None),
        sum(op["row"]["order"] is not None for op in ops)]
    out["first_use_before_estimate"] = {
        "operations_with_use_stamp": sum("used" in op["row"] for op in ops),
        "use_before_tick": sum(op["row"]["used"] < op["tick"] for op in ops if "used" in op["row"]),
        "operation_start_before_tick": [sum(op["row"]["start"] < op["tick"] for op in ops), len(ops)]}

    # --- three readings of the answer
    views = {moment: D.scored_rows(archive, reference, moment=moment) for moment in ("applied", "checked", "issued")}
    rows = views["applied"]
    out["answers_same_in_three_readings"] = {
        moment: [sum(a["answers"] == b["answers"] for a, b in zip(rows, views[moment])), len(rows)]
        for moment in ("checked", "issued")}

    # --- design
    design = Counter((r["condition"], r["role"]) for r in rows)
    out["design"] = {
        "sessions_per_condition": dict(sorted(Counter(reference.condition_by_session.values()).items())),
        "operations_per_condition_and_role": sorted(set(design.values())),
        "cells_condition_x_role": len(design),
        "task_role_pairs": sorted(set(Counter((r["previous"]["role"], r["role"]) for r in rows
                                              if r["previous"]).values())),
        "task_role_pairs_distinct": len({(r["previous"]["role"], r["role"]) for r in rows if r["previous"]}),
        "routine_operations_per_condition_and_mechanism": sorted(set(Counter(
            (r["condition"], reference.mechanism_by_operation[r["operation"]])
            for r in rows if r["role"] == "q0").values())),
    }

    # --- table of four variants
    table = {}
    for variant in D.VARIANTS:
        c, ch = D.counts(rows, variant), D.role_changes(rows, variant)
        mine = (c["right_single"], c["reference_excluded"], c["ambiguous"], ch["both_right"])
        table[variant] = dict(verdict(mine, README["variants"][variant]), n=c["n"], changes=ch["changes"])
    out["variants"] = table

    # --- six conditions, main variant
    table = {}
    for condition in D.CONDITIONS:
        group = [r for r in rows if r["condition"] == condition]
        c, ch = D.counts(group), D.role_changes(group)
        mine = (c["right_single"], c["reference_excluded"], c["ambiguous"], ch["both_right"])
        table[condition] = dict(verdict(mine, README["conditions_main"][condition]), n=c["n"],
                                changes=ch["changes"])
    out["conditions_main"] = table

    # --- roles, main variant
    table = {}
    for role in D.PHASES:
        c = D.counts([r for r in rows if r["role"] == role])
        table[role] = dict(verdict((c["right_single"], c["reference_excluded"], c["ambiguous"]),
                                   README["roles_main"][role]), n=c["n"])
    out["roles_main"] = table
    out["thresholds_per_role"] = {"min_right_80pct_of_720": int(Fraction(80, 100) * 720),
                                  "max_excluded_5pct_of_720": int(Fraction(5, 100) * 720),
                                  "roles_meeting_both": [q for q, v in table.items()
                                                         if v["mine"][0] >= 576 and v["mine"][1] <= 36]}

    ch = D.role_changes(rows)
    out["changes_main"] = verdict({k: ch[k] for k in README["changes_main"]}, README["changes_main"])
    both = Counter()
    for r in rows:
        a = r["previous"]
        if a is not None:
            both[a["role"], r["role"]] += (a["answers"]["bound"] == [a["role"]]
                                           and r["answers"]["bound"] == [r["role"]])
    out["both_ends_right_per_60"] = {
        "with_q0": sorted({both[a, b] for a, b in product(D.PHASES, D.PHASES) if a != b and "q0" in (a, b)}),
        "between_q1_q5": sorted({both[a, b] for a, b in product(D.PHASES[1:], D.PHASES[1:]) if a != b})}

    # --- deadline
    d = D.deadline(rows)
    out["deadline"] = dict(verdict({"late": d["late"], "median_ns": d["median_ns"], "max_ns": d["max_ns"]},
                                   README["deadline"][folder.name]), n=d["n"], min_ns=d["min_ns"],
                           median_times_two_ns=d["median_times_two_ns"], limit_ns=d["limit_ns"])

    good = [r for r in rows if r["condition"] == "correct"]
    redirects = D.counts([r for r in good if r["role"] == "q0" and r["redirect"]])
    out["routine_redirects_fault_free"] = verdict((redirects["right_single"], redirects["n"]),
                                                  README["routine_redirects_fault_free"][folder.name])

    # --- what reveals membership in the teaching scenario
    def two_classes(group, feature):
        return sum(bool(r[feature]) == (r["role"] != "q0") for r in group)
    out["marker_two_classes_fault_free"] = verdict((two_classes(good, "marker_present"), len(good)),
                                                   README["marker_two_classes_fault_free"])
    out["marker_two_classes_by_condition"] = {
        c: [two_classes([r for r in rows if r["condition"] == c], "marker_present"), 720] for c in D.CONDITIONS}
    out["marker_equals_launch_channel_xor_common"] = [
        sum(r["marker_present"] == ((r["launch_channel"] == "case") != (r["condition"] == "common"))
            for r in rows), len(rows)]
    out["launch_channel_equals_class"] = [
        sum((r["launch_channel"] == "case") == (r["role"] != "q0") for r in rows), len(rows)]
    out["other_single_features_two_classes_fault_free"] = {
        f: max(two_classes(good, f), len(good) - two_classes(good, f))
        for f in ("order_present", "order_scope_current", "order_target_same", "stored")}
    out["direct_rule_fault_free"] = verdict((sum(D.direct_rule(r) == r["role"] for r in good), len(good)),
                                            README["direct_rule_fault_free"])
    right = sum(D.direct_rule(r) == r["role"] for r in rows)
    out["direct_rule_all"] = dict(verdict({"right": right, "excluded": len(rows) - right},
                                          README["direct_rule_all"]), n=len(rows))
    out["direct_rule_by_condition"] = {
        c: [sum(D.direct_rule(r) == r["role"] for r in rows if r["condition"] == c), 720] for c in D.CONDITIONS}

    # --- how much of the main variant is carried by the marker and by the order
    cross = defaultdict(Counter)
    for r in rows:
        answer = r["answers"]["bound"]
        kind = "right_single" if answer == [r["role"]] else ("excluded" if r["role"] not in answer else "ambiguous")
        cross[(r["marker_present"], r["order_scope_current"], r["order_target_same"])][kind] += 1
    out["main_variant_by_marker_order_current_target_same"] = {
        f"marker={m},order_current={c},target_same={s}": dict(sorted(v.items()))
        for (m, c, s), v in sorted(cross.items())}

    # --- signatures in fault-free plus common error
    by = defaultdict(Counter)
    for r in rows:
        if r["condition"] in ("correct", "common"):
            by[(r["src"], r["field"], r["stored"], r["marker_present"], r["order_scope_current"],
                r["order_target_same"])][r["role"]] += 1
    sizes = sorted({tuple(sorted(c.values())) for c in by.values()})
    out["signatures_correct_plus_common"] = verdict(
        {"groups": len(by), "sizes": list(sizes[0]) if len(sizes) == 1 else [list(s) for s in sizes],
         "min_errors": sum(sum(c.values()) - max(c.values()) for c in by.values()),
         "of": sum(sum(c.values()) for c in by.values())}, README["signatures_correct_plus_common"])

    # --- the same question for the addressee of the order (second channel of membership)
    out["order_target_same_equals_routine_by_condition"] = {
        c: [sum(r["order_target_same"] == (r["role"] == "q0") for r in rows if r["condition"] == c), 720]
        for c in D.CONDITIONS}

    # --- is the stored answer a function of the plan cell and of the inputs?
    by_op = {op["operation"]: op for op in ops}
    determinism = {}
    for variant in D.VARIANTS:
        cell, signature = defaultdict(set), defaultdict(set)
        for r in rows:
            reply = by_op[r["operation"]]["replies"][variant]
            answer = (tuple(reply[0]), reply[1])
            cell[(r["condition"], r["role"], reference.mechanism_by_operation[r["operation"]])].add(answer)
            signature[(r["marker_present"], r["order_present"], r["order_scope_current"],
                       r["order_target_same"], r["field"], r["stored"], r["src"])].add(answer)
        determinism[variant] = {"plan_cells": len(cell),
                                "max_distinct_answers_per_plan_cell": max(map(len, cell.values())),
                                "input_signatures": len(signature),
                                "max_distinct_answers_per_signature": max(map(len, signature.values()))}
    out["answer_is_function_of"] = determinism
    out["distinct_answers_main_variant"] = {
        "+".join(k): v for k, v in sorted(Counter(tuple(op["replies"]["bound"][0]) for op in ops).items())}
    out["valid_until_minus_begin_single_main"] = {
        str(k): v for k, v in sorted(Counter(op["replies"]["bound"][2] - op["begin"] for op in ops
                                             if len(op["replies"]["bound"][0]) == 1).items())}

    # --- where the time goes (one clock per node); the median is reported doubled to stay an integer
    def spread(values):
        values = sorted(values)
        half = len(values) // 2
        twice = values[half - 1] + values[half] if len(values) % 2 == 0 else 2 * values[half]
        return {"n": len(values), "min_ns": values[0], "median_times_two_ns": twice, "max_ns": values[-1]}
    out["segments"] = {
        "begin_to_cut": spread(op["cut"] - op["begin"] for op in ops),
        "cut_to_tick": spread(op["tick"] - op["cut"] for op in ops),
        "tick_to_issued_one_call_for_2_tasks_x_4_variants": spread(op["issued"] - op["tick"] for op in ops),
        "issued_to_received_by_executor": spread(op["ack"]["accepted"] - op["issued"] for op in ops),
        "received_to_usable": spread(op["ack"]["applied"] - op["ack"]["accepted"] for op in ops),
        "usable_to_final_write": spread(op["ack"]["written"] - op["ack"]["applied"] for op in ops),
        "operation_start_to_issued": spread(op["issued"] - op["row"]["start"] for op in ops),
        "validity_left_when_usable_single_main": spread(
            op["replies"]["bound"][2] - op["ack"]["applied"] for op in ops
            if len(op["replies"]["bound"][0]) == 1)}
    out["collection_span_ns"] = max(op["ack"]["written"] for op in ops) - min(op["begin"] for op in ops)

    out["sessions_by_right_answers_main"] = D.clusters(rows)
    out["reasons_main_variant"] = dict(sorted(Counter(op["replies"]["bound"][1] for op in ops).items()))
    out["answer_sizes_main_variant"] = dict(sorted(Counter(len(op["replies"]["bound"][0]) for op in ops).items()))
    out["valid_until_null_main_variant"] = {
        "single_with_null": sum(len(op["replies"]["bound"][0]) == 1 and op["replies"]["bound"][2] is None
                                for op in ops),
        "multiple_with_value": sum(len(op["replies"]["bound"][0]) > 1 and op["replies"]["bound"][2] is not None
                                   for op in ops)}
    return out


def shown_root(root: Path) -> str:
    """The series folder as a path inside its repository.

    The stored file must not carry a path of the machine it was written on, so only the part
    from the folder ``analyses`` on is kept (the folder name alone when there is no such part).
    """
    parts = root.resolve().parts
    if "analyses" in parts:
        return "/".join(parts[len(parts) - 1 - parts[::-1].index("analyses"):])
    return root.name


def main() -> int:
    root = D.series_root()
    if root is None:
        print("delivery30 not found: set DELIVERY30_ROOT", file=sys.stderr)
        return 2
    result = {"evidence_kind": "recount_of_old_logs", "series_root": shown_root(root),
              "nodes": {name: recount(root / name) for name in ("observed", "observed_mtd")}}
    text = json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True)
    print(text)
    if "--write" in sys.argv[1:]:
        (Path(__file__).resolve().parent / "delivery30_recount.json").write_text(text + "\n", encoding="utf-8",
                                                                                newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
