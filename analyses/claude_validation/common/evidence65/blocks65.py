"""Census of the blocks of saved stand runs: which of five records each block carries (Codex message 65).

    python -X utf8 -B blocks65.py --root NAME=DIR [--rev NAME=REV] --run NAME:REL [--run ...] --out FILE [--check]

A run is a directory with journals/*.jsonl (optionally evaluation.json and scenario.json), or a capture archive
*.json.gz holding one JSON object {relative name: file text} with <prefix>/journals/*.jsonl. REL is relative to the
root named NAME. Nothing is measured or run; the program only reads stored records. Standard library only;
deterministic output (sorted keys, no times, no machine paths). --check recomputes and compares byte for byte
with FILE (exit 1 on difference).

Items per block (raw journal records; the stored evaluation.json is read only as a cross-reference):
 1 observed_to_common_deadline: the additional task carries the recipient's deadline_covered record on the clock of
   its confirmed open (same five keys, since_open_mono_ns - u >= the run's common deadline, where u is the monotonic
   resolution clocks.monotonic.resolution_ns of the recipient's start record with that clock_id: the agreed rule
   'compare' of evaluate_v3.py, supervision reached L iff D - u >= L; no start record or no u: not counted). The
   coordinator's coverage_confirmed naming it (same keys, recipient clock, covering_seq, covered_seq and
   since_open_mono_ns) is reported apart. null when the journal format has no such record (versions 1 and 2:
   coverage there is only recomputed from heartbeats).
   Block status (message 66, rule 1), from the additional task: 'confirmed_complete' only when the recipient's
   deadline_covered and the coordinator's matching coverage_confirmed both exist for the same five keys and the
   confirmation names the recipient clock that carries deadline_covered; that clock must be the valid clock of the
   task's confirmed open: one start record of that clock_id, start before open by seq, open_confirmed.open_mono_ns
   present (stand-v3 formats) and equal to the open record's mono_ns, deadline_covered.open_seq equal to the open
   record's seq. A restarted or replaced recipient (another clock_id) is not valid for an earlier open. Recipient
   record without the confirmation: 'incomplete_reconciliation' (the recipient readings are kept). No recipient
   record: 'observation_not_recorded' (with or without the coordinator's coverage_unconfirmed). Neither status is an
   outcome of the task, and the absence of a record or message is never counted as non-delivery.
 2 recipient_outcome_by_key (recipient readings, not an outcome): the additional task has an open record on a
   recipient clock with the five declared keys (run_id, block, session, task, operation), the coordinator's open
   confirmation names that clock, and the recipient's own records on that clock carry three distinct part numbers,
   or deadline_covered. Presence only: the content of the parts is not judged here (the stored evaluation's verdict
   is given apart).
 3 regular_task_outcome: the same as item 2 for the regular task.
 4 record_looking_like_forecast_order_not_checked: some record of the block has a field whose name looks like a
   forecast, prediction, phase, estimate or decision. The order of forecast and decision is NOT checked (no link by
   decision id, no seq order); the item is an upper bound for 'forecast before decision'. null when no journal of
   the run has such a field (absent from the format).
 5 measured_constraints: status_field_in_all_meter_records and latency_field_in_all_meter_records (field presence
   in the meter request records that exist, not completeness of the load window), cpu and readiness (field names).
   Each true / false / null (null: absent from every journal of the run). complete iff all four are true.
   Completeness of the load window is reported apart: meter_request_records against meter_request_records_expected
   = number of tasks of the meter's block_open x (window_slots + number of outside_slots) (null when block_open has
   no such fields), and the stored evaluation's planned_norm_block / background_norm_block (cross-reference).
Policy: a field named policy, policy_id, policy_name, variant, arm or strategy in declare_block, declare,
run_start or the scenario block; null if none. The scenario label 'control' (C1, K1 ...) is reported apart and is
not a policy.
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from pathlib import Path, PurePosixPath

KEY5 = ("run_id", "block", "session", "task", "operation")
POLICY_KEYS = ("policy", "policy_id", "policy_name", "variant", "arm", "strategy")
FORECAST_RE = re.compile(r"forecast|predict|phase|estimat|decision")
CPU_RE = re.compile(r"cpu|load_?avg|utiliz")
READINESS_RE = re.compile(r"readiness|time_to_ready|service_ready")
STEP_ACTIONS = ("attempt", "renew")
NODE_ROLES = ("recipient", "meter", "service")


class InputError(Exception):
    pass


# ------------------------------------------------------------------ loading

def parse_jsonl(text: str) -> tuple[list, int]:
    """Records of one journal and the number of lines that are not JSON objects (torn tails etc.)."""
    recs, bad = [], 0
    for line in text.split("\n"):
        if line.strip() == "":
            continue
        try:
            r = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if type(r) is dict:
            recs.append(r)
        else:
            bad += 1
    return recs, bad


def load_run(root: Path, rel: str) -> dict:
    """{'journals': {name: text}, 'evaluation': text|None, 'scenario': text|None, 'kind': 'directory'|'archive'}"""
    path = root.joinpath(*PurePosixPath(rel).parts)
    if path.is_dir():
        jdir = path / "journals"
        if not jdir.is_dir():
            raise InputError(f"{rel}: no journals directory")
        journals = {p.name: p.read_bytes().decode("utf-8") for p in sorted(jdir.glob("*.jsonl"))}
        ev = path / "evaluation.json"
        sc = path / "scenario.json"
        return {"kind": "directory", "journals": journals,
                "evaluation": ev.read_bytes().decode("utf-8") if ev.is_file() else None,
                "scenario": sc.read_bytes().decode("utf-8") if sc.is_file() else None}
    if path.is_file() and path.name.endswith(".json.gz"):
        files = json.loads(gzip.decompress(path.read_bytes()).decode("utf-8"))
        if type(files) is not dict:
            raise InputError(f"{rel}: archive is not an object of files")
        prefixes = sorted({k.rsplit("/journals/", 1)[0] for k in files if "/journals/" in k and k.endswith(".jsonl")})
        if len(prefixes) != 1:
            raise InputError(f"{rel}: expected one run with journals in the archive, found {len(prefixes)}")
        p = prefixes[0]
        journals = {k.rsplit("/", 1)[1]: v for k, v in sorted(files.items())
                    if k.startswith(p + "/journals/") and k.endswith(".jsonl")}
        return {"kind": "archive", "archive_prefix": p, "journals": journals,
                "evaluation": files.get(p + "/evaluation.json"), "scenario": files.get(p + "/scenario.json")}
    raise InputError(f"{rel}: neither a run directory nor a .json.gz capture")


# ------------------------------------------------------------------ helpers

def _k5(r) -> tuple:
    return tuple(r.get(k) for k in KEY5)


def _field_names(recs) -> set:
    return {k for r in recs for k in r}


def _matching(names, rx) -> list:
    return sorted(n for n in names if rx.search(n))


def _policy_of(*sources):
    for where, rec in sources:
        if type(rec) is not dict:
            continue
        for k in POLICY_KEYS:
            if k in rec:
                return {"field": f"{where}.{k}", "value": rec[k]}
    return None


# ------------------------------------------------------------------ one run

def census_run(name: str, rel: str, loaded: dict) -> dict:
    journals = {}
    torn = {}
    for jname, text in loaded["journals"].items():
        recs, bad = parse_jsonl(text)
        journals[jname] = recs
        if bad:
            torn[jname] = bad
    allrecs = [r for recs in journals.values() for r in recs]
    coord = [r for r in allrecs if r.get("role") == "coordinator"]
    if not coord:
        raise InputError(f"{rel}: no coordinator records")
    by_role = {}
    for r in allrecs:
        by_role.setdefault(r.get("role"), []).append(r)

    formats = sorted({r["journal_format"] for r in allrecs if r.get("event") == "start" and "journal_format" in r})
    fmt = formats[0] if len(formats) == 1 else ("none" if not formats else "mixed")
    run_start = next((r for r in coord if r.get("event") == "run_start"), {})
    placement = run_start.get("placement")
    deployment = (placement or {}).get("deployment") or run_start.get("deployment") or (
        run_start.get("mode") if run_start.get("mode") in ("local", "remote") else None)
    node_platforms = sorted({(r.get("role"), r.get("platform")) for r in allrecs
                             if r.get("event") == "start" and r.get("role") in NODE_ROLES})
    plats = {p for _, p in node_platforms}
    if deployment == "remote" and plats == {"linux"}:
        origin = "guest_nodes"
    elif deployment in ("local", "local-loopback") or (deployment is None and plats <= {"win32", None}):
        origin = "local_controls"
    else:
        origin = "unknown"

    evaluation = json.loads(loaded["evaluation"]) if loaded.get("evaluation") else None
    scenario = json.loads(loaded["scenario"]) if loaded.get("scenario") else None

    # common deadline
    modes = [r for r in coord if r.get("event") == "declare_mode"]
    rec_open_deadlines = sorted({r["deadline_ns"] for r in by_role.get("recipient", [])
                                 if r.get("event") == "open" and "deadline_ns" in r})
    if modes:
        deadlines = sorted({r["deadline_ns"] for r in modes})
        deadline = {"value_ns": deadlines[0] if len(deadlines) == 1 else None,
                    "source": "coordinator declare_mode.deadline_ns", "common_to_all_blocks": len(deadlines) == 1}
    elif rec_open_deadlines:
        deadline = {"value_ns": rec_open_deadlines[0] if len(rec_open_deadlines) == 1 else None,
                    "source": "recipient open.deadline_ns", "common_to_all_blocks": len(rec_open_deadlines) == 1}
    elif evaluation and "constants" in evaluation and "deadline_ns" in evaluation["constants"]:
        deadline = {"value_ns": evaluation["constants"]["deadline_ns"],
                    "source": "evaluation.json constants.deadline_ns (not in the journals)",
                    "common_to_all_blocks": True}
    else:
        deadline = {"value_ns": None, "source": None, "common_to_all_blocks": False}
    dl = deadline["value_ns"]

    names = _field_names(allrecs)
    event_names = sorted({r.get("event") for r in allrecs if isinstance(r.get("event"), str)})
    forecast_fields = _matching(names, FORECAST_RE) + [f"event:{e}" for e in _matching(event_names, FORECAST_RE)]
    cpu_fields = _matching(names, CPU_RE)
    readiness_fields = _matching(names, READINESS_RE)
    has_deadline_record = any(r.get("event") == "deadline_covered" for r in by_role.get("recipient", []))
    deadline_record_in_format = fmt.startswith("stand-v3")

    # blocks in coordinator order
    blocks = []
    decl_blocks = [r for r in coord if r.get("event") == "declare_block"]
    declares = [r for r in coord if r.get("event") == "declare"]
    if decl_blocks:
        for r in decl_blocks:
            blocks.append({"block": r["block"], "order": r.get("order"), "control": r.get("control"), "rec": r})
    else:
        seen = []
        for r in declares:
            if r.get("block") not in seen:
                seen.append(r.get("block"))
        for i, b in enumerate(seen, 1):
            blocks.append({"block": b, "order": i, "control": b, "rec": None})
    scen_blocks = {}
    if scenario and isinstance(scenario.get("blocks"), list):
        for sb in scenario["blocks"]:
            if isinstance(sb, dict) and "control" in sb:
                scen_blocks[sb["control"]] = sb

    eval_tasks = {}
    eval_pairs = {}
    if evaluation:
        for t in evaluation.get("tasks", []) or []:
            if isinstance(t, dict) and isinstance(t.get("key"), dict):
                eval_tasks[_k5(t["key"])] = t
        for p in evaluation.get("pairs", []) or []:
            if isinstance(p, dict):
                eval_pairs[p.get("block")] = p

    recipient = by_role.get("recipient", [])
    mono_res = {}
    starts = {}
    for r in recipient:
        if r.get("event") == "start":
            starts.setdefault(r.get("clock_id"), []).append(r)
    for r in recipient:
        if r.get("event") == "start":
            res = ((r.get("clocks") or {}).get("monotonic") or {}).get("resolution_ns")
            if isinstance(res, int) and not isinstance(res, bool):
                mono_res.setdefault(r.get("clock_id"), res)
    meter_open = {}
    for r in by_role.get("meter", []):
        if r.get("event") == "block_open":
            meter_open.setdefault(r.get("block"), r)
    opens = {}
    for r in recipient:
        if r.get("event") == "open":
            opens.setdefault(_k5(r), []).append(r)
    covered = {}
    for r in recipient:
        if r.get("event") == "deadline_covered":
            covered.setdefault(_k5(r), []).append(r)
    parts = {}
    for r in recipient:
        if r.get("event") == "part":
            parts.setdefault((_k5(r), r.get("clock_id")), set()).add(r.get("part"))
    open_conf = {}
    for r in coord:
        if r.get("event") in ("open_confirmed", "open_acknowledged"):
            open_conf.setdefault(_k5(r), []).append(r)
    cov_conf = {}
    cov_unconf = {}
    for r in coord:
        if r.get("event") == "coverage_confirmed":
            cov_conf.setdefault(_k5(r), []).append(r)
        elif r.get("event") == "coverage_unconfirmed":
            cov_unconf.setdefault(_k5(r), []).append(r)
    client_steps = {}
    for r in by_role.get("client", []):
        if r.get("event") == "send" and r.get("action") in STEP_ACTIONS:
            client_steps.setdefault(_k5(r), []).append(r.get("tick"))
    meter_reqs = {}
    for r in by_role.get("meter", []):
        if r.get("event") in ("request", "request_outside_window"):
            meter_reqs.setdefault(r.get("block"), []).append(r)

    out_blocks = []
    for b in blocks:
        bid = b["block"]
        sides = {}
        for r in declares:
            if r.get("block") == bid and r.get("side") in ("regular", "additional"):
                sides[r["side"]] = r
        policy = _policy_of(("declare_block", b["rec"]), ("run_start", run_start),
                            *[(f"declare[{s}]", sides[s]) for s in sorted(sides)],
                            ("scenario.blocks", scen_blocks.get(b["control"])))

        def task_view(side):
            d = sides.get(side)
            if d is None:
                return None
            k = _k5(d)
            op = opens.get(k, [])
            confirmed_clocks = {c.get("recipient_clock_id") for c in open_conf.get(k, [])
                                if c.get("reply_status", 200) == 200 or c.get("event") == "open_acknowledged"}
            open_clock = next((o.get("clock_id") for o in op if o.get("clock_id") in confirmed_clocks), None)
            u = mono_res.get(open_clock)
            # validity of the recipient clock for this open (message 66, rule 1): one start record of the
            # clock, start before open on that clock, the coordinator's open confirmation carries the open's
            # own reading of that clock; a restarted or replaced recipient has another clock_id
            open_rec = next((o for o in op if o.get("clock_id") == open_clock), None) if open_clock else None
            st = starts.get(open_clock, []) if open_clock else []
            confs = [c for c in open_conf.get(k, []) if c.get("recipient_clock_id") == open_clock]
            # in the stand-v3 formats every open confirmation of that clock must carry open_mono_ns and it must
            # equal the open record's mono_ns (a missing field does not pass); older formats have no such field
            clock_valid = bool(
                open_rec is not None and len(st) == 1 and isinstance(st[0].get("seq"), int)
                and isinstance(open_rec.get("seq"), int) and st[0]["seq"] < open_rec["seq"]
                and (bool(confs) or not deadline_record_in_format)
                and all(("open_mono_ns" in c and c["open_mono_ns"] == open_rec.get("mono_ns"))
                        if deadline_record_in_format else
                        ("open_mono_ns" not in c or c["open_mono_ns"] == open_rec.get("mono_ns"))
                        for c in confs))
            on_clock = [c for c in covered.get(k, []) if open_clock is not None and c.get("clock_id") == open_clock]
            dcs = [c for c in on_clock if dl is not None and u is not None and clock_valid
                   and isinstance(c.get("since_open_mono_ns"), int) and c["since_open_mono_ns"] - u >= dl
                   and c.get("open_seq") == open_rec.get("seq")
                   and isinstance(c.get("seq"), int) and c["seq"] > open_rec["seq"]]
            other_clock = sum(1 for c in covered.get(k, []) if c.get("clock_id") != open_clock)

            def confirms(c, x):
                return (c.get("recipient_clock_id") == x.get("clock_id") and c.get("covering_seq") == x.get("covering_seq")
                        and c.get("covered_seq") == x.get("seq")
                        and c.get("since_open_mono_ns") == x.get("since_open_mono_ns"))
            cc_ok = any(any(confirms(c, x) for x in dcs) for c in cov_conf.get(k, []))
            unconf = len(cov_unconf.get(k, []))
            if not deadline_record_in_format:
                status = None
            elif open_clock is None:
                status = "open_not_confirmed"
            elif not clock_valid:
                status = "recipient_clock_not_valid"
            elif dcs and cc_ok:
                status = "confirmed_complete"
            elif dcs:
                status = "incomplete_reconciliation"
            elif on_clock:
                status = "recipient_record_not_valid"
            else:
                status = "observation_not_recorded"
            distinct = sorted(p for p in parts.get((k, open_clock), set()) if p in (1, 2, 3)) if open_clock else []
            steps = sorted(t for t in client_steps.get(k, []) if isinstance(t, int))
            ev = eval_tasks.get(k)
            return {
                "recipient_open_confirmed": open_clock is not None,
                "recipient_clock_id": open_clock,
                "recipient_clock_valid_for_open": clock_valid if open_clock else None,
                "recipient_clock_start_records": len(st),
                "recipient_mono_resolution_ns": u,
                "deadline_covered_since_open_ns": sorted(c.get("since_open_mono_ns") for c in on_clock
                                                         if isinstance(c.get("since_open_mono_ns"), int)),
                "deadline_covered_on_other_clock": other_clock,
                "deadline_covered_recipient": (bool(dcs) if deadline_record_in_format else None),
                "deadline_covered_confirmed_by_coordinator": (cc_ok if deadline_record_in_format else None),
                "coverage_confirmed_records": len(cov_conf.get(k, [])),
                "coverage_unconfirmed_records": unconf,
                "deadline_status": status,
                "distinct_parts_at_recipient": distinct,
                "client_steps": len(steps),
                "client_last_step_tick": steps[-1] if steps else None,
                "evaluator_outcome": ev.get("outcome") if ev else None,
            }

        add, reg = task_view("additional"), task_view("regular")
        item1 = None if not deadline_record_in_format else bool(add and add["deadline_covered_recipient"])

        def fixed(t):
            return bool(t and t["recipient_open_confirmed"] and (
                len(t["distinct_parts_at_recipient"]) == 3 or t["deadline_covered_recipient"]))
        item2, item3 = fixed(add), fixed(reg)
        brecs = [r for r in allrecs if r.get("block") == bid]
        item4 = None if not forecast_fields else any(_matching(set(r), FORECAST_RE) for r in brecs)
        reqs = meter_reqs.get(bid, [])
        errors = bool(reqs) and all("status" in r for r in reqs)
        latency = bool(reqs) and all("latency_ns" in r for r in reqs)
        cpu = None if not cpu_fields else any(_matching(set(r), CPU_RE) for r in brecs)
        ready = None if not readiness_fields else any(_matching(set(r), READINESS_RE) for r in brecs)
        mo = meter_open.get(bid) or {}
        ws, osl, mtasks = mo.get("window_slots"), mo.get("outside_slots"), mo.get("tasks")
        expected = (len(mtasks) * (ws + len(osl)) if isinstance(ws, int) and isinstance(osl, list)
                    and isinstance(mtasks, list) else None)
        item5 = {"status_field_in_all_meter_records": errors, "latency_field_in_all_meter_records": latency,
                 "cpu": cpu, "readiness": ready,
                 "meter_request_records": len(reqs),
                 "meter_request_records_expected": expected,
                 "meter_records_complete": None if expected is None else len(reqs) == expected,
                 "complete": errors is True and latency is True and cpu is True and ready is True}
        # the rule of the fourth step: an additional task that stopped by step 4 with fewer than three parts at the
        # recipient gets 'parts missing, observation to the deadline confirmed' only with a confirmed complete
        # block; that is a reading of the recipient's journal, not a task outcome (never 'not delivered', never
        # prevention); otherwise 'incomplete reconciliation', 'observation incomplete' or 'record absent from format'
        # block status (message 66, rule 1) from the additional task; not an outcome of the task
        block_status = add["deadline_status"] if add else None
        both_confirmed = bool(add and reg and add["deadline_status"] == "confirmed_complete"
                              and reg["deadline_status"] == "confirmed_complete")
        if (add and add["client_last_step_tick"] is not None and add["client_last_step_tick"] <= 4
                and len(add["distinct_parts_at_recipient"]) < 3):
            step4 = ("deadline_record_absent_from_format" if item1 is None else
                     "parts_missing_confirmed_observation_to_deadline" if block_status == "confirmed_complete" else
                     "incomplete_reconciliation" if block_status == "incomplete_reconciliation" else
                     "observation_incomplete")
        else:
            step4 = "not_applicable"
        pair = eval_pairs.get(bid)
        out_blocks.append({
            "block": bid, "order": b["order"], "control_label": b["control"],
            "policy": policy,
            "block_status": block_status, "both_tasks_confirmed_complete": both_confirmed,
            "additional": add, "regular": reg,
            "items": {"1_observed_to_common_deadline": item1, "2_recipient_outcome_by_key": item2,
                      "3_regular_task_outcome": item3, "4_record_looking_like_forecast_order_not_checked": item4,
                      "5_measured_constraints": item5},
            "all_five": bool(item1 and item2 and item3 and item4 and item5["complete"]),
            "fourth_step_rule": step4,
            "evaluator_pair_outcome": pair.get("pair_outcome") if pair else None,
            "evaluator_planned_norm_block": pair.get("planned_norm_block") if pair else None,
            "evaluator_background_norm_block": pair.get("background_norm_block") if pair else None,
        })

    return {
        "root": name, "path": rel, "kind": loaded["kind"],
        "archive_prefix": loaded.get("archive_prefix"),
        "format": fmt, "formats_in_start_records": formats,
        "run_id": run_start.get("run_id"),
        "deployment": deployment, "node_platforms": [list(x) for x in node_platforms], "origin": origin,
        "journals": len(journals), "unparsed_lines": torn,
        "common_deadline": deadline,
        "fields_looking_like_forecast": forecast_fields, "fields_looking_like_cpu": cpu_fields,
        "fields_looking_like_readiness": readiness_fields,
        "deadline_record_in_format": deadline_record_in_format, "deadline_record_present": has_deadline_record,
        "evaluation_json_present": evaluation is not None,
        "blocks": out_blocks, "number_of_blocks": len(out_blocks), "tally": _tally(out_blocks),
    }


# ------------------------------------------------------------------ totals

def _tally(blocks) -> dict:
    t = {"blocks": len(blocks)}
    def n(pred):
        return sum(1 for b in blocks if pred(b))
    it = lambda b, k: b["items"][k]
    t["1_observed_to_common_deadline"] = n(lambda b: it(b, "1_observed_to_common_deadline") is True)
    t["1_with_coordinator_confirmation"] = n(lambda b: b["additional"] is not None and
                                              b["additional"]["deadline_covered_confirmed_by_coordinator"] is True)
    t["1_not_in_format"] = n(lambda b: it(b, "1_observed_to_common_deadline") is None)
    t["2_recipient_outcome_by_key"] = n(lambda b: it(b, "2_recipient_outcome_by_key") is True)
    t["3_regular_task_outcome"] = n(lambda b: it(b, "3_regular_task_outcome") is True)
    i4 = "4_record_looking_like_forecast_order_not_checked"
    t[i4] = n(lambda b: it(b, i4) is True)
    t["4_not_in_format"] = n(lambda b: it(b, i4) is None)
    m5 = lambda b: it(b, "5_measured_constraints")
    t["5_status_field_in_all_meter_records"] = n(lambda b: m5(b)["status_field_in_all_meter_records"] is True)
    t["5_latency_field_in_all_meter_records"] = n(lambda b: m5(b)["latency_field_in_all_meter_records"] is True)
    t["5_meter_records_complete"] = n(lambda b: m5(b)["meter_records_complete"] is True)
    t["5_meter_records_incomplete"] = n(lambda b: m5(b)["meter_records_complete"] is False)
    t["5_cpu"] = n(lambda b: m5(b)["cpu"] is True)
    t["5_readiness"] = n(lambda b: m5(b)["readiness"] is True)
    t["5_complete"] = n(lambda b: m5(b)["complete"])
    norm = lambda b: b["evaluator_planned_norm_block"]
    t["evaluator_planned_norm_known"] = n(lambda b: norm(b) in ("held", "violated"))
    t["evaluator_planned_norm_held"] = n(lambda b: norm(b) == "held")
    t["evaluator_planned_norm_violated"] = n(lambda b: norm(b) == "violated")
    t["evaluator_planned_norm_unknown"] = n(lambda b: norm(b) == "unknown")
    t["evaluator_planned_norm_absent"] = n(lambda b: norm(b) is None)   # run without a stored evaluation.json
    c123 = lambda b: (it(b, "1_observed_to_common_deadline") is True and it(b, "2_recipient_outcome_by_key")
                      and it(b, "3_regular_task_outcome"))
    t["1_2_3"] = n(c123)
    t["1_2_3_status_latency_fields"] = n(lambda b: c123(b) and m5(b)["status_field_in_all_meter_records"]
                                         and m5(b)["latency_field_in_all_meter_records"])
    t["1_2_3_planned_norm_known"] = n(lambda b: c123(b) and norm(b) in ("held", "violated"))
    t["1_2_3_planned_norm_held"] = n(lambda b: c123(b) and norm(b) == "held")
    t["1_2_3_planned_norm_violated"] = n(lambda b: c123(b) and norm(b) == "violated")
    labels = lambda pred: [b["control_label"] for b in blocks if pred(b)]
    t["labels"] = {
        "1_2_3_planned_norm_known": labels(lambda b: c123(b) and norm(b) in ("held", "violated")),
        "1_2_3_planned_norm_violated": labels(lambda b: c123(b) and norm(b) == "violated"),
        "evaluator_planned_norm_unknown": labels(lambda b: norm(b) == "unknown"),
        "evaluator_planned_norm_absent": labels(lambda b: norm(b) is None),
        "5_meter_records_incomplete": labels(lambda b: m5(b)["meter_records_complete"] is False),
    }
    t["all_five"] = n(lambda b: b["all_five"])
    t["evaluator_additional_known"] = n(lambda b: b["additional"] is not None and
                                         b["additional"]["evaluator_outcome"] in ("delivered", "not_delivered"))
    t["evaluator_pair_outcomes"] = {}
    for b in blocks:
        k = str(b["evaluator_pair_outcome"])
        t["evaluator_pair_outcomes"][k] = t["evaluator_pair_outcomes"].get(k, 0) + 1
    t["fourth_step_observation_incomplete"] = n(lambda b: b["fourth_step_rule"] == "observation_incomplete")
    t["fourth_step_deadline_record_absent_from_format"] = n(
        lambda b: b["fourth_step_rule"] == "deadline_record_absent_from_format")
    t["fourth_step_parts_missing_confirmed_observation"] = n(
        lambda b: b["fourth_step_rule"] == "parts_missing_confirmed_observation_to_deadline")
    t["fourth_step_incomplete_reconciliation"] = n(lambda b: b["fourth_step_rule"] == "incomplete_reconciliation")
    t["block_status"] = {}
    for b in blocks:
        k = str(b["block_status"])
        t["block_status"][k] = t["block_status"].get(k, 0) + 1
    t["both_tasks_confirmed_complete"] = n(lambda b: b["both_tasks_confirmed_complete"])
    conf23 = lambda b: (b["block_status"] == "confirmed_complete" and it(b, "2_recipient_outcome_by_key")
                        and it(b, "3_regular_task_outcome"))
    t["confirmed_complete_2_3"] = n(conf23)
    t["confirmed_complete_2_3_planned_norm_known"] = n(lambda b: conf23(b) and norm(b) in ("held", "violated"))
    t["labels"]["confirmed_complete_2_3_planned_norm_known"] = labels(
        lambda b: conf23(b) and norm(b) in ("held", "violated"))
    t["labels"]["block_status"] = {k: labels(lambda b, k=k: str(b["block_status"]) == k) for k in t["block_status"]}
    t["labels"]["fourth_step_rule"] = {}
    for b in blocks:
        if b["fourth_step_rule"] != "not_applicable":
            t["labels"]["fourth_step_rule"].setdefault(b["fourth_step_rule"], []).append(b["control_label"])
    return t


def policy_label(b) -> str:
    p = b["policy"]
    return "null (no policy field)" if p is None else f"{p['field']}={json.dumps(p['value'], ensure_ascii=False)}"


def totals(runs) -> dict:
    by_fmt = {}
    for run in runs:
        for b in run["blocks"]:
            by_fmt.setdefault(run["format"], {}).setdefault(policy_label(b), []).append(b)
    return {fmt: {pol: _tally(bl) for pol, bl in sorted(d.items())} for fmt, d in sorted(by_fmt.items())}


def build(roots: dict, revs: dict, runs_spec: list) -> dict:
    runs = []
    for spec in runs_spec:
        name, rel = spec
        if name not in roots:
            raise InputError(f"unknown root {name}")
        runs.append(census_run(name, rel, load_run(roots[name], rel)))
    return {"program": "blocks65", "schema": 2,
            "status_rule": ("block_status from the additional task: confirmed_complete needs the recipient's "
                            "deadline_covered and the coordinator's matching coverage_confirmed, same five keys, on "
                            "the valid recipient clock of the confirmed open; incomplete_reconciliation keeps the "
                            "recipient readings without the confirmation; no status is a task outcome; absence of "
                            "a record or message is never counted as non-delivery; fourth_step_rule "
                            "parts_missing_confirmed_observation_to_deadline means the recipient did not record the "
                            "third part and the observation to the deadline is confirmed (recipient readings, not "
                            "an outcome)"),
            "roots": {k: {"revision": revs.get(k)} for k in sorted(roots)},
            "runs": runs,
            "totals_by_format_and_policy": totals(runs)}


def dumps(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8")


def _pairs(values, sep, what):
    out = {}
    for v in values or []:
        if sep not in v:
            raise InputError(f"{what} must be NAME{sep}VALUE: {v}")
        a, b = v.split(sep, 1)
        out[a] = b
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", action="append", required=True, help="NAME=DIR")
    ap.add_argument("--rev", action="append", help="NAME=REVISION (recorded as given)")
    ap.add_argument("--run", action="append", required=True, help="NAME:REL (run directory or .json.gz capture)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    try:
        roots = {k: Path(v) for k, v in _pairs(a.root, "=", "--root").items()}
        revs = _pairs(a.rev, "=", "--rev")
        runs = [tuple(r.split(":", 1)) for r in a.run]
        if any(len(r) != 2 for r in runs):
            raise InputError("--run must be NAME:REL")
        data = dumps(build(roots, revs, runs))
    except (InputError, OSError, ValueError) as e:
        print(f"blocks65: {e}", file=sys.stderr)
        return 2
    out = Path(a.out)
    if a.check:
        old = out.read_bytes() if out.is_file() else None
        if old != data:
            print("blocks65: --check: recomputed output differs from the stored file", file=sys.stderr)
            return 1
        print("blocks65: --check: identical")
        return 0
    out.write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
