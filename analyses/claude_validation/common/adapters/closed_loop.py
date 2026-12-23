"""Read-only adapter: closed_loop archives -> common records.

Works for the first pilot (``closed_loop/measured``: forecasts.jsonl and
decisions.jsonl) and for the later series that keep estimates and decisions
in one ``issued.jsonl`` (``contrast26/observed``, ``reservation/observed``).

Evidence kind of every produced record: recount_of_old_logs. The adapter
never writes into the archive and imports no code of the measured system.

Clocks. The archive has three guest clocks (source, service, recorder: each
``perf_counter_ns`` of its own process) and the coordinator clock. They are
not synchronised and carry no wall-clock time, so the adapter keeps them as
four different clocks. Durations across nodes cannot be computed from it.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from .. import records as R

NO_DECISION_ID = "no decision identifier or version is recorded; the decision is addressed by operation_id"
NO_RESOURCE_ID = "the service instance (port and route) of an episode has no identifier"
SLOTS = 4


def _lines(path: Path) -> list[tuple[int, dict[str, Any]]]:
    with open(path, encoding="utf-8") as stream:
        return [(number, json.loads(line)) for number, line in enumerate(stream, 1) if line.strip()]


def load(folder: Path) -> dict[str, Any]:
    """Read every journal of one archive into memory. Nothing is modified."""
    folder = Path(folder)
    archive: dict[str, Any] = {"folder": folder.as_posix(), "name": folder.parent.name + "/" + folder.name
                               if folder.name == "observed" else folder.name}
    archive["index_sha256"] = hashlib.sha256((folder / "index.json").read_bytes()).hexdigest()
    archive["public"] = json.loads((folder / "public.json").read_text(encoding="utf-8"))
    for stem in ("truth", "source", "service", "recorder", "calls"):
        archive[stem] = _lines(folder / (stem + ".jsonl"))
    if (folder / "issued.jsonl").is_file():
        issued = _lines(folder / "issued.jsonl")
        archive["layout"] = "issued"
        archive["estimates"] = [(n, row, "issued.jsonl") for n, row in issued if "answer" in row]
        archive["decisions"] = [(n, row, "issued.jsonl") for n, row in issued if "entry" in row]
    else:
        archive["layout"] = "split"
        archive["estimates"] = [(n, row, "forecasts.jsonl") for n, row in _lines(folder / "forecasts.jsonl")]
        archive["decisions"] = [(n, row, "decisions.jsonl") for n, row in _lines(folder / "decisions.jsonl")]
    return archive


def to_records(archive: dict[str, Any], *, used_by: tuple[str, ...] = ("article3", "article5")) -> list[dict[str, Any]]:
    name = archive["name"]
    series = f"closed_loop/{name}@{archive['index_sha256'][:12]}"
    coordinator_clock = "coordinator:" + str(archive["public"].get("domain", "perf_counter_ns"))

    def clock(role: str) -> str:
        return role + "-guest:perf_counter_ns"

    def origin(file: str, line: int) -> dict[str, Any]:
        return {"archive": name, "index_sha256": archive["index_sha256"], "locator": f"{file}#L{line}"}

    by_op: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for line, row in archive["source"]:
        if "identity" in row:
            by_op[row["identity"]["operation"]]["source:" + row["kind"]].append((line, row))
    for stem in ("service", "recorder"):
        for line, row in archive[stem]:
            by_op[row["identity"]["operation"]][stem + ":" + row["kind"]].append((line, row))
    for line, row in archive["calls"]:
        reply = row["reply"]
        by_op[reply["identity"]["operation"]]["call:" + row["peer"] + ":" + reply["kind"]].append((line, row))
    for line, row, file in archive["estimates"]:
        by_op[row["identity"]["operation"]]["estimate"].append((line, row, file))
    for line, row, file in archive["decisions"]:
        by_op[row["identity"]["operation"]]["decision"].append((line, row, file))

    out: list[dict[str, Any]] = []
    episode = 0
    for line, plan in archive["truth"]:
        if "identity" not in plan:
            continue
        episode += 1
        who = plan["identity"]
        op = who["operation"]
        rows = by_op[op]
        # The planned block is the pair (block number, condition) where the plan has a condition:
        # two tasks per policy.  Same convention as article3/paired.block_id.
        block = plan["block"] if plan.get("case") is None else f"{plan['block']}/{plan['case']}"
        ids = {"series_id": series, "block_id": block, "episode_id": episode,
               "session_id": who["session"], "task_id": who["task"], "operation_id": op,
               "decision_version": None, "resource_id": None}
        absent = {"decision_version": NO_DECISION_ID, "resource_id": NO_RESOURCE_ID}

        def add(kind, suffix, source_writer, node, times=None, **extra):
            out.append(R.make(record_id=f"{series}/{episode}/{suffix}", kind=kind,
                              evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent,
                              source={"writer": source_writer, "node": node}, times=times, **extra))

        def call_stamp(key, field):
            found = rows.get(key)
            return R.stamp(found[0][1][field], coordinator_clock, "coordinator") if found else None

        next_rows = rows.get("source:next", [])
        add("assignment", "assignment", "source", "source-guest",
            times={"event": R.stamp(next_rows[0][1]["stamp"], clock("source"), "source") if next_rows else None,
                   "arrival": call_stamp("call:source:next", "arrived")},
            origin=origin("truth.jsonl", line),
            # `extra_goal`, `condition` and the reference role are plan labels.  They serve pairing and
            # evaluation only; a controller never receives them.
            payload={"policy": plan["policy"], "extra_goal": plan["extra"], "condition": plan.get("case"),
                     "reference_role_not_available_to_controller": plan["reference"],
                     "planned_version_change": bool(plan["job"].get("change")), "used_by": list(used_by),
                     "episode_id_derived_from": "position of the row in truth.jsonl"})

        prepare = rows.get("service:prepare", [])
        for est_line, est, file in rows.get("estimate", []):
            answer = est["answer"]
            add("estimate", "estimate", "coordinator", "coordinator",
                times={"event": R.stamp(prepare[0][1]["stamp"], clock("service"), "service") if prepare else None,
                       "arrival": call_stamp("call:service:prepare", "arrived"),
                       "computed": R.stamp(est["issued"], coordinator_clock, "coordinator"),
                       "accepted": (R.stamp(est["received"], coordinator_clock, "coordinator")
                                    if "received" in est else None)},
                origin=origin(file, est_line),
                payload={"phases": answer.get("phases"), "mechanism": answer.get("mechanism"),
                         "reason": answer.get("reason"), "valid": answer.get("valid"), "tick_ns": est.get("tick")})

        for dec_line, dec, file in rows.get("decision", []):
            candidate = dec.get("action", dec.get("candidate"))
            add("choice", "choice", "coordinator", "coordinator", origin=origin(file, dec_line),
                payload={"candidate_action": candidate, "policy": dec.get("arm", plan["policy"]),
                         "note": "the moment of choice is not stamped separately"})
            add("constraint_check", "constraint_check", "coordinator", "coordinator",
                times={"arrival": call_stamp("call:service:check", "arrived"),
                       "computed": R.stamp(dec["at"], coordinator_clock, "coordinator")},
                origin=origin(file, dec_line),
                payload={"candidate_action": candidate, "permitted_action": dec["entry"]["action"],
                         "reason": dec["entry"]["reason"]})

        applied_action = None
        apply_rows = rows.get("service:apply", [])
        apply_calls = rows.get("call:service:apply", [])
        for apply_line, row in apply_rows:
            answer = row["answer"]
            applied_action = answer["applied"]
            sent = apply_calls[0][1]["inputs"] if apply_calls else {}
            changed = applied_action != "a0"
            add("admission", "admission", "service", "service-guest",
                times={"applied": R.stamp(row["stamp"], clock("service"), "service")},
                versions={"task_version": answer["version"]},
                origin=origin("service.jsonl", apply_line),
                outcomes={"change_applied": "yes" if changed else "no",
                          "change_confirmed_by_service": ("yes" if answer["checks"] == [410, 200] else "no")
                          if changed else "unknown"},
                coverage={"expected": 1, "present": 1, "gaps": 0},
                payload={"requested_action": sent.get("action"), "requested_task_version": sent.get("version"),
                         "applied_action": applied_action, "age_ns": answer["age"], "checks": answer["checks"],
                         "port_changed": answer["port_changed"], "route_changed": answer["route_changed"],
                         "note": "the stamp is taken when the reply is written, after the change and its checks; "
                                 "acceptance and application are not stamped separately"})
        for call_line, row in apply_calls:
            add("confirmation", "confirmation", "coordinator", "coordinator",
                times={"computed": R.stamp(row["sent"], coordinator_clock, "coordinator"),
                       "confirmed": R.stamp(row["arrived"], coordinator_clock, "coordinator")},
                origin=origin("calls.jsonl", call_line),
                payload={"ticket": row["ticket"], "reply_applied": row["reply"]["answer"]["applied"]})

        for step_line, row in rows.get("service:step", []):
            answer = row["answer"].get("row", row["answer"])
            add("client_observation", f"client/{answer['slot']}", "service-guest-clients", "service-guest",
                times={"event": R.stamp(row["stamp"], clock("service"), "service")},
                origin=origin("service.jsonl", step_line),
                payload={"slot": answer["slot"], "task_status": answer["task"]["status"],
                         "work_status": answer["work"]["status"], "work_total_ns": answer["work"].get("total")})

        receipts = rows.get("recorder:receipt", [])
        receipt_calls = {r["reply"]["answer"]["slot"]: r for _, r in rows.get("call:recorder:receipt", [])}
        for extra_kind in ("reserve", "accept"):
            for rec_line, row in rows.get("recorder:" + extra_kind, []):
                add("receiver_outcome", f"receiver/{extra_kind}", "recorder", "recorder-guest",
                    times={"arrival": R.stamp(row["stamp"], clock("recorder"), "recorder")},
                    origin=origin("recorder.jsonl", rec_line), payload={"record_kind": extra_kind})
        slots_seen = set()
        complete = False
        work_ok = 0
        for rec_line, row in receipts:
            answer = row["answer"]
            slots_seen.add(answer["slot"])
            complete = complete or answer["complete"] is True
            work_ok += answer["work_ok"] is True
            call = receipt_calls.get(answer["slot"])
            add("receiver_outcome", f"receiver/{answer['slot']}", "recorder", "recorder-guest",
                times={"arrival": R.stamp(row["stamp"], clock("recorder"), "recorder"),
                       "confirmed": R.stamp(call["arrived"], coordinator_clock, "coordinator") if call else None},
                origin=origin("recorder.jsonl", rec_line),
                payload={"record_kind": "receipt", "slot": answer["slot"], "fragments": answer["count"],
                         "complete": answer["complete"], "work_ok": answer["work_ok"]})

        coverage = {"expected": SLOTS, "present": len(slots_seen), "gaps": SLOTS - len(slots_seen)}
        outcomes = {"goal_reached": R.absence_outcome(complete, coverage)}
        if applied_action is None:
            outcomes["change_applied"] = "unknown"
        else:
            outcomes["change_applied"] = "yes" if applied_action != "a0" else "no"
        out.append(R.make(
            record_id=f"{series}/{episode}/outcome", kind="episode_outcome",
            evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent,
            source={"writer": "adapter closed_loop.py", "node": "analysis"},
            outcomes=outcomes, coverage=coverage, origin=origin("recorder.jsonl", receipts[0][0] if receipts else 0),
            payload={"background_requests_ok": work_ok, "background_requests_recorded": len(receipts),
                     "extra_goal": plan["extra"], "policy": plan["policy"],
                     "rule": "goal_reached = no only with all four receiver records present"}))
    return out


def read(folder: Path, **options) -> list[dict[str, Any]]:
    return to_records(load(folder), **options)
