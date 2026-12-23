"""Read-only adapter: Article 5 series 1 (branch b27419b) -> common records.

Source: ``article5_series1_evidence.zip``, folder ``article5_primary_01``:
144 episode files of schema ``article5.local-coordination-episode/1``.
Evidence kind of every produced record: recount_of_old_logs.

Everything in that series ran in one Linux process with one monotonic clock.
There is no session, no operation identifier, no estimator output and no
attacker goal. The adapter states these gaps explicitly instead of filling them.
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

from .. import records as R

PRIMARY = "article5_primary_01/"
CLOCK = "series1-node:CLOCK_MONOTONIC"
ABSENT = {
    "session_id": "single process; no session exists in this series",
    "task_id": "the task is the fact key task.required.open, reused in every episode; kept in payload",
    "operation_id": "requests are numbered by slot inside an episode; no operation identifier",
}


def load(zip_path: Path) -> dict[str, Any]:
    zip_path = Path(zip_path)
    with zipfile.ZipFile(zip_path) as archive:
        names = sorted(n for n in archive.namelist() if n.startswith(PRIMARY + "episode-"))
        episodes = [(name, json.loads(archive.read(name))) for name in names]
        attempt = json.loads(archive.read(PRIMARY + "attempt.json"))
    return {"zip_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(),
            "attempt": attempt, "episodes": episodes}


def to_records(archive: dict[str, Any], *, used_by: tuple[str, ...] = ("article5",)) -> list[dict[str, Any]]:
    commit = archive["attempt"]["registered_commit"]
    series = "article5/series1@" + commit[:12]
    out: list[dict[str, Any]] = []
    for name, episode in archive["episodes"]:
        ordinal = episode["ordinal"]
        prepared = episode.get("prepared") or {}
        ticket = prepared.get("ticket")
        receipt = episode.get("postcondition_observation") or episode.get("receipt")
        decision_version = (ticket["decision_id"] + "#" + ticket["payload_digest"][:16]) if ticket else None
        ids = {"series_id": series, "block_id": episode["block"], "episode_id": ordinal,
               "session_id": None, "task_id": None, "operation_id": None,
               "decision_version": decision_version, "resource_id": "config.binding"}
        absent = dict(ABSENT)
        if decision_version is None:
            absent["decision_version"] = "no ticket was issued in this episode"

        def stamp(value, writer="coordinator", wall=None):
            return None if value is None else R.stamp(value, CLOCK, writer, wall)

        def add(kind, suffix, writer, times=None, **extra):
            out.append(R.make(record_id=f"{series}/{ordinal}/{suffix}", kind=kind,
                              evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent,
                              source={"writer": writer, "node": "series1-node"}, times=times,
                              origin={"archive": "article5_series1_evidence.zip",
                                      "zip_sha256": archive["zip_sha256"], "locator": name + "#" + suffix},
                              **extra))

        add("assignment", "assignment", "run_trial.py",
            times={"event": stamp(episode["started_ns"], "run_trial.py", episode.get("started_utc"))},
            payload={"condition": episode["condition"], "protocol": episode["protocol"],
                     "source_mode": episode.get("source_mode"), "used_by": list(used_by),
                     "task_key": "task.required.open",
                     "estimate": "absent: inputs are a declared fixture, not an estimator output"})
        if ticket:
            add("choice", "choice", "coordinator",
                times={"computed": stamp(ticket["prepared_ns"])},
                payload={"action": ticket["action"], "deadline_ns": ticket["deadline_ns"],
                         "reason": prepared.get("reason"), "read_versions": len(ticket["read_versions"])})
        event = episode.get("intervening_event")
        if event:
            add("fault_injection", "fault", "run_trial.py",
                times={"event": stamp(event.get("completed_ns"), "run_trial.py")},
                payload={"condition": event["condition"], "started_ns": event.get("started_ns")})
        bindings = episode.get("bindings")
        if receipt:
            moved = None if bindings is None else bindings["current"] != bindings["original"]
            add("admission", "admission", "coordinator",
                times={"computed": stamp(receipt["prepared_ns"]), "accepted": stamp(receipt.get("validated_ns")),
                       "applied": stamp(receipt.get("applied_ns")), "confirmed": stamp(receipt.get("observed_ns"))},
                versions={"resource_version": None if bindings is None else bindings["current"]},
                outcomes={"change_applied": "unknown" if moved is None else ("yes" if moved else "no")},
                coverage={"expected": 1, "present": 0 if moved is None else 1, "gaps": 1 if moved is None else 0},
                payload={"status": receipt["status"], "reasons": receipt["reasons"],
                         "control_only": receipt.get("control_only"), "old_config": receipt.get("old_config"),
                         "new_config": receipt.get("new_config"),
                         "note": "coordinator and executor are one object under one lock; "
                                 "'accepted' is the validation stamp of the same call"})
        probes = episode.get("probes")
        if probes:
            add("service_observation", "probes", "run_trial.py probe client",
                times={"event": stamp(probes["old_binding"].get("started_ns"), "run_trial.py"),
                       "confirmed": stamp(probes["current_binding"].get("returned_ns"), "run_trial.py")},
                payload={key: value.get("status") for key, value in probes.items()})
        rows = episode.get("legitimate_requests", [])
        for row in rows:
            add("client_observation", f"client/{row['slot']}", "ordinary client thread",
                times={"event": stamp(row.get("scheduled_ns"), "client"),
                       "arrival": stamp(row.get("entered_ns"), "client"),
                       "confirmed": stamp(row.get("returned_ns"), "client")},
                payload={"slot": row["slot"], "status": row.get("status"), "correct": row.get("correct"),
                         "timely": row.get("timely"), "missed": bool(row.get("missed"))})
        for task in episode.get("tasks", []):
            add("benign_task", "task/" + task["key"], "ordinary file task thread",
                times={"event": stamp(task.get("begin_ns"), "task"),
                       "confirmed": stamp(task.get("finalized_ns"), "task")},
                payload={"task_key": task["key"], "bytes": task.get("bytes"),
                         "content_sha256": task.get("content_sha256")})
        moved = None if bindings is None else bindings["current"] != bindings["original"]
        out.append(R.make(
            record_id=f"{series}/{ordinal}/outcome", kind="episode_outcome",
            evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent,
            source={"writer": "adapter article5_series1.py", "node": "analysis"},
            outcomes={"change_applied": "unknown" if moved is None else ("yes" if moved else "no"),
                      "goal_reached": "unknown"},
            coverage={"expected": 1, "present": 0 if moved is None else 1, "gaps": 1 if moved is None else 0},
            origin={"archive": "article5_series1_evidence.zip", "zip_sha256": archive["zip_sha256"],
                    "locator": name},
            payload={"condition": episode["condition"], "protocol": episode["protocol"],
                     "ordinary_requests_ok": sum(bool(r.get("correct") and r.get("timely")) for r in rows),
                     "ordinary_requests_assigned": len(rows),
                     "goal_reached_note": "the series has no attacker goal and no receiver; unknown by construction"}))
    return out


def read(zip_path: Path, **options) -> list[dict[str, Any]]:
    return to_records(load(zip_path), **options)
